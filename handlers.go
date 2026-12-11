package main

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	authz "github.com/CHESSComputing/golib/authz"
	srvConfig "github.com/CHESSComputing/golib/config"
	server "github.com/CHESSComputing/golib/server"
	"github.com/CHESSComputing/golib/services"
	"github.com/CHESSComputing/golib/utils"
	"github.com/gin-gonic/gin"
	"gopkg.in/jcmturner/gokrb5.v7/credentials"
)

const defaultSessionTTL = 24 * time.Hour

var validUserRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

var DEFAULT_END_POINT string

func getSessionTTL() time.Duration {
	ttlHours := srvConfig.Config.AuthProxyServer.SessionTTL
	if ttlHours <= 0 {
		return defaultSessionTTL
	}
	return time.Duration(ttlHours) * time.Hour
}

// cache mutex and TTL tracking
type ccacheEntry struct {
	path      string
	expiresAt time.Time
}

var (
	ccacheMu    sync.Mutex
	userCCaches = make(map[string]ccacheEntry) // token -> ccache path + expiry
)

func storeUserCCache(token, path string, ttl time.Duration) {
	ccacheMu.Lock()
	var oldPath string
	if old, ok := userCCaches[token]; ok && old.path != "" && old.path != path {
		oldPath = old.path
	}
	userCCaches[token] = ccacheEntry{
		path:      path,
		expiresAt: time.Now().Add(ttl),
	}
	ccacheMu.Unlock()

	if oldPath != "" {
		_ = os.Remove(oldPath)
	}
}

func deleteUserCCache(token string) {
	ccacheMu.Lock()
	entry, ok := userCCaches[token]
	if ok {
		delete(userCCaches, token)
	}
	ccacheMu.Unlock()

	if ok && entry.path != "" {
		_ = os.Remove(entry.path)
	}
}

// cleanupExpiredCCaches sweeps expired ccache entries and removes their files
func cleanupExpiredCCaches() {
	now := time.Now()
	var expiredPaths []string

	ccacheMu.Lock()
	for tok, entry := range userCCaches {
		if now.After(entry.expiresAt) {
			if entry.path != "" {
				expiredPaths = append(expiredPaths, entry.path)
			}
			delete(userCCaches, tok)
		}
	}
	ccacheMu.Unlock()

	for _, p := range expiredPaths {
		_ = os.Remove(p)
	}
}

// startCCacheJanitor runs cleanupExpiredCCaches periodically in the background
func startCCacheJanitor(interval time.Duration) {
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for range ticker.C {
			cleanupExpiredCCaches()
		}
	}()
}

func hasScope(tokenScope, required string) bool {
	for _, s := range strings.FieldsFunc(tokenScope, func(r rune) bool {
		return r == '+' || r == ' ' || r == ','
	}) {
		if s == required {
			return true
		}
	}
	return false
}

//
// OAuth handlers
//

// GithubOauthLoginHandler provides kerberos authentication handler
func GithubOauthLoginHandler(c *gin.Context) {
	authz.GithubOauthLogin(c, Verbose)
}

// GithubCallBackHandler provides kerberos authentication handler
func GithubCallBackHandler(c *gin.Context) {
	authz.GithubCallBack(c, DEFAULT_END_POINT, Verbose)
}

// GoogleOauthLoginHandler provides kerberos authentication handler
func GoogleOauthLoginHandler(c *gin.Context) {
	authz.GoogleOauthLogin(c, Verbose)
}

// GoogleCallBackHandler provides kerberos authentication handler
func GoogleCallBackHandler(c *gin.Context) {
	authz.GoogleCallBack(c, DEFAULT_END_POINT, Verbose)
}

// FacebookOauthLoginHandler provides kerberos authentication handler
func FacebookOauthLoginHandler(c *gin.Context) {
	authz.FacebookOauthLogin(c, Verbose)
}

// FacebookCallBackHandler provides kerberos authentication handler
func FacebookCallBackHandler(c *gin.Context) {
	authz.FacebookCallBack(c, DEFAULT_END_POINT, Verbose)
}

func tokenCookieName(user string) string { return "auth_token_" + user }

func setCookie(c *gin.Context, name, value string, ttl time.Duration) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name: name, Value: value, Path: "/",
		Expires: time.Now().Add(ttl), MaxAge: int(ttl.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func clearCookie(c *gin.Context, name string) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name: name, Value: "", Path: "/", MaxAge: -1,
		Expires: time.Unix(0, 0),
		Secure:  true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// authenticate returns the verified user and the token to forward to backends.
func authenticate(c *gin.Context) (user, token string, err error) {
	// uncomment for testing
	/*
		if srvConfig.Config.AuthProxyServer.TestMode {
			return "test", "", nil
		}
	*/
	clientID := srvConfig.Config.Authz.ClientID

	// browser session: user cookie + auth_token_<user> cookie, which must agree
	user, err = c.Cookie("user")
	if err != nil || !validUserRe.MatchString(user) {
		return "", "", errors.New("missing or invalid user cookie")
	}
	token, err = c.Cookie(tokenCookieName(user))
	if err != nil || token == "" {
		return "", "", errors.New("missing auth token")
	}
	claims, err := authz.TokenClaims(token, clientID)
	if err != nil {
		return "", "", fmt.Errorf("invalid token: %w", err)
	}
	if claims.CustomClaims.User != user {
		return "", "", errors.New("token does not belong to user")
	}
	return user, token, nil
}

// getUser returns the authenticated user name
func getUser(c *gin.Context) (string, error) {
	user, _, err := authenticate(c)
	if err != nil {
		if Verbose > 1 {
			log.Printf("[AuthProxyServer.getUser] %v", err) // never log tokens
		}
		return "", err
	}
	return user, nil
}

// safeRedirect only allows local paths, never the Referer's foreign host
func safeRedirect(c *gin.Context) string {
	def := DEFAULT_END_POINT
	if def == "" {
		def = "/"
	}
	ref := c.GetHeader("Referer")
	if ref == "" {
		return def
	}
	u, err := url.Parse(ref)
	if err != nil || (u.Host != "" && u.Host != c.Request.Host) {
		return def
	}
	p := u.EscapedPath()
	if p == "" || p[0] != '/' || (len(p) > 1 && p[1] == '/') || p == "/login" {
		return def
	}
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	return p
}

// helper function to issue user token and set user tookes
func issueUserToken(c *gin.Context, name, scope string, ttl time.Duration, verbose int) (string, error) {
	token, err := services.IssueUserToken(name, scope, ttl, Verbose)
	if err == nil {
		setCookie(c, "user", name, getSessionTTL())
		setCookie(c, tokenCookieName(name), token, getSessionTTL())
	}
	return token, err
}

// MainHandler provides access to GET / end-point
func MainHandler(c *gin.Context) {
	user, token, err := authenticate(c)
	if err != nil || user == "" || token == "" {
		LoginHandler(c)
		return
	}
	tmpl := server.MakeTmpl(StaticFs, "main")
	base := srvConfig.Config.AuthProxyServer.WebServer.Base
	tmpl["Base"] = base
	tmplPage := srvConfig.Config.AuthProxyServer.MainPageTemplate
	content := server.TmplPage(StaticFs, tmplPage, tmpl)
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(header()+content+footer()))
}

// LoginHandler provides access to GET /login endpoint
func LoginHandler(c *gin.Context) {
	tmpl := server.MakeTmpl(StaticFs, "Login")
	base := srvConfig.Config.AuthProxyServer.WebServer.Base
	tmpl["Base"] = base
	// add oauth login buttons
	tmpl["GithubLogin"] = ""
	tmpl["GoogleLogin"] = ""
	tmpl["FacebookLogin"] = ""
	for _, arec := range srvConfig.Config.AuthProxyServer.OAuth {
		if arec.Provider == "github" {
			tmpl["GithubLogin"] = fmt.Sprintf("%s/github/login", base)
		} else if arec.Provider == "google" {
			tmpl["GoogleLogin"] = fmt.Sprintf("%s/google/login", base)
		} else if arec.Provider == "facebook" {
			tmpl["FacebookLogin"] = fmt.Sprintf("%s/facebook/login", base)
		}
	}
	content := server.TmplPage(StaticFs, "login.tmpl", tmpl)
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(header()+content+footer()))
}

// LogoutHandler provides access to GET /logout endpoint
func LogoutHandler(c *gin.Context) {
	if user, err := c.Cookie("user"); err == nil && validUserRe.MatchString(user) {
		if token, err := c.Cookie(tokenCookieName(user)); err == nil && token != "" {
			deleteUserCCache(token)
		}
		clearCookie(c, tokenCookieName(user))
	}
	clearCookie(c, "ccache") // clear legacy cookie if present
	clearCookie(c, "user")
	c.Redirect(http.StatusFound, "/")
}

func renderError(c *gin.Context, status int, msg string) {
	tmpl := server.MakeTmpl(StaticFs, "Login")
	tmpl["Base"] = srvConfig.Config.AuthProxyServer.WebServer.Base
	tmpl["Content"] = msg
	content := server.TmplPage(StaticFs, "error.tmpl", tmpl)
	c.Data(status, "text/html; charset=utf-8", []byte(header()+content+footer()))
}

func hasPrefix(path, prefix string) bool {
	prefix = "/" + strings.Trim(prefix, "/")
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// ProxyHandler authenticates the user and forwards the request to the
// configured backend with an "Authorization: Bearer <token>" header.
func ProxyHandler(c *gin.Context) {
	user, sessionToken, err := authenticate(c)
	if err != nil {
		LoginHandler(c)
		return
	}

	// CSRF check for state-changing methods
	isWriteMethod := c.Request.Method == http.MethodPost ||
		c.Request.Method == http.MethodPut ||
		c.Request.Method == http.MethodDelete ||
		c.Request.Method == http.MethodPatch

	// Require a custom header on state-changing requests. Cross-origin HTML
	// forms and simple requests cannot set custom headers without triggering
	// a CORS preflight check.
	if srvConfig.Config.AuthProxyServer.RequirePostCsrf {
		switch c.Request.Method {
		case http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch:
			if c.GetHeader("X-Requested-With") == "" {
				log.Printf("blocked CSRF-suspect %s request to %s without X-Requested-With header", c.Request.Method, c.Request.URL.Path)
				renderError(c, http.StatusForbidden, "missing required X-Requested-With header")
				return
			}
		}
	}

	// issue proper token if necessary

	// perform authorization based on user's scopes/btrs
	clientID := srvConfig.Config.Authz.ClientID
	claims, err := authz.TokenClaims(sessionToken, clientID)
	if err != nil {
		log.Printf("bad claims %v: %v", claims, err)
		renderError(c, http.StatusInternalServerError, "authorization error")
		return
	}
	// perform scope checks
	scope := claims.CustomClaims.Scope
	if c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead {
		if !hasScope(scope, "read") && !hasScope(scope, "write") {
			renderError(c, http.StatusForbidden, "insufficient scope")
			return
		}
	} else {
		if !hasScope(scope, "write") {
			renderError(c, http.StatusForbidden, "write scope required")
			return
		}
	}

	// Reject raw or URL-encoded dot-segment traversal before matching routes
	rawPath := c.Request.URL.EscapedPath()
	lowerRaw := strings.ToLower(rawPath)
	if strings.Contains(rawPath, "..") || strings.Contains(lowerRaw, "%2e") || strings.Contains(lowerRaw, "%2f") {
		log.Printf("blocked suspicious path %q", rawPath)
		renderError(c, http.StatusBadRequest, "invalid request path")
		return
	}

	// Canonicalize the path and preserve trailing slash if present
	cleanPath := path.Clean("/" + c.Request.URL.Path)
	if strings.HasSuffix(c.Request.URL.Path, "/") && cleanPath != "/" {
		cleanPath += "/"
	}

	// check if available backend endpoint exists and if so redirect to it
	userBtrs := claims.CustomClaims.Btrs
	for _, backend := range srvConfig.Config.AuthProxyServer.Backends {
		if !hasPrefix(cleanPath, backend.Endpoint) {
			continue
		}
		matchedBtr := false
		for _, btr := range backend.Btrs {
			if utils.InList(btr, userBtrs) {
				matchedBtr = true
			}
		}
		if !matchedBtr {
			continue
		}

		// Determine outbound token:
		//    - For GET/HEAD: forward the existing "read" session token
		//    - For POST/PUT/DELETE/PATCH: mint an ephemeral "write" token
		outboundToken := sessionToken
		if isWriteMethod {
			writeToken, err := services.IssueUserToken(user, "read+write", 5*time.Minute, Verbose)
			if err != nil {
				log.Printf("failed to issue ephemeral write token for %q: %v", user, err)
				renderError(c, http.StatusInternalServerError, "unable to issue write token")
				return
			}
			outboundToken = writeToken
		}

		target, err := url.Parse(backend.Url)
		if err != nil {
			log.Printf("bad backend url %q: %v", backend.Url, err)
			renderError(c, http.StatusInternalServerError, "backend misconfigured")
			return
		}
		proxy := &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.In.URL.Path = cleanPath
				pr.In.URL.RawPath = ""
				// route outbound request to the backend scheme/host/query,
				// SetURL also rewrites the outbound Host header to target.Host
				pr.SetURL(target)

				// Set replaces any client-supplied Authorization header
				pr.Out.Header.Set("Authorization", "Bearer "+outboundToken)

				// do not leak browser session cookies to the backend
				pr.Out.Header.Del("Cookie")

				// add X-Forwarded-For/Host/Proto
				pr.Out.Header.Del("X-Forwarded-For")
				pr.Out.Header.Del("X-Forwarded-Host")
				pr.Out.Header.Del("X-Forwarded-Proto")
				pr.Out.Header.Del("Forwarded")
				pr.SetXForwarded()
			},
			ModifyResponse: func(resp *http.Response) error {
				loc, err := url.Parse(resp.Header.Get("Location"))
				if err == nil && loc.Host == target.Host {
					loc.Scheme, loc.Host, loc.User = "", "", nil
					resp.Header.Set("Location", loc.String())
				}
				return nil
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				log.Printf("backend request failed: %v", err)
				http.Error(w, "backend unavailable", http.StatusBadGateway)
			},
		}
		proxy.ServeHTTP(c.Writer, c.Request)

		return
	}
	renderError(c, http.StatusNotFound, "no backend configured for this endpoint")
}

// KAuthHandler provides kerberos authentication handler
func KAuthHandler(c *gin.Context) {
	redirectTo := safeRedirect(c)

	// already authenticated with a verified session
	if user, err := getUser(c); err == nil && user != "" {
		c.Redirect(http.StatusFound, redirectTo)
		return
	}

	if err := c.Request.ParseForm(); err != nil {
		renderError(c, http.StatusBadRequest, "could not parse http form")
		return
	}
	name := c.Request.PostFormValue("name") // POST body only, not URL query
	password := c.Request.PostFormValue("password")
	if name == "" || password == "" || !validUserRe.MatchString(name) {
		renderError(c, http.StatusBadRequest, "invalid user name or empty password")
		return
	}
	var creds *credentials.Credentials
	creds, err := kuser(name, password)
	if err != nil || creds == nil {
		log.Printf("kerberos login failed for %q: %v", name, err)
		renderError(c, http.StatusUnauthorized, "wrong user credentials")
		return
	}

	// issue user token
	token, err := issueUserToken(c, name, "read", getSessionTTL(), Verbose)
	if err != nil {
		log.Printf("fail to issue read token for %q: %v", name, err)
		renderError(c, http.StatusInternalServerError, "unable to issue token")
		return
	}

	// create user kerberos ticket
	cacheDir := srvConfig.Config.Kerberos.CacheDir
	realm := srvConfig.Config.Kerberos.Realm
	if cacheDir != "" && realm != "" {
		outPath, err := createCCacheWithKinit(cacheDir, name, realm, password)
		if err != nil {
			log.Printf("failed creating kerberos ticket for %q: %v", name, err)
			renderError(c, http.StatusInternalServerError, "unable to create kerberos ticket")
			return
		}
		storeUserCCache(token, outPath, getSessionTTL())
		log.Printf("INFO: created kerberos ticket %s using %s realm", outPath, realm)
	} else {
		log.Println("WARNING: no kerberos ticket created: realm is provided in server configuration")
	}
	c.Redirect(http.StatusFound, redirectTo)
}
