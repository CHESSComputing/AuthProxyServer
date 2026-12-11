package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func createCCacheWithKinit(cacheDir, username, realm, password string) (string, error) {
	if !validUserRe.MatchString(username) {
		return "", fmt.Errorf("invalid username %q", username)
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return "", fmt.Errorf("create cache dir: %w", err)
	}

	// Create a unique, mode-0600 temporary file inside cacheDir
	tmpFile, err := os.CreateTemp(cacheDir, fmt.Sprintf("%s-*.ccache", username))
	if err != nil {
		return "", fmt.Errorf("create temp ccache: %w", err)
	}
	outPath := tmpFile.Name()
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(outPath)
		return "", fmt.Errorf("close temp ccache: %w", err)
	}

	principal := fmt.Sprintf("%s@%s", username, strings.ToUpper(realm))
	ccacheSpec := fmt.Sprintf("FILE:%s", outPath)
	cmd := exec.Command("kinit", "-c", outPath, principal)
	cmd.Stdin = strings.NewReader(password + "\n")

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "KRB5CCNAME=") {
			env = append(env, kv)
		}
	}
	env = append(env, "KRB5CCNAME="+ccacheSpec)
	cmd.Env = env

	if err := cmd.Run(); err != nil {
		_ = os.Remove(outPath)
		return "", fmt.Errorf("kinit failed (%s): %w", strings.TrimSpace(stderr.String()), err)
	}

	if err := os.Chmod(outPath, 0o600); err != nil {
		_ = os.Remove(outPath)
		return "", fmt.Errorf("chmod ccache: %w", err)
	}

	return outPath, nil
}
