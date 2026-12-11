package main

// module to handle kerberos access
//
// Copyright (c) 2023 - Valentin Kuznetsov <vkuznet@gmail.com>
//

import (
	"errors"
	"fmt"
	"log"

	srvConfig "github.com/CHESSComputing/golib/config"
	"gopkg.in/jcmturner/gokrb5.v7/client"
	"gopkg.in/jcmturner/gokrb5.v7/config"
	"gopkg.in/jcmturner/gokrb5.v7/credentials"
)

// kuserFromCache loads Kerberos credentials from an existing ccache file
func kuserFromCache(cacheFile string) (*credentials.Credentials, error) {
	if cacheFile == "" {
		return nil, errors.New("[Frontend.main.kuserFromCache] empty cacheFile path")
	}
	cfg, err := config.Load(srvConfig.Config.Kerberos.Krb5Conf)
	if err != nil {
		return nil, fmt.Errorf("[Frontend.main.kuserFromCache] config.Load error: %w", err)
	}
	ccache, err := credentials.LoadCCache(cacheFile)
	if err != nil {
		return nil, fmt.Errorf("[Frontend.main.kuserFromCache] credentials.LoadCCache error: %w", err)
	}
	cl, err := client.NewClientFromCCache(ccache, cfg)
	if err != nil {
		return nil, fmt.Errorf("[Frontend.main.kuserFromCache] client.NewClientFromCCache error: %w", err)
	}
	if err := cl.Login(); err != nil {
		return nil, fmt.Errorf("[Frontend.main.kuserFromCache] client.Login error: %w", err)
	}
	return cl.Credentials, nil
}

// helper function to perform kerberos authentication
func kuser(user, password string) (*credentials.Credentials, error) {
	if !validUserRe.MatchString(user) || password == "" {
		return nil, errors.New("[Frontend.main.kuser] invalid username or empty password")
	}
	cfg, err := config.Load(srvConfig.Config.Kerberos.Krb5Conf)
	if err != nil {
		log.Printf("reading krb5.conf failed, error %v\n", err)
		return nil, fmt.Errorf("[Frontend.main.kuser] config.Load error: %w", err)
	}
	cl := client.NewClientWithPassword(user, srvConfig.Config.Kerberos.Realm, password, cfg, client.DisablePAFXFAST(true))
	if err := cl.Login(); err != nil {
		log.Printf("client login failed, error %v\n", err)
		return nil, fmt.Errorf("[Frontend.main.kuser] client.Login error: %w", err)
	}
	return cl.Credentials, nil
}
