package main

// Go implementation of ProxyWriter service
//
// Copyright (c) 2023 - Valentin Kuznetsov <vkuznet@gmail.com>
//

import (
	"flag"
	"fmt"
	"log"
	"os"

	srvConfig "github.com/CHESSComputing/golib/config"
)

func main() {
	var version bool
	flag.BoolVar(&version, "version", false, "Show version")
	cfile := os.Getenv("FOXDEN_CONFIG")
	var config string
	flag.StringVar(&config, "config", cfile, "server config file, default $FOXDEN_CONFIG")
	flag.Parse()
	if version {
		fmt.Println("server version:", srvConfig.Info())
		return
	}
	if cobj, err := srvConfig.ParseConfig(config); err == nil {
		srvConfig.Config = &cobj
	} else {
		log.Fatal(fmt.Sprintf("Unable to parse config='%s'\nerror: %v", config, err))
	}
	if srvConfig.Config.AuthProxyServer.WebServer.Verbose > 0 {
		log.SetFlags(log.Llongfile)
	}
	Server()
}
