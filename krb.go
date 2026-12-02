package main

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func createCCacheWithKinit(cacheDir, cacheFilename, username, realm, password string) (string, error) {
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return "", fmt.Errorf("create cache dir: %w", err)
	}

	outPath := filepath.Join(cacheDir, cacheFilename)
	principal := fmt.Sprintf("%s@%s", username, strings.ToUpper(realm))
	/*
		cmd := exec.Command("kinit", principal)
		cmd.Stdin = strings.NewReader(password + "\n")

		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		cmd.Env = append(os.Environ(), fmt.Sprintf("KRB5CCNAME=FILE:%s", outPath))
	*/
	// here is an example of command to execute
	// KRB5CCNAME=FILE:/tmp/test_krb5cc kinit -c /tmp/test_krb5cc user@REALM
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
	log.Printf("INFO: execute %s", cmd)
	log.Printf("INFO: env  %s", env)

	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("kinit failed (%s): %w", strings.TrimSpace(stderr.String()), err)
	}

	if err := os.Chmod(outPath, 0o600); err != nil {
		return "", fmt.Errorf("chmod ccache: %w", err)
	}

	return outPath, nil
}
