package main

import (
	"bytes"
	"fmt"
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

	cmd := exec.Command("kinit", principal)
	cmd.Stdin = strings.NewReader(password + "\n")

	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Env = append(os.Environ(), fmt.Sprintf("KRB5CCNAME=FILE:%s", outPath))

	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("kinit failed (%s): %w", strings.TrimSpace(stderr.String()), err)
	}

	if err := os.Chmod(outPath, 0o600); err != nil {
		return "", fmt.Errorf("chmod ccache: %w", err)
	}

	return outPath, nil
}
