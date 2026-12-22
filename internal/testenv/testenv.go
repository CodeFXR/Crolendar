package testenv

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// RunIsolatedXDG unconditionally redirects XDG_CONFIG_HOME to a fresh temp
// directory before running m, failing loudly if isolation cannot be created
// (R-1). It ignores any preset XDG_CONFIG_HOME in the caller environment so
// `go test` can never pollute a user's real ~/.config/crolendar/security_audit.jsonl.
func RunIsolatedXDG(m *testing.M, pkgTag string) {
	cleanTag := strings.TrimSpace(pkgTag)
	if cleanTag == "" {
		cleanTag = "pkg"
	}
	dir, err := os.MkdirTemp("", "crolendar-"+cleanTag+"-test-xdg-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "FATAL: failed to create isolated XDG_CONFIG_HOME temp dir for %s tests: %v\n", cleanTag, err)
		os.Exit(1)
	}
	if err := os.Setenv("XDG_CONFIG_HOME", dir); err != nil {
		_ = os.RemoveAll(dir)
		fmt.Fprintf(os.Stderr, "FATAL: failed to set isolated XDG_CONFIG_HOME for %s tests: %v\n", cleanTag, err)
		os.Exit(1)
	}
	// Verify the effective directory is really our temp directory.
	if got := filepath.Clean(os.Getenv("XDG_CONFIG_HOME")); got != filepath.Clean(dir) {
		_ = os.RemoveAll(dir)
		fmt.Fprintf(os.Stderr, "FATAL: XDG_CONFIG_HOME isolation check failed (got %q, want %q)\n", got, dir)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
