package mcpserver

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	var cleanupDir string
	if os.Getenv("XDG_CONFIG_HOME") == "" {
		if dir, err := os.MkdirTemp("", "crolendar-mcp-test-xdg-*"); err == nil {
			_ = os.Setenv("XDG_CONFIG_HOME", dir)
			cleanupDir = dir
		}
	}
	code := m.Run()
	if cleanupDir != "" {
		_ = os.RemoveAll(cleanupDir)
	}
	os.Exit(code)
}
