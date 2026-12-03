//go:build unix

package core

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestConfigUnixPermissionsSymlinkFIFOAndWorldWritableGuards(t *testing.T) {
	dir := privateTempDir(t)
	cfgDir := filepath.Join(dir, "crolendar")
	cfgPath := filepath.Join(cfgDir, "config.json")

	// 1. Atomic save creates 0700 dir, 0600 file, and leaves no stray temp files.
	if err := SaveConfig(cfgPath, map[JobKey]JobOverride{
		{Source: "cron", ID: "j1"}: {Alias: "Safe", HasAlias: true, Color: "#0052D4"},
	}); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}
	dirInfo, err := os.Stat(cfgDir)
	if err != nil {
		t.Fatalf("stat cfgDir failed: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm&0o077 != 0 {
		t.Fatalf("expected private 0700 config dir, got %04o", perm)
	}
	fileInfo, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("stat cfgPath failed: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 config file, got %04o", perm)
	}
	entries, err := os.ReadDir(cfgDir)
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "config.json" {
		t.Fatalf("expected only config.json with no leftover temp files, got %v", entries)
	}

	// 2. Own-group-writable (0664, e.g. Debian/Ubuntu/Fedora UPG umask 0002) loads with a
	// non-fatal warning and atomic save replaces it with strict 0600; world-writable (0666)
	// and other-group-writable files remain strictly refused on both load and save.
	if err := os.Chmod(cfgPath, 0o664); err != nil {
		t.Fatalf("chmod 0664 failed: %v", err)
	}
	if _, warns, err := LoadConfig(cfgPath); err != nil || len(warns) == 0 || !strings.Contains(warns[0], "group-writable") {
		t.Fatalf("expected 0664 same-group config file to load with group-writable warning, got warns=%v err=%v", warns, err)
	}
	if err := SaveConfig(cfgPath, map[JobKey]JobOverride{
		{Source: "cron", ID: "j1"}: {Alias: "Safe", HasAlias: true, Color: "#0052D4"},
	}); err != nil {
		t.Fatalf("expected 0664 same-group config file to allow atomic save tightening to 0600, got %v", err)
	}
	if fi, err := os.Stat(cfgPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected saved file to be tightened to 0600, got err=%v perm=%v", err, fi.Mode().Perm())
	}
	// Verify other-group 0664 and world-writable 0666 policy directly.
	if gw, err := checkPrivateFileOwnershipAndMode(0o100664, 1000, 1000, 1000, 1000, "to read"); err != nil || !gw {
		t.Fatalf("expected own-group 0664 allowed with groupWritable=true, got gw=%v err=%v", gw, err)
	}
	if _, err := checkPrivateFileOwnershipAndMode(0o100664, 1000, 2000, 1000, 1000, "to read"); err == nil || !strings.Contains(err.Error(), "another group") {
		t.Fatalf("expected other-group 0664 refused, got %v", err)
	}
	if _, err := checkPrivateFileOwnershipAndMode(0o100666, 1000, 1000, 1000, 1000, "to read"); err == nil || !strings.Contains(err.Error(), "world-writable") {
		t.Fatalf("expected world-writable 0666 refused, got %v", err)
	}
	if err := os.Chmod(cfgPath, 0o666); err != nil {
		t.Fatalf("chmod 0666 failed: %v", err)
	}
	if _, _, err := LoadConfig(cfgPath); err == nil || !strings.Contains(err.Error(), "world-writable") {
		t.Fatalf("expected world-writable config file to be rejected on load, got %v", err)
	}
	if err := SaveConfig(cfgPath, map[JobKey]JobOverride{}); err == nil || !strings.Contains(err.Error(), "world-writable") {
		t.Fatalf("expected world-writable config file to be rejected on save, got %v", err)
	}
	if err := os.Chmod(cfgPath, 0o600); err != nil {
		t.Fatalf("restore 0600 failed: %v", err)
	}

	// 2b. Group-writable (0770) same-primary-group directory (e.g., Debian/Ubuntu UPG umask 0002)
	// loads with a non-fatal warning and allows saving a strict 0600 file; world-writable (0777)
	// config directories are strictly refused on both load and save.
	if err := os.Chmod(cfgDir, 0o770); err != nil {
		t.Fatalf("chmod dir 0770 failed: %v", err)
	}
	// First-run missing config file inside a 0770 same-group dir still surfaces the UPG warning.
	if _, warns, err := LoadConfig(filepath.Join(cfgDir, "missing.json")); err != nil || len(warns) == 0 || !strings.Contains(warns[0], "group-writable") {
		t.Fatalf("expected missing config in 0770 same-group dir to surface group-writable warning, got warns=%v err=%v", warns, err)
	}
	if _, warns, err := LoadConfig(cfgPath); err != nil || len(warns) == 0 || !strings.Contains(warns[0], "group-writable") {
		t.Fatalf("expected 0770 same-group config dir to load with group-writable warning, got warns=%v err=%v", warns, err)
	}
	if err := SaveConfig(cfgPath, map[JobKey]JobOverride{
		{Source: "cron", ID: "j1"}: {Alias: "Safe", HasAlias: true, Color: "#0052D4"},
	}); err != nil {
		t.Fatalf("expected 0770 same-group config dir to allow saving strict 0600 file, got %v", err)
	}
	if err := os.Chmod(cfgDir, 0o777); err != nil {
		t.Fatalf("chmod dir 0777 failed: %v", err)
	}
	if _, _, err := LoadConfig(cfgPath); err == nil || !strings.Contains(err.Error(), "world-writable") {
		t.Fatalf("expected world-writable config dir to be rejected on load, got %v", err)
	}
	if err := SaveConfig(cfgPath, map[JobKey]JobOverride{}); err == nil || !strings.Contains(err.Error(), "world-writable") {
		t.Fatalf("expected world-writable config dir to be rejected on save, got %v", err)
	}
	if err := os.Chmod(cfgDir, 0o700); err != nil {
		t.Fatalf("restore dir 0700 failed: %v", err)
	}

	// 3. Reject symlinked config file on both load and save without touching target.
	target := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(target, []byte("DO_NOT_TOUCH"), 0o600); err != nil {
		t.Fatalf("write target failed: %v", err)
	}
	symCfg := filepath.Join(dir, "sym_config.json")
	if err := os.Symlink(target, symCfg); err != nil {
		t.Fatalf("symlink failed: %v", err)
	}
	if _, _, err := LoadConfig(symCfg); err == nil {
		t.Fatalf("expected LoadConfig to reject symlinked config file")
	}
	if err := SaveConfig(symCfg, map[JobKey]JobOverride{
		{Source: "cron", ID: "j1"}: {Alias: "X", HasAlias: true, Color: "#111111"},
	}); err == nil {
		t.Fatalf("expected SaveConfig to reject symlinked config file")
	}
	targetData, _ := os.ReadFile(target)
	if string(targetData) != "DO_NOT_TOUCH" {
		t.Fatalf("symlink target was modified: %q", string(targetData))
	}

	// 4. Reject symlinked parent config directory on both load and save.
	realDir := filepath.Join(dir, "real_dir")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatalf("mkdir realDir failed: %v", err)
	}
	symDir := filepath.Join(dir, "sym_dir")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatalf("symlink dir failed: %v", err)
	}
	symDirCfg := filepath.Join(symDir, "config.json")
	if err := os.WriteFile(filepath.Join(realDir, "config.json"), []byte(`{"version":1,"overrides":[]}`), 0o600); err != nil {
		t.Fatalf("write real config failed: %v", err)
	}
	if _, _, err := LoadConfig(symDirCfg); err == nil {
		t.Fatalf("expected LoadConfig to reject symlinked parent directory")
	}
	if err := SaveConfig(symDirCfg, map[JobKey]JobOverride{}); err == nil {
		t.Fatalf("expected SaveConfig to reject symlinked parent directory")
	}

	// 5. Reject FIFO (named pipe) at config path without blocking.
	fifoPath := filepath.Join(dir, "config.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo failed: %v", err)
	}
	if _, _, err := LoadConfig(fifoPath); err == nil {
		t.Fatalf("expected LoadConfig to reject FIFO without blocking")
	}
	if err := SaveConfig(fifoPath, map[JobKey]JobOverride{}); err == nil {
		t.Fatalf("expected SaveConfig to reject FIFO without blocking")
	}

	// 6. Reject directory at config path.
	dirAsFile := filepath.Join(dir, "dir_as_config")
	if err := os.Mkdir(dirAsFile, 0o700); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	if _, _, err := LoadConfig(dirAsFile); err == nil {
		t.Fatalf("expected LoadConfig to reject directory path")
	}
	if err := SaveConfig(dirAsFile, map[JobKey]JobOverride{}); err == nil {
		t.Fatalf("expected SaveConfig to reject directory path")
	}
}
