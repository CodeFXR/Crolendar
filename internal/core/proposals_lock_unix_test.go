//go:build unix

package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAuditG03_ProposalsLockRefusesSymlinkAndWorldWritableDir(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "crolendar")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	propPath := filepath.Join(cfgDir, "proposals.json")
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockLink := filepath.Join(cfgDir, ".proposals.json.lock")
	if err := os.Symlink(victim, lockLink); err != nil {
		t.Fatal(err)
	}

	if _, err := acquireProposalsFileLock(propPath); err == nil {
		t.Fatal("G-03 expected acquireProposalsFileLock to refuse symlinked lock file")
	}

	// World-writable parent directory must also be refused.
	_ = os.Remove(lockLink)
	if err := os.Chmod(cfgDir, 0o777); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(cfgDir, 0o700)
	if _, err := acquireProposalsFileLock(propPath); err == nil {
		t.Fatal("G-03 expected acquireProposalsFileLock to refuse world-writable config directory")
	}
}
