//go:build unix

package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditR2_ProposalsLockRejectsGroupWritable(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	propPath := filepath.Join(dir, "proposals.json")
	lockPath := filepath.Join(dir, ".proposals.json.lock")
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// Explicitly grant group-write even though the lock is owned by our own group.
	if err := os.Chmod(lockPath, 0o620); err != nil {
		t.Fatal(err)
	}
	unlock, err := acquireProposalsFileLock(propPath)
	if err == nil {
		unlock()
		t.Fatal("expected group-writable 0620 proposals lock file to be rejected")
	}
	if !strings.Contains(err.Error(), "group-writable") {
		t.Fatalf("expected group-writable error, got: %v", err)
	}
}
