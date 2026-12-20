//go:build unix

package sshinit

import (
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditR2_F3_HashedKnownHostsFailsClosedOnMissingSSHKeygenAndNoSSHDirLock(t *testing.T) {
	tmp := t.TempDir()
	sshDir := filepath.Join(tmp, "ssh")
	cacheDir := filepath.Join(tmp, "cache")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CACHE_HOME", cacheDir)

	validB64 := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

	// (a) Hashed known_hosts MUST fail closed when ssh-keygen is missing (exec.ErrNotFound).
	khHashed := filepath.Join(sshDir, "known_hosts_hashed")
	if err := os.WriteFile(khHashed, []byte("|1|c2FsdA==|aGFzaA== ssh-ed25519 "+validB64+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	origRunner := knownHostsHashCheckRunner
	t.Cleanup(func() { knownHostsHashCheckRunner = origRunner })
	knownHostsHashCheckRunner = func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, int, error) {
		return nil, nil, -1, exec.ErrNotFound
	}
	hashedInsp := HostKeyInspection{
		Target: "192.168.1.99",
		Resolved: ResolvedSSHConfig{
			Target:   "192.168.1.99",
			HostName: "192.168.1.99",
			Port:     22,
		},
		State:          HostKeyUnknown,
		KnownHostsPath: khHashed,
		Keys: []ScannedKey{{
			KeyType:     "ssh-ed25519",
			Fingerprint: "SHA256:abcdef0123456789ABCDEF0123456789",
			Line:        "192.168.1.99 ssh-ed25519 " + validB64,
		}},
	}
	if err := TrustHostKeys(hashedInsp); err == nil {
		t.Fatal("F3: expected TrustHostKeys to fail closed when ssh-keygen is missing on hashed known_hosts")
	}

	// (b) Normal append places lock file outside ~/.ssh (in XDG_CACHE_HOME/crolendar/locks),
	// leaving zero .known_hosts.crolendar.lock dotfile inside sshDir.
	khClean := filepath.Join(sshDir, "known_hosts")
	cleanInsp := hashedInsp
	cleanInsp.KnownHostsPath = khClean
	if err := TrustHostKeys(cleanInsp); err != nil {
		t.Fatalf("unexpected TrustHostKeys error on clean known_hosts: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sshDir, ".known_hosts.crolendar.lock")); !os.IsNotExist(err) {
		t.Fatalf("expected no lock dotfile left inside ssh dir, stat err=%v", err)
	}

	// (c) Group-writable lock file (0620) must always be refused.
	if err := checkLockFileOwnershipAndMode(0o100620, 1000, 1000, "known_hosts"); err == nil || !strings.Contains(err.Error(), "group-writable") {
		t.Fatalf("expected 0620 lock file to be rejected as group-writable, got: %v", err)
	}

	// (d) Even when XDG_CACHE_HOME/XDG_CONFIG_HOME/HOME are unset, lock falls back to
	// private os.TempDir()/crolendar-locks-<uid> and NEVER writes a lock inside sshDir (F3).
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	tmpLocks := filepath.Join(tmp, "tmpdir")
	if err := os.MkdirAll(tmpLocks, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmpLocks)
	khNoXDG := filepath.Join(sshDir, "known_hosts_no_xdg")
	noXDGInsp := cleanInsp
	noXDGInsp.KnownHostsPath = khNoXDG
	if err := TrustHostKeys(noXDGInsp); err != nil {
		t.Fatalf("F3: expected TrustHostKeys with unset XDG/HOME to use private temp lock dir, got: %v", err)
	}
	entries, err := os.ReadDir(sshDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".lock") {
			t.Fatalf("F3: unexpected lock file written inside ssh dir: %s", e.Name())
		}
	}
}
