//go:build unix

package sshinit

import (
	"context"
	"encoding/base64"
	"encoding/json"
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
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))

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

func TestPreV030_Dread1_TrustHostKeysWritesDurableAuditRecordAndRefusesSymlinkAudit(t *testing.T) {
	tmp := t.TempDir()
	cfgBase := filepath.Join(tmp, "config")
	sshDir := filepath.Join(tmp, "ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", cfgBase)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tmp, "cache"))

	validB64 := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	kh := filepath.Join(sshDir, "known_hosts")
	insp := HostKeyInspection{
		Target: "ops@10.0.0.42",
		Resolved: ResolvedSSHConfig{
			Target:   "ops@10.0.0.42",
			HostName: "10.0.0.42",
			Port:     22,
		},
		State:          HostKeyUnknown,
		KnownHostsPath: kh,
		Keys: []ScannedKey{
			{
				KeyType:     "ssh-ed25519",
				Fingerprint: "SHA256:AuditTestFingerprintEd25519ABC123",
				Line:        "10.0.0.42 ssh-ed25519 " + validB64,
			},
		},
	}

	if err := TrustHostKeysWithActor(insp, "user:cli"); err != nil {
		t.Fatalf("Dread #1: TrustHostKeysWithActor failed: %v", err)
	}

	auditPath, err := ResolveHostTrustAuditPath()
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(auditPath)
	if err != nil {
		t.Fatalf("Dread #1: expected host_trust_audit.jsonl to exist: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("Dread #1: expected 0600 permissions on audit file, got %o", info.Mode().Perm())
	}
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var rec HostTrustAuditEntry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &rec); err != nil {
		t.Fatalf("Dread #1: invalid JSONL audit entry: %v (raw=%q)", err, string(raw))
	}
	if rec.Action != "known_hosts_trusted" || rec.Actor != "user:cli" || rec.Target != "ops@10.0.0.42" ||
		rec.HostPattern != "10.0.0.42" || rec.KeyCount != 1 || len(rec.Keys) != 1 ||
		rec.Keys[0].Fingerprint != "SHA256:AuditTestFingerprintEd25519ABC123" || rec.Timestamp == "" {
		t.Fatalf("Dread #1: unexpected audit record: %+v", rec)
	}
	// Must never log raw key material (only type + SHA-256 fingerprint).
	if strings.Contains(string(raw), validB64) {
		t.Fatalf("Dread #1: audit log must not include raw base64 key material")
	}

	// Symlinked audit target MUST fail closed BEFORE modifying known_hosts.
	kh2 := filepath.Join(sshDir, "known_hosts_2")
	victim := filepath.Join(tmp, "victim.txt")
	if err := os.WriteFile(victim, []byte("untouched\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(auditPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, auditPath); err != nil {
		t.Fatal(err)
	}
	insp2 := insp
	insp2.KnownHostsPath = kh2
	if err := TrustHostKeysWithActor(insp2, "user:tui"); err == nil {
		t.Fatal("Dread #1: expected symlinked host_trust_audit.jsonl to fail closed")
	}
	if _, err := os.Stat(kh2); !os.IsNotExist(err) {
		t.Fatalf("Dread #1: known_hosts should not have been created when audit target is a symlink")
	}
	victimAfter, _ := os.ReadFile(victim)
	if string(victimAfter) != "untouched\n" {
		t.Fatalf("Dread #1: symlink victim modified: %q", string(victimAfter))
	}
}
