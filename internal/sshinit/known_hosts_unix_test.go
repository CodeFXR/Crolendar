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
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("Dread #1 / RC Item 5: expected 2 audit records (intent + trusted), got %d:\n%s", len(lines), string(raw))
	}
	var intentRec, rec HostTrustAuditEntry
	if err := json.Unmarshal([]byte(lines[0]), &intentRec); err != nil {
		t.Fatalf("Dread #1: invalid JSONL intent entry: %v (raw=%q)", err, lines[0])
	}
	if err := json.Unmarshal([]byte(lines[1]), &rec); err != nil {
		t.Fatalf("Dread #1: invalid JSONL audit entry: %v (raw=%q)", err, lines[1])
	}
	if intentRec.Action != "known_hosts_trust_intent" || intentRec.Actor != "user:cli" || intentRec.Target != "ops@10.0.0.42" {
		t.Fatalf("RC Item 5: unexpected intent audit record: %+v", intentRec)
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

func TestRC3_Item5_AuditFirstOrderStrictModeBackupSymlinkRotationTombstone(t *testing.T) {
	tmp := t.TempDir()
	cfgBase := filepath.Join(tmp, "config")
	sshDir := filepath.Join(tmp, "ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", cfgBase)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tmp, "cache"))

	validB64 := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210fedcba9876543210"))
	makeInsp := func(kh string) HostKeyInspection {
		return HostKeyInspection{
			Target: "ops@10.0.0.77",
			Resolved: ResolvedSSHConfig{
				Target:   "ops@10.0.0.77",
				HostName: "10.0.0.77",
				Port:     22,
			},
			State:          HostKeyUnknown,
			KnownHostsPath: kh,
			Keys: []ScannedKey{
				{
					KeyType:     "ssh-ed25519",
					Fingerprint: "SHA256:RC3AuditOrderFingerprintXYZ",
					Line:        "10.0.0.77 ssh-ed25519 " + validB64,
				},
			},
		}
	}

	auditPath, err := ResolveHostTrustAuditPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(auditPath), 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Planted .1 backup symlink MUST fail closed BEFORE touching known_hosts.
	victim := filepath.Join(tmp, "backup_victim.txt")
	if err := os.WriteFile(victim, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, auditPath+".1"); err != nil {
		t.Fatal(err)
	}
	kh1 := filepath.Join(sshDir, "kh_symlink_backup")
	if err := TrustHostKeysWithActor(makeInsp(kh1), "user:cli"); err == nil {
		t.Fatal("RC Item 5: expected planted .1 symlink to fail closed")
	}
	if _, err := os.Stat(kh1); !os.IsNotExist(err) {
		t.Fatal("RC Item 5: known_hosts must NOT be written when .1 backup is a symlink")
	}
	_ = os.Remove(auditPath + ".1")

	// 2. Pre-existing 0644 audit file MUST be refused BEFORE touching known_hosts.
	if err := os.WriteFile(auditPath, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(auditPath, 0o644); err != nil {
		t.Fatal(err)
	}
	kh2 := filepath.Join(sshDir, "kh_perm_0644")
	if err := TrustHostKeysWithActor(makeInsp(kh2), "user:cli"); err == nil {
		t.Fatal("RC Item 5: expected pre-existing 0644 audit file to be refused")
	}
	if _, err := os.Stat(kh2); !os.IsNotExist(err) {
		t.Fatal("RC Item 5: known_hosts must NOT be written when audit file mode is 0644")
	}
	_ = os.Remove(auditPath)

	// 3. Rotation over 1 MiB MUST preserve .1 AND emit an audit_log_rotated tombstone first.
	big := make([]byte, maxHostTrustAuditBytes)
	for i := range big {
		big[i] = ' '
	}
	big[len(big)-1] = '\n'
	if err := os.WriteFile(auditPath, big, 0o600); err != nil {
		t.Fatal(err)
	}
	kh3 := filepath.Join(sshDir, "kh_rotated")
	if err := TrustHostKeysWithActor(makeInsp(kh3), "user:tui"); err != nil {
		t.Fatalf("RC Item 5: expected rotation trust to succeed: %v", err)
	}
	if _, err := os.Stat(auditPath + ".1"); err != nil {
		t.Fatalf("RC Item 5: expected rotated .1 archive to exist: %v", err)
	}
	afterRaw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	afterLines := strings.Split(strings.TrimSpace(string(afterRaw)), "\n")
	if len(afterLines) != 3 {
		t.Fatalf("RC Item 5: expected 3 lines after rotation (tombstone + intent + trusted), got %d:\n%s", len(afterLines), string(afterRaw))
	}
	var tomb HostTrustAuditEntry
	if err := json.Unmarshal([]byte(afterLines[0]), &tomb); err != nil {
		t.Fatal(err)
	}
	if tomb.Action != "audit_log_rotated" || tomb.RotatedTo != hostTrustAuditFilename+".1" || tomb.PreviousBytes != maxHostTrustAuditBytes {
		t.Fatalf("RC Item 5: unexpected rotation tombstone: %+v", tomb)
	}

	// 4. Failed known_hosts write records known_hosts_trust_intent followed by known_hosts_trust_failed.
	_ = os.Remove(auditPath)
	_ = os.Remove(auditPath + ".1")
	khSym := filepath.Join(sshDir, "kh_symlink")
	if err := os.Symlink(victim, khSym); err != nil {
		t.Fatal(err)
	}
	if err := TrustHostKeysWithActor(makeInsp(khSym), "user:cli"); err == nil {
		t.Fatal("expected symlinked known_hosts to fail")
	}
	failRaw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	failLines := strings.Split(strings.TrimSpace(string(failRaw)), "\n")
	if len(failLines) != 2 {
		t.Fatalf("RC Item 5: expected intent + failed records when known_hosts fails, got %d:\n%s", len(failLines), string(failRaw))
	}
	var r0, r1 HostTrustAuditEntry
	_ = json.Unmarshal([]byte(failLines[0]), &r0)
	_ = json.Unmarshal([]byte(failLines[1]), &r1)
	if r0.Action != "known_hosts_trust_intent" || r1.Action != "known_hosts_trust_failed" {
		t.Fatalf("RC Item 5: expected intent then failed actions, got %q then %q", r0.Action, r1.Action)
	}
}

func TestR2_CompletionAuditFailureSoftWarnsAndRetryIsIdempotent(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tmp, "cache"))
	sshDir := filepath.Join(tmp, "ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}

	validB64 := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	otherB64 := base64.StdEncoding.EncodeToString([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
	kh := filepath.Join(sshDir, "known_hosts")
	insp := HostKeyInspection{
		Target: "ops@10.0.0.88",
		Resolved: ResolvedSSHConfig{
			Target:   "ops@10.0.0.88",
			HostName: "10.0.0.88",
			Port:     22,
		},
		State:          HostKeyUnknown,
		KnownHostsPath: kh,
		Keys: []ScannedKey{{
			KeyType:     "ssh-ed25519",
			Fingerprint: "SHA256:R2CompletionAuditTestFP123",
			Line:        "10.0.0.88 ssh-ed25519 " + validB64,
		}},
	}

	// Simulate post-mutation completion-audit failure: intent write (#1) succeeds,
	// completion write (#2) fails with disk-full error.
	origFn := appendHostTrustAuditLineFn
	t.Cleanup(func() { appendHostTrustAuditLineFn = origFn })
	callCount := 0
	appendHostTrustAuditLineFn = func(path string, line []byte) error {
		callCount++
		if callCount == 2 {
			return os.ErrPermission
		}
		return origFn(path, line)
	}

	warn, err := TrustHostKeysWithActorResult(insp, "user:cli")
	if err != nil {
		t.Fatalf("R2: post-mutation completion audit failure must soft-warn success, got err: %v", err)
	}
	if warn == "" || !strings.Contains(warn, "completion audit") {
		t.Fatalf("R2: expected visible completion-audit warning, got %q", warn)
	}
	khBytes1, err := os.ReadFile(kh)
	if err != nil || !strings.Contains(string(khBytes1), validB64) {
		t.Fatalf("R2: expected known_hosts updated with trusted key: err=%v content=%q", err, string(khBytes1))
	}

	// Retry once audit writer recovers: MUST succeed idempotently without duplicating known_hosts lines!
	appendHostTrustAuditLineFn = origFn
	warn2, err := TrustHostKeysWithActorResult(insp, "user:cli")
	if err != nil || warn2 != "" {
		t.Fatalf("R2: idempotent retry failed: warn=%q err=%v", warn2, err)
	}
	khBytes2, err := os.ReadFile(kh)
	if err != nil {
		t.Fatal(err)
	}
	if string(khBytes2) != string(khBytes1) {
		t.Fatalf("R2: idempotent retry modified/duplicated known_hosts:\nbefore:\n%s\nafter:\n%s", string(khBytes1), string(khBytes2))
	}
	auditPath, err := ResolveHostTrustAuditPath()
	if err != nil {
		t.Fatal(err)
	}
	auditRaw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditRaw), `"known_hosts_trust_intent"`) || !strings.Contains(string(auditRaw), `"known_hosts_trusted"`) {
		t.Fatalf("R2: expected durable intent + trusted entries after retry:\n%s", string(auditRaw))
	}

	// Conflicting key for the same host MUST still refuse (TR-1 — never overwrite).
	conflictInsp := insp
	conflictInsp.Keys = []ScannedKey{{
		KeyType:     "ssh-ed25519",
		Fingerprint: "SHA256:R2ConflictKeyFP999",
		Line:        "10.0.0.88 ssh-ed25519 " + otherB64,
	}}
	if _, err := TrustHostKeysWithActorResult(conflictInsp, "user:cli"); err == nil {
		t.Fatal("R2/TR-1: expected conflicting key for existing host in known_hosts to fail closed")
	}
}

func TestR2_RevokedAndCertAuthorityMarkerLinesRefuseIdempotentTrust(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tmp, "cache"))
	sshDir := filepath.Join(tmp, "ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}

	validB64 := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	makeInsp := func(kh string) HostKeyInspection {
		return HostKeyInspection{
			Target: "ops@10.0.0.99",
			Resolved: ResolvedSSHConfig{
				Target:   "ops@10.0.0.99",
				HostName: "10.0.0.99",
				Port:     22,
			},
			State:          HostKeyUnknown,
			KnownHostsPath: kh,
			Keys: []ScannedKey{{
				KeyType:     "ssh-ed25519",
				Fingerprint: "SHA256:R2MarkerRefusalTestFP456",
				Line:        "10.0.0.99 ssh-ed25519 " + validB64,
			}},
		}
	}

	for _, marker := range []string{"@revoked", "@cert-authority"} {
		t.Run("plain_"+strings.TrimPrefix(marker, "@"), func(t *testing.T) {
			kh := filepath.Join(sshDir, "known_hosts_"+strings.TrimPrefix(marker, "@"))
			origContent := marker + " 10.0.0.99 ssh-ed25519 " + validB64 + "\n"
			if err := os.WriteFile(kh, []byte(origContent), 0o600); err != nil {
				t.Fatal(err)
			}
			auditPath, err := ResolveHostTrustAuditPath()
			if err != nil {
				t.Fatal(err)
			}
			_ = os.Remove(auditPath)

			_, err = TrustHostKeysWithActorResult(makeInsp(kh), "user:cli")
			if err == nil {
				t.Fatalf("R2: identical %s line must refuse trust (not no-op succeed)", marker)
			}
			if !strings.Contains(err.Error(), marker) {
				t.Fatalf("R2: expected error mentioning %s, got: %v", marker, err)
			}
			gotKH, readErr := os.ReadFile(kh)
			if readErr != nil || string(gotKH) != origContent {
				t.Fatalf("R2: known_hosts must remain unchanged after %s refusal", marker)
			}
			auditRaw, readErr := os.ReadFile(auditPath)
			if readErr != nil {
				t.Fatalf("expected audit log to exist: %v", readErr)
			}
			if strings.Contains(string(auditRaw), `"known_hosts_trusted"`) {
				t.Fatalf("R2: must never write known_hosts_trusted for %s entry:\n%s", marker, string(auditRaw))
			}
			if !strings.Contains(string(auditRaw), `"known_hosts_trust_failed"`) {
				t.Fatalf("R2: expected known_hosts_trust_failed for %s entry:\n%s", marker, string(auditRaw))
			}
		})
	}

	t.Run("hashed_revoked", func(t *testing.T) {
		kh := filepath.Join(sshDir, "known_hosts_hashed_revoked")
		origContent := "@revoked |1|salt=|hash= ssh-ed25519 " + validB64 + "\n"
		if err := os.WriteFile(kh, []byte(origContent), 0o600); err != nil {
			t.Fatal(err)
		}
		origRunner := knownHostsHashCheckRunner
		t.Cleanup(func() { knownHostsHashCheckRunner = origRunner })
		knownHostsHashCheckRunner = func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, int, error) {
			return []byte("# Host 10.0.0.99 found: line 1\n" + origContent), nil, 0, nil
		}
		_, err := TrustHostKeysWithActorResult(makeInsp(kh), "user:cli")
		if err == nil || !strings.Contains(err.Error(), "@revoked") {
			t.Fatalf("R2: hashed @revoked line must fail closed, got: %v", err)
		}
	})
}
