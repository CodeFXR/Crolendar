package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestDreadLedgerWave0_ChainRotationTamperAndStrictVerifier(t *testing.T) {
	tmp := t.TempDir()
	auditPath := filepath.Join(tmp, "security_audit.jsonl")
	l := NewSecurityAuditLogger(auditPath)
	l.maxFileBytes = 1700 // triggers exactly one rotation across 4 records (~520B each)

	// Emit events across multiple channels including verified vs unverified MCP client_label.
	inputs := []SecurityAuditInput{
		{
			Event:             AuditEventProposalCreated,
			Outcome:           AuditOutcomeSuccess,
			Channel:           AuditChannelMCP,
			ClientLabel:       "claude-code-client",
			TargetRef:         "proposal:prop-1",
			ContentHashPrefix: "abcdef0123456789",
		},
		{
			Event:             AuditEventProposalApproved,
			Outcome:           AuditOutcomeSuccess,
			Channel:           AuditChannelCLI,
			TargetRef:         "proposal:prop-1",
			ContentHashPrefix: "abcdef012345",
		},
		{
			Event:             AuditEventProposalExported,
			Outcome:           AuditOutcomeSuccess,
			Channel:           AuditChannelCLI,
			TargetRef:         "proposal:prop-1",
			ReasonCode:        "force_drift",
			ForceDrift:        true,
			ContentHashPrefix: "abcdef012345",
		},
		{
			Event:      AuditEventCLITTYDenied,
			Outcome:    AuditOutcomeDenied,
			Channel:    AuditChannelInbox,
			TargetRef:  "proposal:prop-2",
			ReasonCode: "non_tty",
		},
	}
	for i, in := range inputs {
		if err := l.Emit(in); err != nil {
			t.Fatalf("emit %d failed: %v", i, err)
		}
	}

	// Rotation must have occurred, producing .1 + active file forming ONE unbroken chain.
	if _, err := os.Stat(auditPath + ".1"); err != nil {
		t.Fatalf("expected rotated .1 archive to exist: %v", err)
	}
	res, err := VerifySecurityAuditLog(auditPath)
	if err != nil {
		t.Fatalf("VerifySecurityAuditLog failed on valid rotated chain: %v", err)
	}
	if res.FilesChecked != 2 {
		t.Fatalf("expected 2 files verified (.1 + active), got %+v", res)
	}
	if res.EventsVerified <= len(inputs) {
		t.Fatalf("expected events + rotation tombstone(s), got %+v", res)
	}
	if res.FirstSeq != 1 || res.TruncatedHistory {
		t.Fatalf("expected unbroken chain from seq 1, got %+v", res)
	}

	// Verify MCP client_label always pairs with client_label_unverified: true.
	b1, _ := os.ReadFile(auditPath + ".1")
	b2, _ := os.ReadFile(auditPath)
	combined := string(b1) + "\n" + string(b2)
	if !strings.Contains(combined, `"client_label":"claude-code-client"`) || !strings.Contains(combined, `"client_label_unverified":true`) {
		t.Fatalf("expected self-asserted MCP client_label marked unverified:\n%s", combined)
	}

	// Tamper 1: modify one byte in the active file -> verifier MUST detect entry_hash mismatch.
	tampered := strings.Replace(string(b2), `"non_tty"`, `"yes_tty"`, 1)
	if tampered == string(b2) {
		t.Fatal("test setup: expected non_tty in active file")
	}
	if err := os.WriteFile(auditPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySecurityAuditLog(auditPath); err == nil || !strings.Contains(err.Error(), "entry_hash mismatch") {
		t.Fatalf("expected entry_hash mismatch after tampering, got: %v", err)
	}

	// Tamper 2: unknown schema_version -> strict consumer MUST reject.
	badVer := filepath.Join(tmp, "bad_version.jsonl")
	rawLine := strings.Split(strings.TrimSpace(string(b1)), "\n")[0]
	badVerLine := strings.Replace(rawLine, `"schema_version":1`, `"schema_version":2`, 1)
	if err := os.WriteFile(badVer, []byte(badVerLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySecurityAuditLog(badVer); err == nil || !strings.Contains(err.Error(), "unsupported schema_version") {
		t.Fatalf("expected unsupported schema_version rejection, got: %v", err)
	}

	// Tamper 3: unknown extra field -> strict consumer MUST reject.
	extraField := filepath.Join(tmp, "extra_field.jsonl")
	extraLine := strings.Replace(rawLine, `"schema_version":1`, `"schema_version":1,"injected":"x"`, 1)
	if err := os.WriteFile(extraField, []byte(extraLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySecurityAuditLog(extraField); err == nil {
		t.Fatal("expected strict verifier to reject unknown extra field")
	}

	// Tamper 4: duplicate JSON key -> strict consumer MUST reject.
	dupKey := filepath.Join(tmp, "dup_key.jsonl")
	dupLine := strings.Replace(rawLine, `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1)
	if err := os.WriteFile(dupKey, []byte(dupLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySecurityAuditLog(dupKey); err == nil {
		t.Fatal("expected strict verifier to reject duplicate JSON keys")
	}
}

func TestDreadLedgerWave0_SecretCanariesControlsMalformedOptionalAndOverflow(t *testing.T) {
	tmp := t.TempDir()
	auditPath := filepath.Join(tmp, "security_audit.jsonl")
	l := NewSecurityAuditLogger(auditPath)

	// 1. Secret canaries passed into optional fields MUST be excluded (never written)
	// while still emitting the minimal safe security event with context_status=optional_context_invalid.
	secretCanary := "ghp_SUPERSECRETTOKEN1234567890"
	if err := l.Emit(SecurityAuditInput{
		Event:       AuditEventProposalCreated,
		Outcome:     AuditOutcomeSuccess,
		Channel:     AuditChannelMCP,
		ClientLabel: "Bearer " + secretCanary,
		TargetRef:   "https://admin:hunter2@db.internal/prod",
		ReasonCode:  "invalid space reason!",
	}); err != nil {
		t.Fatalf("expected minimal safe event emission despite invalid optional fields: %v", err)
	}

	// 2. CR/LF, ANSI escapes, and bidi/C1 Unicode controls MUST be neutralized into one valid JSONL line.
	if err := l.Emit(SecurityAuditInput{
		Event:      AuditEventSSHPollFailed,
		Outcome:    AuditOutcomeFailure,
		Channel:    AuditChannelTUI,
		TargetRef:  "host:prod-1\r\n{\"fake\":true}\x1b[31m\u202eevil",
		ReasonCode: "host_key_changed",
	}); err != nil {
		t.Fatalf("emit control-injection fixture failed: %v", err)
	}

	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	for _, forbidden := range []string{secretCanary, "hunter2", "\x1b", "\u202e", `"fake":true`} {
		if strings.Contains(content, forbidden) {
			t.Fatalf("Wave 0 safety violation: forbidden canary/control %q leaked into audit log:\n%s", forbidden, content)
		}
	}
	lines := strings.Split(strings.TrimSpace(content), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected exactly 2 JSONL lines (no newline injection), got %d:\n%s", len(lines), content)
	}
	var rec0 SecurityAuditRecord
	if err := json.Unmarshal([]byte(lines[0]), &rec0); err != nil {
		t.Fatal(err)
	}
	if rec0.ContextStatus != AuditContextInvalid || rec0.ClientLabel != "" || rec0.TargetRef != "" {
		t.Fatalf("expected invalid optional context omitted cleanly, got %+v", rec0)
	}

	// 3. Unknown event name MUST fail closed and increment schemaErrors without touching the file.
	if err := l.Emit(SecurityAuditInput{
		Event:   "not.in.catalog",
		Outcome: AuditOutcomeSuccess,
		Channel: AuditChannelCLI,
	}); err == nil {
		t.Fatal("expected unknown catalog event to be rejected")
	}
	h := l.Health()
	if h.Written != 2 || h.SchemaErrors != 1 || h.Dropped != 1 || h.LastErrorCode != "schema_invalid" {
		t.Fatalf("unexpected health counters: %+v", h)
	}

	if _, err := VerifySecurityAuditLog(auditPath); err != nil {
		t.Fatalf("log should remain valid after rejected schema event: %v", err)
	}
}

func TestDreadLedgerWave0_SymlinkPermissiveModeAndConcurrentWriters(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission/symlink checks apply on Unix")
	}
	tmp := t.TempDir()

	// 1. Symlinked audit file MUST be refused and increment non-recursive health counters.
	victim := filepath.Join(tmp, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symAudit := filepath.Join(tmp, "sym_audit.jsonl")
	if err := os.Symlink(victim, symAudit); err != nil {
		t.Fatal(err)
	}
	lSym := NewSecurityAuditLogger(symAudit)
	if err := lSym.Emit(SecurityAuditInput{
		Event:   AuditEventCLITTYDenied,
		Outcome: AuditOutcomeDenied,
		Channel: AuditChannelCLI,
	}); err == nil {
		t.Fatal("expected symlinked audit log to be refused")
	}
	if h := lSym.Health(); h.WriteErrors != 1 || h.LastErrorCode != "symlink_refused" {
		t.Fatalf("expected symlink_refused health counter, got %+v", h)
	}
	gotVictim, _ := os.ReadFile(victim)
	if string(gotVictim) != "keep\n" {
		t.Fatalf("symlink victim was modified: %q", string(gotVictim))
	}

	// 2. Permissive 0644 file MUST be refused.
	permAudit := filepath.Join(tmp, "perm_audit.jsonl")
	if err := os.WriteFile(permAudit, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(permAudit, 0o644); err != nil {
		t.Fatal(err)
	}
	lPerm := NewSecurityAuditLogger(permAudit)
	if err := lPerm.Emit(SecurityAuditInput{
		Event:   AuditEventConfigWritePaused,
		Outcome: AuditOutcomeDenied,
		Channel: AuditChannelTUI,
	}); err == nil {
		t.Fatal("expected 0644 audit file to be refused")
	}
	if h := lPerm.Health(); h.WriteErrors != 1 || h.LastErrorCode != "mode_or_owner_refused" {
		t.Fatalf("expected mode_or_owner_refused health counter, got %+v", h)
	}

	// 3. Concurrent goroutines writing to the same log MUST preserve an unbroken chain.
	concAudit := filepath.Join(tmp, "conc_audit.jsonl")
	lConc := NewSecurityAuditLogger(concAudit)
	const workers = 6
	const perWorker = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers*perWorker)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				if err := lConc.Emit(SecurityAuditInput{
					Event:      AuditEventProposalCreated,
					Outcome:    AuditOutcomeSuccess,
					Channel:    AuditChannelCLI,
					TargetRef:  fmt.Sprintf("proposal:w%d-%d", id, i),
					ReasonCode: "concurrent_test",
				}); err != nil {
					errCh <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent emit error: %v", err)
	}
	res, err := VerifySecurityAuditLog(concAudit)
	if err != nil {
		t.Fatalf("concurrent log verification failed: %v", err)
	}
	if res.EventsVerified != workers*perWorker || res.LastSeq != workers*perWorker {
		t.Fatalf("expected %d verified concurrent events, got %+v", workers*perWorker, res)
	}
}
