package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDreadLedgerWave0_ChainRotationTamperAndStrictVerifier(t *testing.T) {
	tmp := t.TempDir()
	auditPath := filepath.Join(tmp, "security_audit.jsonl")
	l := NewSecurityAuditLogger(auditPath)
	l.maxFileBytes = 2400 // triggers exactly one rotation across 6 records (~550B each)

	// Emit events across multiple channels including verified vs unverified MCP client_label,
	// with valid intent-to-completion pairs spanning rotation.
	propHash := strings.Repeat("a", 64)
	if err := l.Emit(SecurityAuditInput{
		Event:             AuditEventProposalCreated,
		Outcome:           AuditOutcomeSuccess,
		Channel:           AuditChannelMCP,
		ClientLabel:       "claude-code-client",
		TargetRef:         "proposal:prop-1",
		ContentHashPrefix: "abcdef0123456789",
	}); err != nil {
		t.Fatalf("emit created failed: %v", err)
	}
	approveIntent, err := l.EmitWithResult(SecurityAuditInput{
		Event:             AuditEventProposalActionIntent,
		Outcome:           AuditOutcomeAttempted,
		Channel:           AuditChannelCLI,
		TargetRef:         "proposal:prop-1",
		ReasonCode:        "approve",
		ContentHashPrefix: propHash,
		ProposalHash:      propHash,
	})
	if err != nil {
		t.Fatalf("emit approve intent failed: %v", err)
	}
	if err := l.Emit(SecurityAuditInput{
		Event:             AuditEventProposalApproved,
		Outcome:           AuditOutcomeSuccess,
		Channel:           AuditChannelCLI,
		TargetRef:         "proposal:prop-1",
		ContentHashPrefix: propHash,
		ProposalHash:      propHash,
		IntentSeq:         approveIntent.Seq,
		IntentHash:        approveIntent.EntryHash,
	}); err != nil {
		t.Fatalf("emit approved failed: %v", err)
	}
	exportIntent, err := l.EmitWithResult(SecurityAuditInput{
		Event:             AuditEventProposalActionIntent,
		Outcome:           AuditOutcomeAttempted,
		Channel:           AuditChannelCLI,
		TargetRef:         "proposal:prop-1",
		ReasonCode:        "export",
		ForceDrift:        true,
		ContentHashPrefix: propHash,
		ProposalHash:      propHash,
	})
	if err != nil {
		t.Fatalf("emit export intent failed: %v", err)
	}
	if err := l.Emit(SecurityAuditInput{
		Event:             AuditEventProposalExported,
		Outcome:           AuditOutcomeSuccess,
		Channel:           AuditChannelCLI,
		TargetRef:         "proposal:prop-1",
		ReasonCode:        "force_drift",
		ForceDrift:        true,
		ContentHashPrefix: propHash,
		ProposalHash:      propHash,
		IntentSeq:         exportIntent.Seq,
		IntentHash:        exportIntent.EntryHash,
	}); err != nil {
		t.Fatalf("emit exported failed: %v", err)
	}
	if err := l.Emit(SecurityAuditInput{
		Event:      AuditEventCLITTYDenied,
		Outcome:    AuditOutcomeDenied,
		Channel:    AuditChannelInbox,
		TargetRef:  "proposal:prop-2",
		ReasonCode: "non_tty",
	}); err != nil {
		t.Fatalf("emit tty denied failed: %v", err)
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
	if res.EventsVerified <= 6 {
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

func TestAuditFix_M3_CrashAfterRenameTornTailNewlineAndForgedTail(t *testing.T) {
	t.Run("crash_after_rotation_rename_resumes_from_backup", func(t *testing.T) {
		tmp := t.TempDir()
		auditPath := filepath.Join(tmp, "security_audit.jsonl")
		l := NewSecurityAuditLogger(auditPath)
		for i := 0; i < 3; i++ {
			if err := l.Emit(SecurityAuditInput{
				Event:     AuditEventProposalCreated,
				Outcome:   AuditOutcomeSuccess,
				Channel:   AuditChannelCLI,
				TargetRef: fmt.Sprintf("proposal:p-%d", i),
			}); err != nil {
				t.Fatalf("emit %d failed: %v", i, err)
			}
		}
		// Simulate crash right after Renameat(active -> .1) before writing tombstone.
		if err := os.Rename(auditPath, auditPath+".1"); err != nil {
			t.Fatal(err)
		}
		rec, err := l.EmitWithResult(SecurityAuditInput{
			Event:     AuditEventProposalCreated,
			Outcome:   AuditOutcomeSuccess,
			Channel:   AuditChannelCLI,
			TargetRef: "proposal:p-after-crash",
		})
		if err != nil {
			t.Fatalf("M-3: emit after crash-after-rename failed: %v", err)
		}
		// Seq 4 must be audit.log_rotated tombstone, seq 5 must be our record (no fork to seq 1).
		if rec.Seq != 5 {
			t.Fatalf("M-3: expected resumed seq=5 after 3 backup records + tombstone, got seq=%d", rec.Seq)
		}
		res, err := VerifySecurityAuditLog(auditPath)
		if err != nil {
			t.Fatalf("M-3: verifier failed after crash-after-rename recovery: %v", err)
		}
		if res.FilesChecked != 2 || res.EventsVerified != 5 || res.LastSeq != 5 {
			t.Fatalf("M-3: unexpected verify result: %+v", res)
		}
	})

	t.Run("torn_partial_final_line_recovers_cleanly", func(t *testing.T) {
		tmp := t.TempDir()
		auditPath := filepath.Join(tmp, "security_audit.jsonl")
		l := NewSecurityAuditLogger(auditPath)
		for i := 0; i < 2; i++ {
			if err := l.Emit(SecurityAuditInput{
				Event:     AuditEventProposalCreated,
				Outcome:   AuditOutcomeSuccess,
				Channel:   AuditChannelCLI,
				TargetRef: fmt.Sprintf("proposal:t-%d", i),
			}); err != nil {
				t.Fatal(err)
			}
		}
		// Append a partial/torn JSON line without trailing newline.
		f, err := os.OpenFile(auditPath, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(`{"schema_version":1,"event_id":"sec-torn-crash","seq":3`); err != nil {
			f.Close()
			t.Fatal(err)
		}
		f.Close()

		rec, err := l.EmitWithResult(SecurityAuditInput{
			Event:     AuditEventProposalCreated,
			Outcome:   AuditOutcomeSuccess,
			Channel:   AuditChannelCLI,
			TargetRef: "proposal:after-torn",
		})
		if err != nil {
			t.Fatalf("M-3: emit failed on torn tail: %v", err)
		}
		// Seq 3 = audit.tail_recovered, Seq 4 = new event.
		if rec.Seq != 4 {
			t.Fatalf("M-3: expected seq=4 (2 intact + tail_recovered + new), got %d", rec.Seq)
		}
		raw, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"event":"audit.tail_recovered"`) {
			t.Fatalf("M-3: expected audit.tail_recovered record in log:\n%s", string(raw))
		}
		res, err := VerifySecurityAuditLog(auditPath)
		if err != nil {
			t.Fatalf("M-3: verifier failed after torn-tail recovery: %v", err)
		}
		if res.EventsVerified != 4 || res.LastSeq != 4 {
			t.Fatalf("M-3: unexpected verify result: %+v", res)
		}
	})

	t.Run("missing_trailing_newline_normalized", func(t *testing.T) {
		tmp := t.TempDir()
		auditPath := filepath.Join(tmp, "security_audit.jsonl")
		l := NewSecurityAuditLogger(auditPath)
		if err := l.Emit(SecurityAuditInput{
			Event:     AuditEventProposalCreated,
			Outcome:   AuditOutcomeSuccess,
			Channel:   AuditChannelCLI,
			TargetRef: "proposal:nl-1",
		}); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		trimmed := strings.TrimRight(string(raw), "\n")
		if err := os.WriteFile(auditPath, []byte(trimmed), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := l.Emit(SecurityAuditInput{
			Event:     AuditEventProposalCreated,
			Outcome:   AuditOutcomeSuccess,
			Channel:   AuditChannelCLI,
			TargetRef: "proposal:nl-2",
		}); err != nil {
			t.Fatalf("M-3: emit failed on missing trailing newline: %v", err)
		}
		res, err := VerifySecurityAuditLog(auditPath)
		if err != nil {
			t.Fatalf("M-3: verifier failed after newline normalization: %v", err)
		}
		if res.EventsVerified != 2 || res.LastSeq != 2 {
			t.Fatalf("M-3: expected 2 verified events, got %+v", res)
		}
	})

	t.Run("forged_tail_refused_loudly", func(t *testing.T) {
		tmp := t.TempDir()
		// Case A: forged seq=2^64-1 (with matching hash or mismatched hash).
		forgedPath := filepath.Join(tmp, "forged_seq.jsonl")
		forgedRec := SecurityAuditRecord{
			SchemaVersion:    SecurityAuditSchemaVersion,
			EventID:          "sec-forged000001",
			Seq:              ^uint64(0),
			Timestamp:        time.Now().UTC().Format(time.RFC3339Nano),
			Event:            AuditEventProposalCreated,
			Severity:         AuditSeverityInfo,
			Outcome:          AuditOutcomeSuccess,
			SecurityRelevant: true,
			AuditRequired:    true,
			Channel:          AuditChannelCLI,
			OSUser:           "tester",
			PrevHash:         SecurityAuditGenesisPrevHash,
		}
		forgedLine, err := encodeAndHashRecord(&forgedRec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(forgedPath, forgedLine, 0o600); err != nil {
			t.Fatal(err)
		}
		lForged := NewSecurityAuditLogger(forgedPath)
		if err := lForged.Emit(SecurityAuditInput{
			Event:   AuditEventProposalCreated,
			Outcome: AuditOutcomeSuccess,
			Channel: AuditChannelCLI,
		}); err == nil {
			t.Fatal("M-3: expected forged seq=MaxUint64 tail to be refused")
		}
		if _, err := VerifySecurityAuditLog(forgedPath); err == nil {
			t.Fatal("M-3: expected verifier to reject forged seq=MaxUint64 record")
		}

		// Case B: tampered entry_hash WITHOUT trailing newline must still be refused (not truncated as torn).
		tamperPath := filepath.Join(tmp, "tampered_nonl.jsonl")
		lTamper := NewSecurityAuditLogger(tamperPath)
		if err := lTamper.Emit(SecurityAuditInput{
			Event:      AuditEventProposalCreated,
			Outcome:    AuditOutcomeSuccess,
			Channel:    AuditChannelCLI,
			ReasonCode: "legit",
		}); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(tamperPath)
		if err != nil {
			t.Fatal(err)
		}
		tampered := strings.TrimRight(strings.Replace(string(raw), `"legit"`, `"forge"`, 1), "\n")
		if err := os.WriteFile(tamperPath, []byte(tampered), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := lTamper.Emit(SecurityAuditInput{
			Event:   AuditEventProposalCreated,
			Outcome: AuditOutcomeSuccess,
			Channel: AuditChannelCLI,
		}); err == nil || !strings.Contains(err.Error(), "entry_hash mismatch") {
			t.Fatalf("M-3: expected tampered complete JSON without newline to fail with entry_hash mismatch, got: %v", err)
		}
	})
}

func TestAuditFix_M5_SingleSinkAcrossSplitConfigAndProposalsDirs(t *testing.T) {
	xdgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdgDir)
	cfgDir := t.TempDir()
	propDir := t.TempDir()

	// Write a malformed config in cfgDir so AttachConfigStore emits config.write_paused.
	cfgPath := filepath.Join(cfgDir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"version":2,"hosts":"bad"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgStore, err := NewConfigStore(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	state := &AppState{}
	state.AttachConfigStore(cfgStore)
	if !state.ConfigLoadFailed {
		t.Fatal("expected ConfigLoadFailed for malformed config")
	}

	// Create a proposal in propDir (a different directory from both cfgDir and xdgDir).
	propPath := filepath.Join(propDir, "proposals.json")
	propStore, err := NewProposalStore(propPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := propStore.Propose(ProposeInput{
		Title:        "Split Dir Audit Test",
		Command:      "/usr/bin/true",
		ScheduleKind: ScheduleCron,
		ScheduleExpr: "0 5 * * *",
		Target:       ExportTargetSystemd,
		Proposer:     "cli",
	}); err != nil {
		t.Fatal(err)
	}

	// Neither cfgDir nor propDir may have a split audit file.
	if _, err := os.Stat(filepath.Join(cfgDir, securityAuditFilename)); !os.IsNotExist(err) {
		t.Fatalf("M-5: unexpected split audit file in cfgDir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(propDir, securityAuditFilename)); !os.IsNotExist(err) {
		t.Fatalf("M-5: unexpected split audit file in propDir: %v", err)
	}

	// Canonical XDG sink must hold BOTH events in a single verifiable chain.
	canonicalPath, err := ResolveSecurityAuditPath("")
	if err != nil {
		t.Fatal(err)
	}
	res, err := VerifySecurityAuditLog("")
	if err != nil {
		t.Fatalf("M-5: VerifySecurityAuditLog failed on canonical sink %s: %v", canonicalPath, err)
	}
	if res.EventsVerified != 2 {
		t.Fatalf("M-5: expected 2 unified events in canonical sink, got %+v", res)
	}
	raw, err := os.ReadFile(canonicalPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"event":"config.write_paused"`) || !strings.Contains(string(raw), `"event":"proposal.created"`) {
		t.Fatalf("M-5: expected both config.write_paused and proposal.created in canonical sink:\n%s", string(raw))
	}
}

func readAllAuditRecords(t *testing.T, auditPath string) []SecurityAuditRecord {
	t.Helper()
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log %s: %v", auditPath, err)
	}
	var out []SecurityAuditRecord
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec SecurityAuditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode audit record %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func TestAuditFix_M1_TypedChannelsAcrossTUIInboxCLIAndHostConfig(t *testing.T) {
	xdgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdgDir)
	workDir := t.TempDir()
	propPath := filepath.Join(workDir, "proposals.json")
	store, err := NewProposalStore(propPath)
	if err != nil {
		t.Fatal(err)
	}

	// Drive tui, inbox, and cli approvers across set-k8s-output, approve, export, remove-export, reject, withdraw.
	cases := []struct {
		clientKind string
		wantCh     string
	}{
		{"tui", AuditChannelTUI},
		{"cli", AuditChannelCLI},
		{"inbox", AuditChannelInbox},
	}
	for _, tc := range cases {
		approver, err := NewHumanApprover(tc.clientKind)
		if err != nil {
			t.Fatalf("NewHumanApprover(%q) failed: %v", tc.clientKind, err)
		}
		if approver.Channel() != tc.wantCh {
			t.Fatalf("M-1: approver(%q).Channel() = %q, want %q", tc.clientKind, approver.Channel(), tc.wantCh)
		}
		k8sOut := filepath.Join(workDir, tc.clientKind+".yaml")
		p1, err := store.Propose(ProposeInput{
			Title:        "M1 " + tc.clientKind + " Export",
			Command:      "/usr/bin/true",
			ScheduleKind: ScheduleCron,
			ScheduleExpr: "0 4 * * *",
			Target:       ExportTargetK8sYAML,
			Proposer:     "user",
			Channel:      tc.wantCh,
		})
		if err != nil {
			t.Fatal(err)
		}
		p1, err = store.SetK8sOutputPath(approver, p1.ID, k8sOut)
		if err != nil {
			t.Fatal(err)
		}
		p1, err = store.ApproveAndExport(context.Background(), approver, p1.ID, p1.ContentHash, ExportOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.RemoveExport(context.Background(), approver, p1.ID, ExportOptions{}); err != nil {
			t.Fatal(err)
		}

		p2, err := store.Propose(ProposeInput{
			Title:        "M1 " + tc.clientKind + " Reject",
			Command:      "/usr/bin/true",
			ScheduleKind: ScheduleCron,
			ScheduleExpr: "0 5 * * *",
			Target:       ExportTargetSystemd,
			Proposer:     "user",
			Channel:      tc.wantCh,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Reject(approver, p2.ID, "nope"); err != nil {
			t.Fatal(err)
		}

		p3, err := store.Propose(ProposeInput{
			Title:        "M1 " + tc.clientKind + " Withdraw",
			Command:      "/usr/bin/true",
			ScheduleKind: ScheduleCron,
			ScheduleExpr: "0 6 * * *",
			Target:       ExportTargetSystemd,
			Proposer:     "user",
			Channel:      tc.wantCh,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Withdraw(approver, p3.ID); err != nil {
			t.Fatal(err)
		}
	}

	// Config write paused from CLI host-init path must record channel "cli", NOT "tui".
	cfgPath := filepath.Join(workDir, "bad_config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"version":2,"hosts":"corrupt"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgStore, err := NewConfigStore(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	app := NewAppState(nil, nil)
	app.AttachConfigStoreWithChannel(cfgStore, AuditChannelCLI)

	auditPath, err := ResolveSecurityAuditPath("")
	if err != nil {
		t.Fatal(err)
	}
	recs := readAllAuditRecords(t, auditPath)
	if _, err := VerifySecurityAuditLog(auditPath); err != nil {
		t.Fatalf("M-1: verifier failed: %v", err)
	}
	seenChannelEvents := make(map[string]bool)
	for _, r := range recs {
		if r.Event != AuditEventLogRotated && r.Event != AuditEventTailRecovered && r.Channel == AuditChannelSystem {
			t.Fatalf("M-1: record %+v mislabeled as channel=system", r)
		}
		seenChannelEvents[r.Channel+":"+r.Event] = true
	}
	for _, ch := range []string{AuditChannelTUI, AuditChannelCLI, AuditChannelInbox} {
		for _, ev := range []string{
			AuditEventProposalCreated,
			AuditEventProposalActionIntent,
			AuditEventProposalK8sOutputSet,
			AuditEventProposalApproved,
			AuditEventProposalExported,
			AuditEventProposalExportRemoved,
			AuditEventProposalRejected,
			AuditEventProposalWithdrawn,
		} {
			if !seenChannelEvents[ch+":"+ev] {
				t.Fatalf("M-1: missing expected %s:%s record in audit log", ch, ev)
			}
		}
	}
	if !seenChannelEvents[AuditChannelCLI+":"+AuditEventConfigWritePaused] {
		t.Fatalf("M-1: expected cli:config.write_paused record, got %+v", seenChannelEvents)
	}
}

func TestAuditFix_M2_BranchA_IntentFirstFailClosedOrphanHashBindAndCompletionWarn(t *testing.T) {
	t.Run("0644_and_corrupt_tail_refuse_audit_required_actions", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("0644 mode check is unix-specific")
		}
		xdg := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", xdg)
		workDir := t.TempDir()
		propPath := filepath.Join(workDir, "proposals.json")
		k8sOut := filepath.Join(workDir, "out.yaml")
		store, err := NewProposalStore(propPath)
		if err != nil {
			t.Fatal(err)
		}
		p, err := store.Propose(ProposeInput{
			Title: "M2 Suppression Check", Command: "/usr/bin/true", ScheduleKind: ScheduleCron, ScheduleExpr: "0 4 * * *", Target: ExportTargetK8sYAML, K8sOutputPath: k8sOut, Proposer: "user", Channel: AuditChannelCLI,
		})
		if err != nil {
			t.Fatal(err)
		}
		auditPath, err := ResolveSecurityAuditPath("")
		if err != nil {
			t.Fatal(err)
		}
		// Sabotage audit log with 0644 permissions.
		if err := os.Chmod(auditPath, 0o644); err != nil {
			t.Fatal(err)
		}
		approver, _ := NewHumanApprover("cli")
		if _, err := store.ApproveAndExport(context.Background(), approver, p.ID, p.ContentHash, ExportOptions{}); err == nil || !strings.Contains(err.Error(), "security_audit.jsonl") {
			t.Fatalf("M-2: expected fail-closed error naming security_audit.jsonl under 0644, got: %v", err)
		}
		if _, err := os.Stat(k8sOut); !os.IsNotExist(err) {
			t.Fatalf("M-2: k8s export file must not be written when audit intent fails")
		}
		if _, err := store.Reject(approver, p.ID, "r"); err == nil {
			t.Fatal("M-2: expected Reject to fail closed under 0644 audit sink")
		}
		if _, err := store.Withdraw(approver, p.ID); err == nil {
			t.Fatal("M-2: expected Withdraw to fail closed under 0644 audit sink")
		}
		if _, err := store.SetK8sOutputPath(approver, p.ID, filepath.Join(workDir, "out2.yaml")); err == nil {
			t.Fatal("M-2: expected SetK8sOutputPath to fail closed under 0644 audit sink")
		}
		// Restore 0600, corrupt tail with a complete invalid JSON line ending in \n -> must refuse.
		if err := os.Chmod(auditPath, 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(auditPath, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString("{\"corrupt\":true}\n")
		f.Close()
		if _, err := store.Approve(approver, p.ID, p.ContentHash); err == nil || !strings.Contains(err.Error(), "security_audit.jsonl") {
			t.Fatalf("M-2: expected fail-closed refusal on corrupt audit tail, got: %v", err)
		}
	})

	t.Run("crash_after_intent_leaves_orphan_intent_not_completed_action", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", xdg)
		workDir := t.TempDir()
		store, err := NewProposalStore(filepath.Join(workDir, "proposals.json"))
		if err != nil {
			t.Fatal(err)
		}
		p, err := store.Propose(ProposeInput{
			Title: "M2 Crash Orphan", Command: "/usr/bin/true", ScheduleKind: ScheduleCron, ScheduleExpr: "0 4 * * *", Target: ExportTargetSystemd, Proposer: "user", Channel: AuditChannelTUI,
		})
		if err != nil {
			t.Fatal(err)
		}
		store.afterIntentHook = func(action string, _ *Proposal) error {
			return errors.New("simulated crash after intent write")
		}
		approver, _ := NewHumanApprover("tui")
		if _, err := store.Approve(approver, p.ID, p.ContentHash); err == nil {
			t.Fatal("expected simulated crash error")
		}
		// Proposal must remain pending.
		got, err := store.Get(p.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != ProposalPending {
			t.Fatalf("M-2: proposal must remain pending after crash, got %s", got.State)
		}
		auditPath, _ := ResolveSecurityAuditPath("")
		res, err := VerifySecurityAuditLog(auditPath)
		if err != nil {
			t.Fatalf("M-2: audit verify failed on orphan intent: %v", err)
		}
		if res.OrphanIntents != 1 {
			t.Fatalf("M-2: expected OrphanIntents=1, got %+v", res)
		}
		recs := readAllAuditRecords(t, auditPath)
		var sawIntent, sawApproved bool
		for _, r := range recs {
			if r.Event == AuditEventProposalActionIntent && r.Outcome == AuditOutcomeAttempted && r.ReasonCode == "approve" && r.ProposalHash == p.ContentHash {
				sawIntent = true
			}
			if r.Event == AuditEventProposalApproved {
				sawApproved = true
			}
		}
		if !sawIntent || sawApproved {
			t.Fatalf("M-2: expected orphan intent without approved completion (sawIntent=%v sawApproved=%v)", sawIntent, sawApproved)
		}
	})

	t.Run("hash_changed_between_intent_and_mutation_refused", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", xdg)
		workDir := t.TempDir()
		k8sOut := filepath.Join(workDir, "job.yaml")
		store, err := NewProposalStore(filepath.Join(workDir, "proposals.json"))
		if err != nil {
			t.Fatal(err)
		}
		p, err := store.Propose(ProposeInput{
			Title: "M2 Hash Change After Intent", Command: "/usr/bin/true", ScheduleKind: ScheduleCron, ScheduleExpr: "0 4 * * *", Target: ExportTargetK8sYAML, K8sOutputPath: k8sOut, Proposer: "user", Channel: AuditChannelCLI,
		})
		if err != nil {
			t.Fatal(err)
		}
		store.afterIntentHook = func(action string, prop *Proposal) error {
			prop.Command = "/usr/bin/id" // mutate command after intent was bound
			return nil
		}
		approver, _ := NewHumanApprover("cli")
		if _, err := store.ApproveAndExport(context.Background(), approver, p.ID, p.ContentHash, ExportOptions{}); err == nil || !strings.Contains(err.Error(), "changed after audit intent") {
			t.Fatalf("M-2: expected refusal when proposal mutates after intent, got: %v", err)
		}
		if _, err := os.Stat(k8sOut); !os.IsNotExist(err) {
			t.Fatal("M-2: artifact must not be exported after post-intent hash mutation")
		}
		auditPath, _ := ResolveSecurityAuditPath("")
		res, err := VerifySecurityAuditLog(auditPath)
		if err != nil {
			t.Fatalf("M-2: audit verify failed: %v", err)
		}
		if res.OrphanIntents != 0 {
			t.Fatalf("M-2: expected denial completion to pair with intent (OrphanIntents=0), got %+v", res)
		}
	})

	t.Run("completion_references_intent_and_post_mutation_audit_failure_warns_loudly", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("0644 mode check is unix-specific")
		}
		xdg := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", xdg)
		workDir := t.TempDir()
		k8sOut := filepath.Join(workDir, "ok.yaml")
		store, err := NewProposalStore(filepath.Join(workDir, "proposals.json"))
		if err != nil {
			t.Fatal(err)
		}
		p, err := store.Propose(ProposeInput{
			Title: "M2 Completion Link", Command: "/usr/bin/true", ScheduleKind: ScheduleCron, ScheduleExpr: "0 4 * * *", Target: ExportTargetK8sYAML, K8sOutputPath: k8sOut, Proposer: "user", Channel: AuditChannelCLI,
		})
		if err != nil {
			t.Fatal(err)
		}
		approver, _ := NewHumanApprover("cli")
		p, err = store.ApproveAndExport(context.Background(), approver, p.ID, p.ContentHash, ExportOptions{})
		if err != nil {
			t.Fatalf("ApproveAndExport failed: %v", err)
		}
		auditPath, _ := ResolveSecurityAuditPath("")
		res, err := VerifySecurityAuditLog(auditPath)
		if err != nil {
			t.Fatalf("verify failed: %v", err)
		}
		if res.OrphanIntents != 0 {
			t.Fatalf("expected 0 orphan intents after clean ApproveAndExport, got %+v", res)
		}
		recs := readAllAuditRecords(t, auditPath)
		intentBySeq := make(map[uint64]SecurityAuditRecord)
		linkedCompletions := 0
		for _, r := range recs {
			if r.Event == AuditEventProposalActionIntent {
				intentBySeq[r.Seq] = r
			}
			if r.Event == AuditEventProposalApproved || r.Event == AuditEventProposalExported {
				intent, ok := intentBySeq[r.IntentSeq]
				if !ok || r.IntentHash != intent.EntryHash || r.ProposalHash != p.ContentHash {
					t.Fatalf("M-2: completion %+v does not validly reference intent %+v", r, intent)
				}
				linkedCompletions++
			}
		}
		if linkedCompletions != 2 {
			t.Fatalf("M-2: expected 2 intent-linked completions (approved+exported), got %d", linkedCompletions)
		}

		// Now simulate completion write failure AFTER RemoveExport commits.
		store.afterSaveHook = func(action string) error {
			return os.Chmod(auditPath, 0o644)
		}
		if _, _, err := store.RemoveExport(context.Background(), approver, p.ID, ExportOptions{}); err != nil {
			t.Fatalf("M-2: RemoveExport should succeed when only post-mutation completion emit fails, got: %v", err)
		}
		warn := store.ConsumeAuditWarning()
		if !strings.Contains(warn, "completion write failed") || !strings.Contains(warn, "intent record stands") {
			t.Fatalf("M-2: expected loud completion-failure warning, got %q", warn)
		}
		if err := os.Chmod(auditPath, 0o600); err != nil {
			t.Fatal(err)
		}
		res2, err := VerifySecurityAuditLog(auditPath)
		if err != nil {
			t.Fatalf("M-2: verifier failed after post-mutation completion failure: %v", err)
		}
		if res2.OrphanIntents != 1 {
			t.Fatalf("M-2: expected standing remove_export intent (OrphanIntents=1), got %+v", res2)
		}
	})
}

func TestAuditFix_L4_QuarantinedProposalEmitsAuditEvent(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	workDir := t.TempDir()
	propPath := filepath.Join(workDir, "proposals.json")
	store, err := NewProposalStore(propPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Propose(ProposeInput{
		Title: "Valid Entry", Command: "/usr/bin/true", ScheduleKind: ScheduleCron, ScheduleExpr: "0 4 * * *", Target: ExportTargetSystemd, Proposer: "user", Channel: AuditChannelCLI,
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(propPath)
	if err != nil {
		t.Fatal(err)
	}
	// Inject a second malformed proposal entry so ListContext quarantines it.
	corrupted := strings.Replace(string(raw), `"proposals": [`, `"proposals": [{"id":"p-bad0001","state":"bogus_state"},`, 1)
	if err := os.WriteFile(propPath, []byte(corrupted), 0o600); err != nil {
		t.Fatal(err)
	}
	ps, warns, err := store.ListContext(context.Background())
	if err != nil {
		t.Fatalf("ListContext failed: %v", err)
	}
	if len(ps) != 1 || len(warns) == 0 {
		t.Fatalf("expected 1 valid proposal + quarantine warning, got ps=%d warns=%v", len(ps), warns)
	}
	auditPath, _ := ResolveSecurityAuditPath("")
	auditRaw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditRaw), `"event":"proposal.quarantined"`) || !strings.Contains(string(auditRaw), `"target_ref":"proposal:p-bad0001"`) {
		t.Fatalf("L-4: expected proposal.quarantined event in audit log:\n%s", string(auditRaw))
	}
	if _, err := VerifySecurityAuditLog(auditPath); err != nil {
		t.Fatalf("L-4: verifier failed: %v", err)
	}
}

func TestAuditFix_R2_ConsecutiveAuditWarningsAccumulateWithoutOverwrite(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("0644 mode check is unix-specific")
	}
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	workDir := t.TempDir()
	propPath := filepath.Join(workDir, "proposals.json")
	store, err := NewProposalStore(propPath)
	if err != nil {
		t.Fatal(err)
	}

	// Create one proposal so security_audit.jsonl exists, then sabotage it with 0644.
	p1, err := store.Propose(ProposeInput{
		Title: "Seed", Command: "/usr/bin/true", ScheduleKind: ScheduleCron, ScheduleExpr: "0 4 * * *", Target: ExportTargetSystemd, Proposer: "user", Channel: AuditChannelCLI,
	})
	if err != nil {
		t.Fatal(err)
	}
	auditPath, err := ResolveSecurityAuditPath("")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(auditPath, 0o644); err != nil {
		t.Fatal(err)
	}

	// Trigger TWO consecutive non-required audit emit failures without draining between them:
	// 1. Propose (proposal.created fails on 0644)
	// 2. Approve with wrong hash (proposal.integrity_denied fails on 0644)
	if _, err := store.Propose(ProposeInput{
		Title: "Second", Command: "/usr/bin/true", ScheduleKind: ScheduleCron, ScheduleExpr: "0 5 * * *", Target: ExportTargetSystemd, Proposer: "user", Channel: AuditChannelCLI,
	}); err != nil {
		t.Fatalf("Propose should succeed with non-required audit warning, got: %v", err)
	}
	approver, _ := NewHumanApprover("cli")
	_, mismatchErr := store.Approve(approver, p1.ID, strings.Repeat("0", 64))
	if mismatchErr == nil || !strings.Contains(mismatchErr.Error(), "security audit warning") {
		t.Fatalf("R-2: expected hash mismatch error to surface audit warning inline, got: %v", mismatchErr)
	}

	warns := store.ConsumeAuditWarnings()
	if len(warns) != 2 {
		t.Fatalf("R-2: expected 2 accumulated audit warnings (no single-slot overwrite), got %d: %v", len(warns), warns)
	}
	if !strings.Contains(warns[0], AuditEventProposalCreated) || !strings.Contains(warns[1], AuditEventProposalIntegrityDenied) {
		t.Fatalf("R-2: expected [proposal.created, proposal.integrity_denied] warnings, got: %v", warns)
	}
	if rem := store.ConsumeAuditWarnings(); len(rem) != 0 {
		t.Fatalf("R-2: expected ConsumeAuditWarnings to clear queue, got %v", rem)
	}
}

func TestAuditFix_LowRideAlongs_M3WhitespaceSeqBoundM2VerifierPairingAndL4Dedupe(t *testing.T) {
	t.Run("M3_whitespace_only_active_file_resumes_from_backup", func(t *testing.T) {
		tmp := t.TempDir()
		auditPath := filepath.Join(tmp, "security_audit.jsonl")
		l := NewSecurityAuditLogger(auditPath)
		for i := 0; i < 2; i++ {
			if err := l.Emit(SecurityAuditInput{
				Event:     AuditEventProposalCreated,
				Outcome:   AuditOutcomeSuccess,
				Channel:   AuditChannelCLI,
				TargetRef: fmt.Sprintf("proposal:ws-%d", i),
			}); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Rename(auditPath, auditPath+".1"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(auditPath, []byte("   \n\t\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		rec, err := l.EmitWithResult(SecurityAuditInput{
			Event:     AuditEventProposalCreated,
			Outcome:   AuditOutcomeSuccess,
			Channel:   AuditChannelCLI,
			TargetRef: "proposal:ws-after",
		})
		if err != nil {
			t.Fatalf("M-3 whitespace active file emit failed: %v", err)
		}
		if rec.Seq != 4 {
			t.Fatalf("M-3 whitespace active file must resume from .1 (seq 3 tombstone + seq 4 new), got seq=%d", rec.Seq)
		}
		if _, err := VerifySecurityAuditLog(auditPath); err != nil {
			t.Fatalf("M-3 verifier failed after whitespace active recovery: %v", err)
		}
	})

	t.Run("M3_seq_just_below_bound_refuses_cleanly", func(t *testing.T) {
		tmp := t.TempDir()
		auditPath := filepath.Join(tmp, "near_bound.jsonl")
		nearRec := SecurityAuditRecord{
			SchemaVersion:    SecurityAuditSchemaVersion,
			EventID:          "sec-nearbound001",
			Seq:              maxSecurityAuditSeq - 1,
			Timestamp:        time.Now().UTC().Format(time.RFC3339Nano),
			Event:            AuditEventProposalCreated,
			Severity:         AuditSeverityInfo,
			Outcome:          AuditOutcomeSuccess,
			SecurityRelevant: true,
			AuditRequired:    true,
			Channel:          AuditChannelCLI,
			OSUser:           "tester",
			PrevHash:         SecurityAuditGenesisPrevHash,
		}
		line, err := encodeAndHashRecord(&nearRec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(auditPath, line, 0o600); err != nil {
			t.Fatal(err)
		}
		l := NewSecurityAuditLogger(auditPath)
		if err := l.Emit(SecurityAuditInput{
			Event:   AuditEventProposalCreated,
			Outcome: AuditOutcomeSuccess,
			Channel: AuditChannelCLI,
		}); err == nil {
			t.Fatal("M-3: expected writer to refuse near-bound seq instead of manufacturing invalid seq")
		}
	})

	t.Run("M2_verifier_rejects_wrong_completion_type_duplicate_and_unpaired", func(t *testing.T) {
		propHash := strings.Repeat("b", 64)

		// (a) Wrong event type referencing an approve intent (e.g. proposal.rejected) MUST fail.
		tmp1 := t.TempDir()
		p1 := filepath.Join(tmp1, "wrong_type.jsonl")
		l1 := NewSecurityAuditLogger(p1)
		intent, err := l1.EmitWithResult(SecurityAuditInput{
			Event: AuditEventProposalActionIntent, Outcome: AuditOutcomeAttempted, Channel: AuditChannelCLI,
			TargetRef: "proposal:p-1", ReasonCode: "approve", ProposalHash: propHash, ContentHashPrefix: propHash,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := l1.Emit(SecurityAuditInput{
			Event: AuditEventProposalRejected, Outcome: AuditOutcomeSuccess, Channel: AuditChannelCLI,
			TargetRef: "proposal:p-1", ProposalHash: propHash, ContentHashPrefix: propHash,
			IntentSeq: intent.Seq, IntentHash: intent.EntryHash,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifySecurityAuditLog(p1); err == nil || !strings.Contains(err.Error(), "not a valid completion") {
			t.Fatalf("M-2 verifier must reject mismatched completion event type, got: %v", err)
		}

		// (b) Duplicate completion referencing the same intent MUST fail.
		tmp2 := t.TempDir()
		p2 := filepath.Join(tmp2, "dup_comp.jsonl")
		l2 := NewSecurityAuditLogger(p2)
		intent2, err := l2.EmitWithResult(SecurityAuditInput{
			Event: AuditEventProposalActionIntent, Outcome: AuditOutcomeAttempted, Channel: AuditChannelCLI,
			TargetRef: "proposal:p-2", ReasonCode: "approve", ProposalHash: propHash, ContentHashPrefix: propHash,
		})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if err := l2.Emit(SecurityAuditInput{
				Event: AuditEventProposalApproved, Outcome: AuditOutcomeSuccess, Channel: AuditChannelCLI,
				TargetRef: "proposal:p-2", ProposalHash: propHash, ContentHashPrefix: propHash,
				IntentSeq: intent2.Seq, IntentHash: intent2.EntryHash,
			}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := VerifySecurityAuditLog(p2); err == nil || !strings.Contains(err.Error(), "duplicate completion") {
			t.Fatalf("M-2 verifier must reject duplicate completion for same intent, got: %v", err)
		}

		// (c) Bare completion without intent_seq MUST fail.
		tmp3 := t.TempDir()
		p3 := filepath.Join(tmp3, "no_intent.jsonl")
		l3 := NewSecurityAuditLogger(p3)
		if err := l3.Emit(SecurityAuditInput{
			Event: AuditEventProposalApproved, Outcome: AuditOutcomeSuccess, Channel: AuditChannelCLI,
			TargetRef: "proposal:p-3", ProposalHash: propHash, ContentHashPrefix: propHash,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifySecurityAuditLog(p3); err == nil || !strings.Contains(err.Error(), "missing required intent_seq") {
			t.Fatalf("M-2 verifier must reject completion event without intent_seq, got: %v", err)
		}
	})

	t.Run("L4_quarantine_audit_deduplicates_repeated_list_reads", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", xdg)
		workDir := t.TempDir()
		propPath := filepath.Join(workDir, "proposals.json")
		if err := os.WriteFile(propPath, []byte(`{"schema_version":1,"proposals":[{"id":"p-dupq1","state":"bogus"}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		store, err := NewProposalStore(propPath)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 4; i++ {
			if _, _, err := store.ListContext(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		auditPath, _ := ResolveSecurityAuditPath("")
		recs := readAllAuditRecords(t, auditPath)
		qCount := 0
		for _, r := range recs {
			if r.Event == AuditEventProposalQuarantined {
				qCount++
			}
		}
		if qCount != 1 {
			t.Fatalf("L-4: expected repeated ListContext on unchanged quarantined store to emit 1 proposal.quarantined record (deduped), got %d", qCount)
		}
	})
}
