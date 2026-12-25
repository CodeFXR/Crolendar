package proposalcli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CodeFXR/Crolendar/internal/core"
)

func TestAuditM3M4_CLISanitizationAndInteractiveConfirm(t *testing.T) {
	// M4: sanitizeMultilineDisplay strips ANSI, C1, bidi, and zero-width characters while keeping newlines.
	raw := "line1 \x1b[31mRED\x1b[0m\nline2 \u202Ebidi\u200Bzw\u200Dzwj\r\nline3 \u009B31mc1"
	got := sanitizeMultilineDisplay(raw)
	for _, bad := range []string{"\x1b", "\u202E", "\u200B", "\u200D", "\u009B", "\r"} {
		if strings.Contains(got, bad) {
			t.Fatalf("M4 sanitizeMultilineDisplay leaked %q in %q", bad, got)
		}
	}
	if strings.Count(got, "\n") != 2 {
		t.Fatalf("M4 expected preserved line breaks, got %q", got)
	}

	// M3: approve/set-k8s-output/remove-export refuse non-TTY stdin and require 'yes' on TTY.
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "crolendar")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	propPath := filepath.Join(cfgDir, "proposals.json")
	k8sOut := filepath.Join(dir, "job.yaml")

	var out, errBuf bytes.Buffer
	rc := RunSubcommandWithOptions(context.Background(), "crolendar", "propose", []string{
		"--proposals", propPath,
		"--title", "CLI confirm test",
		"--command", "/usr/bin/true",
		"--schedule", "0 4 * * *",
		"--target", "k8s_yaml",
		"--k8s-output", k8sOut,
	}, IOOptions{Stdout: &out, Stderr: &errBuf})
	if rc != 0 {
		t.Fatalf("propose failed: rc=%d stderr=%q", rc, errBuf.String())
	}

	var propID, hash string
	for _, f := range strings.Fields(out.String()) {
		if strings.HasPrefix(f, "p-") && propID == "" {
			propID = f
		}
	}
	out.Reset()
	errBuf.Reset()
	rc = RunSubcommandWithOptions(context.Background(), "crolendar", "show-proposal", []string{"--proposals", propPath, propID}, IOOptions{Stdout: &out, Stderr: &errBuf})
	if rc != 0 {
		t.Fatalf("show-proposal failed: rc=%d stderr=%q", rc, errBuf.String())
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "Hash:") {
			hash = strings.TrimSpace(strings.TrimPrefix(line, "Hash:"))
		}
	}

	// Non-TTY approve must fail closed even if stdin provides "yes\n".
	out.Reset()
	errBuf.Reset()
	rc = RunSubcommandWithOptions(context.Background(), "crolendar", "approve", []string{"--proposals", propPath, "--hash", hash, propID}, IOOptions{
		Stdin:  strings.NewReader("yes\n"),
		Stdout: &out,
		Stderr: &errBuf,
		IsTTY:  func() bool { return false },
	})
	if rc != 1 || !strings.Contains(errBuf.String(), "TTY") {
		t.Fatalf("M3 expected non-TTY approve failure, rc=%d stderr=%q", rc, errBuf.String())
	}

	// TTY approve with "yes\n" succeeds.
	out.Reset()
	errBuf.Reset()
	rc = RunSubcommandWithOptions(context.Background(), "crolendar", "approve", []string{"--proposals", propPath, "--hash", hash, propID}, IOOptions{
		Stdin:  strings.NewReader("yes\n"),
		Stdout: &out,
		Stderr: &errBuf,
		IsTTY:  func() bool { return true },
	})
	if rc != 0 {
		t.Fatalf("M3 expected confirmed TTY approve to succeed, rc=%d stderr=%q", rc, errBuf.String())
	}
}

func TestPreV030_T03_CLIApproveAndRemovePromptsShowFullReviewSummary(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "crolendar")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	propPath := filepath.Join(cfgDir, "proposals.json")
	k8sOut := filepath.Join(dir, "backup-job.yaml")

	var out, errBuf bytes.Buffer
	rc := RunSubcommandWithOptions(context.Background(), "crolendar-inbox", "propose", []string{
		"--proposals", propPath,
		"--title", "Nightly DB Backup",
		"--command", "/usr/local/bin/pg-dump --clean",
		"--schedule", "15 3 * * *",
		"--timezone", "UTC",
		"--target", "k8s_yaml",
		"--k8s-output", k8sOut,
	}, IOOptions{Stdout: &out, Stderr: &errBuf})
	if rc != 0 {
		t.Fatalf("propose failed: rc=%d stderr=%q", rc, errBuf.String())
	}
	var propID, hash string
	for _, f := range strings.Fields(out.String()) {
		if strings.HasPrefix(f, "p-") && propID == "" {
			propID = f
		}
	}
	out.Reset()
	errBuf.Reset()
	if rc := RunSubcommandWithOptions(context.Background(), "crolendar-inbox", "show-proposal", []string{"--proposals", propPath, propID}, IOOptions{Stdout: &out, Stderr: &errBuf}); rc != 0 {
		t.Fatalf("show-proposal failed: rc=%d stderr=%q", rc, errBuf.String())
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "Hash:") {
			hash = strings.TrimSpace(strings.TrimPrefix(line, "Hash:"))
		}
	}

	// (a) Abort on approve prompt (no --force-drift) and inspect full prompt summary.
	out.Reset()
	errBuf.Reset()
	rc = RunSubcommandWithOptions(context.Background(), "crolendar-inbox", "approve", []string{
		"--proposals", propPath,
		"--hash", hash,
		propID,
	}, IOOptions{
		Stdin:  strings.NewReader("no\n"),
		Stdout: &out,
		Stderr: &errBuf,
		IsTTY:  func() bool { return true },
	})
	if rc != 1 {
		t.Fatalf("expected abort exit 1, got %d", rc)
	}
	promptText := errBuf.String()
	for _, want := range []string{
		propID,
		"Nightly DB Backup",
		"k8s_yaml",
		k8sOut,
		"/usr/local/bin/pg-dump --clean",
		"15 3 * * *",
		"UTC",
		hash,
		"Force-drift: no",
	} {
		if !strings.Contains(promptText, want) {
			t.Fatalf("T-03: approve prompt missing %q:\n%s", want, promptText)
		}
	}

	// (b) Approve with --force-drift MUST visibly flag Force-drift: YES in the prompt itself.
	out.Reset()
	errBuf.Reset()
	rc = RunSubcommandWithOptions(context.Background(), "crolendar", "approve", []string{
		"--proposals", propPath,
		"--hash", hash,
		"--force-drift",
		propID,
	}, IOOptions{
		Stdin:  strings.NewReader("yes\n"),
		Stdout: &out,
		Stderr: &errBuf,
		IsTTY:  func() bool { return true },
	})
	if rc != 0 {
		t.Fatalf("expected approve with yes to succeed, rc=%d stderr=%q", rc, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "Force-drift: YES") {
		t.Fatalf("T-03: expected --force-drift approve prompt to display Force-drift: YES:\n%s", errBuf.String())
	}

	// (c) remove-export prompt MUST also render ID, Target, Destination, Command, and Force-drift.
	out.Reset()
	errBuf.Reset()
	rc = RunSubcommandWithOptions(context.Background(), "crolendar", "remove-export", []string{
		"--proposals", propPath,
		"--force-drift",
		propID,
	}, IOOptions{
		Stdin:  strings.NewReader("no\n"),
		Stdout: &out,
		Stderr: &errBuf,
		IsTTY:  func() bool { return true },
	})
	if rc != 1 {
		t.Fatalf("expected remove-export abort exit 1, got %d", rc)
	}
	remPrompt := errBuf.String()
	for _, want := range []string{propID, "k8s_yaml", k8sOut, "/usr/local/bin/pg-dump --clean", "15 3 * * *", hash, "Drift state:", "K8s NS:", "K8s Image:", "Force-drift: YES"} {
		if !strings.Contains(remPrompt, want) {
			t.Fatalf("T-03: remove-export prompt missing %q:\n%s", want, remPrompt)
		}
	}
}

func TestRC1_T03_CLIPromptsIncludeK8sMetaSetK8sContextAndPreviewError(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "crolendar")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	propPath := filepath.Join(cfgDir, "proposals.json")
	k8sOut1 := filepath.Join(dir, "first.yaml")
	k8sOut2 := filepath.Join(dir, "second.yaml")

	var out, errBuf bytes.Buffer
	rc := RunSubcommandWithOptions(context.Background(), "crolendar", "propose", []string{
		"--proposals", propPath,
		"--title", "K8s Meta Prompt Test",
		"--command", "/usr/local/bin/run-etl",
		"--schedule", "30 2 * * *",
		"--target", "k8s_yaml",
		"--k8s-namespace", "analytics",
		"--k8s-image", "python:3.12-slim",
		"--k8s-output", k8sOut1,
	}, IOOptions{Stdout: &out, Stderr: &errBuf})
	if rc != 0 {
		t.Fatalf("propose failed: rc=%d stderr=%q", rc, errBuf.String())
	}
	var propID, hash string
	for _, f := range strings.Fields(out.String()) {
		if strings.HasPrefix(f, "p-") && propID == "" {
			propID = f
		}
	}
	out.Reset()
	errBuf.Reset()
	_ = RunSubcommandWithOptions(context.Background(), "crolendar", "show-proposal", []string{"--proposals", propPath, propID}, IOOptions{Stdout: &out, Stderr: &errBuf})
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "Hash:") {
			hash = strings.TrimSpace(strings.TrimPrefix(line, "Hash:"))
		}
	}

	// 1. approve prompt MUST surface K8s NS and K8s Image.
	out.Reset()
	errBuf.Reset()
	_ = RunSubcommandWithOptions(context.Background(), "crolendar", "approve", []string{"--proposals", propPath, "--hash", hash, propID}, IOOptions{
		Stdin: strings.NewReader("no\n"), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return true },
	})
	for _, want := range []string{"K8s NS:", "analytics", "K8s Image:", "python:3.12-slim"} {
		if !strings.Contains(errBuf.String(), want) {
			t.Fatalf("RC1: approve prompt missing %q:\n%s", want, errBuf.String())
		}
	}

	// 2. set-k8s-output prompt MUST display loaded proposal context (title, command, schedule, current/new output).
	out.Reset()
	errBuf.Reset()
	_ = RunSubcommandWithOptions(context.Background(), "crolendar", "set-k8s-output", []string{"--proposals", propPath, propID, k8sOut2}, IOOptions{
		Stdin: strings.NewReader("no\n"), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return true },
	})
	for _, want := range []string{propID, "K8s Meta Prompt Test", "analytics", "python:3.12-slim", "/usr/local/bin/run-etl", "30 2 * * *", k8sOut1, k8sOut2} {
		if !strings.Contains(errBuf.String(), want) {
			t.Fatalf("RC1: set-k8s-output prompt missing %q:\n%s", want, errBuf.String())
		}
	}

	// 3. Preview render error MUST refuse approval instead of proceeding blindly even if stdin says "yes".
	raw, err := os.ReadFile(propPath)
	if err != nil {
		t.Fatal(err)
	}
	// Replace schedule with unscheduled "none" (passes store load validation, fails preview translation).
	broken := strings.Replace(string(raw), `"kind": "cron"`, `"kind": "none"`, 1)
	broken = strings.Replace(broken, `"cron_expr": "30 2 * * *"`, `"cron_expr": ""`, 1)
	if err := os.WriteFile(propPath, []byte(broken), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	rcBad := RunSubcommandWithOptions(context.Background(), "crolendar", "approve", []string{"--proposals", propPath, "--hash", hash, propID}, IOOptions{
		Stdin: strings.NewReader("yes\n"), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return true },
	})
	if rcBad == 0 {
		t.Fatalf("RC Fix 1: expected approve to refuse when preview rendering fails, got exit 0")
	}
	if !strings.Contains(errBuf.String(), "cannot render proposal preview") || strings.Contains(errBuf.String(), "Type 'yes' to confirm") {
		t.Fatalf("RC Fix 1: expected preview refusal without prompting for yes, got:\n%s", errBuf.String())
	}
}

func TestDreadLedgerWave0_AuditVerifyCLIAndTTYDenialLogging(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	propDir := t.TempDir()
	propPath := filepath.Join(propDir, "proposals.json")
	auditPath, err := core.ResolveSecurityAuditPath("")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Propose a job via CLI with a split --proposals directory -> writes
	// proposal.created to the single canonical XDG security_audit.jsonl (M-5).
	var out, errBuf bytes.Buffer
	rc := RunSubcommandWithOptions(context.Background(), "crolendar", "propose", []string{
		"--proposals", propPath,
		"--title", "Wave0 Audit Test",
		"--command", "/usr/bin/true",
		"--schedule", "0 4 * * *",
		"--target", "k8s_yaml",
		"--k8s-output", filepath.Join(propDir, "job.yaml"),
	}, IOOptions{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return false }})
	if rc != 0 {
		t.Fatalf("propose failed: rc=%d stderr=%s", rc, errBuf.String())
	}
	var propID, hash string
	for _, f := range strings.Fields(out.String()) {
		if strings.HasPrefix(f, "p-") && propID == "" {
			propID = f
		}
	}
	out.Reset()
	errBuf.Reset()
	if rcShow := RunSubcommandWithOptions(context.Background(), "crolendar", "show-proposal", []string{"--proposals", propPath, propID}, IOOptions{Stdout: &out, Stderr: &errBuf}); rcShow != 0 {
		t.Fatalf("show-proposal failed: rc=%d stderr=%s", rcShow, errBuf.String())
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "Hash:") {
			hash = strings.TrimSpace(strings.TrimPrefix(line, "Hash:"))
		}
	}
	if propID == "" || hash == "" {
		t.Fatalf("failed to parse propID=%q hash=%q", propID, hash)
	}

	// 2. Non-TTY approve MUST fail and emit cli.tty_denied (reason_code=non_tty).
	out.Reset()
	errBuf.Reset()
	rcDeny := RunSubcommandWithOptions(context.Background(), "crolendar-inbox", "approve", []string{
		"--proposals", propPath, "--hash", hash, propID,
	}, IOOptions{Stdin: strings.NewReader("yes\n"), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return false }})
	if rcDeny == 0 {
		t.Fatal("expected non-TTY approve to fail")
	}

	// 3. `audit verify` MUST succeed on unbroken chain across proposal.created + cli.tty_denied.
	out.Reset()
	errBuf.Reset()
	rcVerify := RunSubcommandWithOptions(context.Background(), "crolendar", "audit", []string{
		"verify", "--audit-log", auditPath,
	}, IOOptions{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf})
	if rcVerify != 0 {
		t.Fatalf("expected audit verify to pass, got rc=%d stdout=%s stderr=%s", rcVerify, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "verified 2 event(s)") || !strings.Contains(out.String(), "local tamper-evidence only") {
		t.Fatalf("unexpected audit verify output: %s", out.String())
	}

	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"event":"proposal.created"`) || !strings.Contains(string(raw), `"event":"cli.tty_denied"`) || !strings.Contains(string(raw), `"channel":"inbox"`) {
		t.Fatalf("expected proposal.created and inbox cli.tty_denied in audit log:\n%s", string(raw))
	}

	// 4. Tamper with log -> `audit verify` MUST exit 1.
	tampered := strings.Replace(string(raw), `"non_tty"`, `"yes_tty"`, 1)
	if err := os.WriteFile(auditPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	rcTamper := RunSubcommandWithOptions(context.Background(), "crolendar-inbox", "audit", []string{
		"verify", "--audit-log", auditPath,
	}, IOOptions{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf})
	if rcTamper == 0 || !strings.Contains(errBuf.String(), "entry_hash mismatch") {
		t.Fatalf("expected audit verify to fail on tampered log, got rc=%d stderr=%s", rcTamper, errBuf.String())
	}
}

func TestAuditFix_M1_CLIAndInboxRecordExactChannelsAndAuditStatus(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	workDir := t.TempDir()
	propPath := filepath.Join(workDir, "proposals.json")
	auditPath, err := core.ResolveSecurityAuditPath("")
	if err != nil {
		t.Fatal(err)
	}

	ttyOpts := func(input string, out, errBuf *bytes.Buffer) IOOptions {
		return IOOptions{
			Stdin:  strings.NewReader(input),
			Stdout: out,
			Stderr: errBuf,
			IsTTY:  func() bool { return true },
		}
	}

	extractID := func(s string) string {
		for _, f := range strings.Fields(s) {
			if strings.HasPrefix(f, "p-") {
				return f
			}
		}
		return ""
	}
	extractHash := func(id string) string {
		var out, errBuf bytes.Buffer
		if rc := RunSubcommandWithOptions(context.Background(), "crolendar", "show-proposal", []string{"--proposals", propPath, id}, IOOptions{Stdout: &out, Stderr: &errBuf}); rc != 0 {
			t.Fatalf("show-proposal %s failed: %s", id, errBuf.String())
		}
		for _, line := range strings.Split(out.String(), "\n") {
			if strings.HasPrefix(line, "Hash:") {
				return strings.TrimSpace(strings.TrimPrefix(line, "Hash:"))
			}
		}
		return ""
	}

	idByProg := make(map[string]string)
	for _, prog := range []string{"crolendar", "crolendar-inbox"} {
		var out, errBuf bytes.Buffer
		k8sOut := filepath.Join(workDir, prog+".yaml")
		if rc := RunSubcommandWithOptions(context.Background(), prog, "propose", []string{
			"--proposals", propPath,
			"--title", "Channel Test " + prog,
			"--command", "/usr/bin/true",
			"--schedule", "0 4 * * *",
			"--target", "k8s_yaml",
		}, ttyOpts("", &out, &errBuf)); rc != 0 {
			t.Fatalf("%s propose failed: %s", prog, errBuf.String())
		}
		id := extractID(out.String())
		idByProg[prog] = id
		out.Reset()
		errBuf.Reset()
		if rc := RunSubcommandWithOptions(context.Background(), prog, "set-k8s-output", []string{
			"--proposals", propPath, id, k8sOut,
		}, ttyOpts("yes\n", &out, &errBuf)); rc != 0 {
			t.Fatalf("%s set-k8s-output failed: %s", prog, errBuf.String())
		}
		hash := extractHash(id)
		out.Reset()
		errBuf.Reset()
		if rc := RunSubcommandWithOptions(context.Background(), prog, "approve", []string{
			"--proposals", propPath, "--hash", hash, id,
		}, ttyOpts("yes\n", &out, &errBuf)); rc != 0 {
			t.Fatalf("%s approve failed: %s", prog, errBuf.String())
		}
		out.Reset()
		errBuf.Reset()
		if rc := RunSubcommandWithOptions(context.Background(), prog, "remove-export", []string{
			"--proposals", propPath, id,
		}, ttyOpts("yes\n", &out, &errBuf)); rc != 0 {
			t.Fatalf("%s remove-export failed: %s", prog, errBuf.String())
		}
	}

	// Exact per-record JSON verification (a cli<->inbox swap MUST fail).
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	wantChByTarget := map[string]string{
		"proposal:" + idByProg["crolendar"]:       core.AuditChannelCLI,
		"proposal:" + idByProg["crolendar-inbox"]: core.AuditChannelInbox,
	}
	seenEventsByChannel := make(map[string]map[string]bool)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec core.SecurityAuditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode audit line %q: %v", line, err)
		}
		wantCh, ok := wantChByTarget[rec.TargetRef]
		if !ok {
			t.Fatalf("M-1: unexpected target_ref %q in record %+v", rec.TargetRef, rec)
		}
		if rec.Channel != wantCh {
			t.Fatalf("M-1: record %s for %s had channel %q, want %q", rec.Event, rec.TargetRef, rec.Channel, wantCh)
		}
		if seenEventsByChannel[rec.Channel] == nil {
			seenEventsByChannel[rec.Channel] = make(map[string]bool)
		}
		seenEventsByChannel[rec.Channel][rec.Event] = true
	}
	for _, ch := range []string{core.AuditChannelCLI, core.AuditChannelInbox} {
		for _, ev := range []string{
			core.AuditEventProposalCreated,
			core.AuditEventProposalActionIntent,
			core.AuditEventProposalK8sOutputSet,
			core.AuditEventProposalApproved,
			core.AuditEventProposalExported,
			core.AuditEventProposalExportRemoved,
		} {
			if !seenEventsByChannel[ch][ev] {
				t.Fatalf("M-1: missing %s:%s in parsed audit records: %+v", ch, ev, seenEventsByChannel)
			}
		}
	}

	// Verify `audit status` reports file-derived status (no fake fresh-process zeros).
	var statusOut, statusErr bytes.Buffer
	if rc := RunSubcommandWithOptions(context.Background(), "crolendar", "audit", []string{"status"}, IOOptions{Stdout: &statusOut, Stderr: &statusErr}); rc != 0 {
		t.Fatalf("audit status failed: rc=%d stderr=%s", rc, statusErr.String())
	}
	if !strings.Contains(statusOut.String(), "Active log:    present") ||
		!strings.Contains(statusOut.String(), "Chain status:  OK") ||
		!strings.Contains(statusOut.String(), "orphan_intents=0") ||
		strings.Contains(statusOut.String(), "Process stats:") {
		t.Fatalf("R-2: unexpected audit status output:\n%s", statusOut.String())
	}
}

func TestAuditFix_R2_AuditStatusReflectsCustomSinkAndNoFakeZeroCounters(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	customDir := t.TempDir()
	customPath := filepath.Join(customDir, "custom_audit.jsonl")

	l := core.NewSecurityAuditLogger(customPath)
	for i := 0; i < 2; i++ {
		if err := l.Emit(core.SecurityAuditInput{
			Event:     core.AuditEventProposalCreated,
			Outcome:   core.AuditOutcomeSuccess,
			Channel:   core.AuditChannelCLI,
			TargetRef: "proposal:p-custom",
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Default XDG sink is empty, while customPath has 2 verified records.
	var out, errBuf bytes.Buffer
	rc := RunSubcommandWithOptions(context.Background(), "crolendar", "audit", []string{"status", "--audit-log", customPath}, IOOptions{Stdout: &out, Stderr: &errBuf})
	if rc != 0 {
		t.Fatalf("R-2: audit status --audit-log failed rc=%d stderr=%s", rc, errBuf.String())
	}
	got := out.String()
	if !strings.Contains(got, customPath) || !strings.Contains(got, "Active log:    present") || !strings.Contains(got, "2 event(s)") || strings.Contains(got, "Process stats:") {
		t.Fatalf("R-2: audit status --audit-log must reflect custom sink without fake process counters:\n%s", got)
	}
}

func TestPhase5_Item4_K8sDefaultsFlaggedInCLIReviewAndApprovePrompt(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	propDir := t.TempDir()
	propPath := filepath.Join(propDir, "proposals.json")
	k8sOut := filepath.Join(propDir, "job.yaml")

	var out, errBuf bytes.Buffer
	rc := RunSubcommandWithOptions(context.Background(), "crolendar", "propose", []string{
		"--proposals", propPath,
		"--title", "Defaulted K8s Job",
		"--command", "/usr/bin/true",
		"--schedule", "0 3 * * *",
		"--target", "k8s_yaml",
		"--k8s-output", k8sOut,
	}, IOOptions{Stdout: &out, Stderr: &errBuf})
	if rc != 0 {
		t.Fatalf("propose failed: rc=%d stderr=%s", rc, errBuf.String())
	}
	var propID, hash string
	for _, f := range strings.Fields(out.String()) {
		if strings.HasPrefix(f, "p-") && propID == "" {
			propID = f
		}
	}

	out.Reset()
	errBuf.Reset()
	if rc := RunSubcommandWithOptions(context.Background(), "crolendar", "show-proposal", []string{"--proposals", propPath, propID}, IOOptions{Stdout: &out, Stderr: &errBuf}); rc != 0 {
		t.Fatalf("show-proposal failed: rc=%d stderr=%s", rc, errBuf.String())
	}
	showText := out.String()
	for _, want := range []string{"defaulted by Crolendar", "mutable", "unpinned", "startingDeadlineSeconds", "backoffLimit"} {
		if !strings.Contains(strings.ToLower(showText), strings.ToLower(want)) {
			t.Fatalf("show-proposal must flag defaulted k8s fields (%q missing):\n%s", want, showText)
		}
	}
	for _, line := range strings.Split(showText, "\n") {
		if strings.HasPrefix(line, "Hash:") {
			hash = strings.TrimSpace(strings.TrimPrefix(line, "Hash:"))
		}
	}

	// Approve confirm prompt must also flag defaulted namespace & mutable unpinned image.
	out.Reset()
	errBuf.Reset()
	_ = RunSubcommandWithOptions(context.Background(), "crolendar", "approve", []string{
		"--proposals", propPath, "--hash", hash, "--k8s-output", k8sOut, propID,
	}, IOOptions{Stdin: strings.NewReader("no\n"), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return true }})
	promptText := errBuf.String()
	for _, want := range []string{"defaulted by Crolendar", "mutable", "unpinned"} {
		if !strings.Contains(strings.ToLower(promptText), strings.ToLower(want)) {
			t.Fatalf("approve prompt must flag defaulted k8s fields (%q missing):\n%s", want, promptText)
		}
	}

	// Honest-path regression: explicit namespace and pinned image are NOT flagged as defaulted.
	out.Reset()
	errBuf.Reset()
	rc2 := RunSubcommandWithOptions(context.Background(), "crolendar", "propose", []string{
		"--proposals", propPath,
		"--title", "Explicit K8s Job",
		"--command", "/usr/bin/true",
		"--schedule", "0 4 * * *",
		"--target", "k8s_yaml",
		"--k8s-namespace", "batch-ops",
		"--k8s-image", "alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"--k8s-output", filepath.Join(propDir, "explicit.yaml"),
	}, IOOptions{Stdout: &out, Stderr: &errBuf})
	if rc2 != 0 {
		t.Fatalf("propose explicit failed: rc=%d stderr=%s", rc2, errBuf.String())
	}
	var propID2 string
	for _, f := range strings.Fields(out.String()) {
		if strings.HasPrefix(f, "p-") && propID2 == "" {
			propID2 = f
		}
	}
	out.Reset()
	errBuf.Reset()
	if rcShow2 := RunSubcommandWithOptions(context.Background(), "crolendar", "show-proposal", []string{"--proposals", propPath, propID2}, IOOptions{Stdout: &out, Stderr: &errBuf}); rcShow2 != 0 {
		t.Fatalf("show-proposal explicit failed: rc=%d stderr=%s", rcShow2, errBuf.String())
	}
	if strings.Contains(strings.ToLower(out.String()), "defaulted by crolendar") {
		t.Fatalf("explicit namespace/image must NOT be flagged as defaulted:\n%s", out.String())
	}
}

func TestPhase5_Item4_ProposerSelfAssertedLabelInCLIAndPreExistingHash(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	propDir := t.TempDir()
	propPath := filepath.Join(propDir, "proposals.json")
	k8sOut := filepath.Join(propDir, "preexisting.yaml")

	// Create a pre-change proposal record with stored Proposer="mcp:test-client/1.0.0".
	store, err := core.NewProposalStore(propPath)
	if err != nil {
		t.Fatal(err)
	}
	prop, err := store.Propose(core.ProposeInput{
		Title:         "Pre-existing MCP Proposal",
		Command:       "/usr/bin/true",
		ScheduleKind:  core.ScheduleCron,
		ScheduleExpr:  "15 2 * * *",
		Target:        core.ExportTargetK8sYAML,
		K8sOutputPath: k8sOut,
		Proposer:      "mcp:test-client/1.0.0",
		Channel:       core.AuditChannelMCP,
	})
	if err != nil {
		t.Fatal(err)
	}
	preHash := prop.ContentHash

	var out, errBuf bytes.Buffer
	// 1. CLI `proposals` list must label MCP proposer as self-asserted, not authenticated.
	if rc := RunSubcommandWithOptions(context.Background(), "crolendar", "proposals", []string{"--proposals", propPath}, IOOptions{Stdout: &out, Stderr: &errBuf}); rc != 0 {
		t.Fatalf("proposals failed: rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(strings.ToLower(out.String()), "self-asserted, not authenticated") {
		t.Fatalf("CLI proposals list must label MCP proposer as 'self-asserted, not authenticated':\n%s", out.String())
	}

	// 2. CLI `show-proposal` must label MCP proposer as self-asserted, not authenticated.
	out.Reset()
	errBuf.Reset()
	if rc := RunSubcommandWithOptions(context.Background(), "crolendar", "show-proposal", []string{"--proposals", propPath, prop.ID}, IOOptions{Stdout: &out, Stderr: &errBuf}); rc != 0 {
		t.Fatalf("show-proposal failed: rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(strings.ToLower(out.String()), "self-asserted, not authenticated") {
		t.Fatalf("CLI show-proposal must label MCP proposer as 'self-asserted, not authenticated':\n%s", out.String())
	}

	// 3. CLI `approve` confirm prompt must label MCP proposer AND existing ContentHash verification must succeed.
	out.Reset()
	errBuf.Reset()
	rc := RunSubcommandWithOptions(context.Background(), "crolendar", "approve", []string{
		"--proposals", propPath, "--hash", preHash, "--k8s-output", k8sOut, prop.ID,
	}, IOOptions{Stdin: strings.NewReader("yes\n"), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return true }})
	if rc != 0 {
		t.Fatalf("approve with pre-existing ContentHash failed: rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(strings.ToLower(errBuf.String()), "self-asserted, not authenticated") {
		t.Fatalf("CLI approve confirm prompt must label MCP proposer as 'self-asserted, not authenticated':\n%s", errBuf.String())
	}
}
