package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDumpProposalsSummaryCanaryNoCommandNoHashIN1IN2(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "crolendar")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	propPath := filepath.Join(cfgDir, "proposals.json")
	store, err := NewProposalStore(propPath)
	if err != nil {
		t.Fatal(err)
	}
	canaryCmd := "/usr/local/bin/backup.sh --token CANARY_SECRET_COMMAND_991122"
	prop, err := store.Propose(ProposeInput{
		Title:        "Nightly backup",
		Command:      canaryCmd,
		ScheduleKind: ScheduleCron,
		ScheduleExpr: "0 2 * * *",
		Target:       ExportTargetSystemd,
		Proposer:     "agent:test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(prop.ContentHash) < 16 {
		t.Fatalf("expected full SHA-256 content hash, got %q", prop.ContentHash)
	}

	var buf bytes.Buffer
	if err := RunDumpWithOptions(context.Background(), nil, false, DumpOptions{ProposalsPath: propPath}, &buf); err != nil {
		t.Fatalf("RunDumpWithOptions failed: %v", err)
	}
	wire := buf.String()
	// IN-1: command canary must NEVER appear in --dump wire output.
	if strings.Contains(wire, "CANARY_SECRET_COMMAND_991122") || strings.Contains(wire, "backup.sh") {
		t.Fatalf("IN-1 VIOLATION: command text leaked in dump output: %s", wire)
	}
	// IN-2: content_hash must NEVER appear in --dump wire output.
	if strings.Contains(wire, prop.ContentHash) || strings.Contains(wire, prop.ContentHash[:12]) {
		t.Fatalf("IN-2 VIOLATION: content_hash leaked in dump output: %s", wire)
	}

	env, err := DecodeDumpEnvelope(buf.Bytes())
	if err != nil {
		t.Fatalf("DecodeDumpEnvelope failed: %v", err)
	}
	if env.Proposals == nil || env.Proposals.State != ProposalsSummaryOK {
		t.Fatalf("expected ok proposals summary, got %+v", env.Proposals)
	}
	if env.Proposals.PendingCount != 1 || len(env.Proposals.Items) != 1 {
		t.Fatalf("expected 1 pending item, got %+v", env.Proposals)
	}
	item := env.Proposals.Items[0]
	if item.ID != prop.ID || item.Title != "Nightly backup" || item.UIStatus != "waiting on you" || item.Target != ExportTargetSystemd {
		t.Fatalf("unexpected summary item: %+v", item)
	}
}

func TestDumpProposalsSummaryReadOnlyNoFileCreationIN5(t *testing.T) {
	base := t.TempDir()
	missingPath := filepath.Join(base, "does-not-exist", "proposals.json")

	beforeEntries, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err := RunDumpWithOptions(context.Background(), nil, false, DumpOptions{ProposalsPath: missingPath}, &buf); err != nil {
		t.Fatalf("RunDumpWithOptions failed: %v", err)
	}

	afterEntries, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	if len(beforeEntries) != 0 || len(afterEntries) != 0 {
		t.Fatalf("IN-5 VIOLATION: dump created filesystem entries: before=%v after=%v", beforeEntries, afterEntries)
	}

	env, err := DecodeDumpEnvelope(buf.Bytes())
	if err != nil {
		t.Fatalf("DecodeDumpEnvelope failed: %v", err)
	}
	if env.Proposals == nil || env.Proposals.State != ProposalsSummaryOK || env.Proposals.PendingCount != 0 {
		t.Fatalf("expected ok/0 summary for absent store, got %+v", env.Proposals)
	}
}

func TestDumpProposalsSummaryVersionSkewAndCorruptStoreIN3(t *testing.T) {
	// 1. Old crolendar-core (no "proposals" key) -> SSHProvider reports ProposalsSummaryUnknown (NEVER 0).
	oldEnvelopeJSON := `{"schema_version":1,"host_timezone":"UTC","generated_at":"2026-12-13T00:00:00Z","jobs":[]}`
	p, err := NewSSHProvider("rocky-old")
	if err != nil {
		t.Fatal(err)
	}
	p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		return []byte(oldEnvelopeJSON + "\n"), false, "", 0, nil
	}
	res, err := p.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("ListJobs on old core failed: %v", err)
	}
	if res.Proposals == nil || res.Proposals.State != ProposalsSummaryUnknown {
		t.Fatalf("IN-3 VIOLATION: expected ProposalsSummaryUnknown for old core, got %+v", res.Proposals)
	}

	// 2. Forward compatibility: unknown top-level envelope field ignored cleanly.
	futureEnvelopeJSON := `{"schema_version":1,"host_timezone":"UTC","generated_at":"2026-12-13T00:00:00Z","jobs":[],"future_extension":{"v":2}}`
	if _, err := DecodeDumpEnvelope([]byte(futureEnvelopeJSON)); err != nil {
		t.Fatalf("IN-3 VIOLATION: expected unknown top-level envelope field to be ignored, got error: %v", err)
	}

	// 3. Corrupt proposals.json -> State == ProposalsSummaryError (distinct from ok/0).
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "crolendar")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	corruptPath := filepath.Join(cfgDir, "proposals.json")
	if err := os.WriteFile(corruptPath, []byte("{corrupt json"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := ReadProposalsSummary(context.Background(), corruptPath, ExportOptions{})
	if sum == nil || sum.State != ProposalsSummaryError || sum.Error == "" {
		t.Fatalf("IN-3 VIOLATION: expected error summary on corrupt store, got %+v", sum)
	}
}

func TestDumpProposalsSummaryDriftAndMissingIN7(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "crolendar")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	propPath := filepath.Join(cfgDir, "proposals.json")
	store, err := NewProposalStore(propPath)
	if err != nil {
		t.Fatal(err)
	}
	approver, err := NewHumanApprover("cli")
	if err != nil {
		t.Fatal(err)
	}

	// Create two k8s_yaml exports: one will be drifted on disk, one will be deleted (missing).
	outDrifted := filepath.Join(dir, "drifted.yaml")
	outMissing := filepath.Join(dir, "missing.yaml")

	p1, err := store.Propose(ProposeInput{
		Title: "Drifted job", Command: "echo hi", ScheduleKind: ScheduleCron, ScheduleExpr: "0 1 * * *",
		Target: ExportTargetK8sYAML, K8sOutputPath: outDrifted, Proposer: "user",
	})
	if err != nil {
		t.Fatal(err)
	}
	p1, err = store.SetK8sOutputPath(approver, p1.ID, outDrifted)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApproveAndExport(context.Background(), approver, p1.ID, p1.ContentHash, ExportOptions{K8sOutputPath: outDrifted}); err != nil {
		t.Fatal(err)
	}

	p2, err := store.Propose(ProposeInput{
		Title: "Missing job", Command: "echo bye", ScheduleKind: ScheduleCron, ScheduleExpr: "0 2 * * *",
		Target: ExportTargetK8sYAML, K8sOutputPath: outMissing, Proposer: "user",
	})
	if err != nil {
		t.Fatal(err)
	}
	p2, err = store.SetK8sOutputPath(approver, p2.ID, outMissing)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApproveAndExport(context.Background(), approver, p2.ID, p2.ContentHash, ExportOptions{K8sOutputPath: outMissing}); err != nil {
		t.Fatal(err)
	}

	// Mutate drifted.yaml and delete missing.yaml.
	if err := os.WriteFile(outDrifted, []byte("# edited externally\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(outMissing); err != nil {
		t.Fatal(err)
	}

	sum := ReadProposalsSummary(context.Background(), propPath, ExportOptions{})
	if sum.State != ProposalsSummaryOK || len(sum.Items) != 2 {
		t.Fatalf("IN-7 VIOLATION: expected 2 surfaced drift/missing items, got %+v", sum)
	}
	byID := map[string]DumpProposalItem{}
	for _, it := range sum.Items {
		byID[it.ID] = it
	}
	if byID[p1.ID].Drift != DriftDrifted || byID[p1.ID].UIStatus != "drifted" {
		t.Fatalf("expected p1 drifted, got %+v", byID[p1.ID])
	}
	if byID[p2.ID].Drift != DriftMissing || byID[p2.ID].UIStatus != "missing" {
		t.Fatalf("expected p2 missing, got %+v", byID[p2.ID])
	}
}

func TestDumpProposalsSummaryBoundsAndSanitizationIN4IN8(t *testing.T) {
	// 1. Cap at MaxDumpProposalSummaries (50) with Truncated=true when 60 pending exist.
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "crolendar")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	propPath := filepath.Join(cfgDir, "proposals.json")
	now := time.Now().UTC()
	var list []Proposal
	for i := 0; i < 60; i++ {
		id := fmt.Sprintf("prop-%04d", i)
		list = append(list, Proposal{
			ID:        id,
			State:     ProposalPending,
			Target:    ExportTargetSystemd,
			Proposer:  "agent",
			CreatedAt: now.Add(time.Duration(i) * time.Second),
			Job: JobSpec{
				ID:       id,
				Source:   "crolendar",
				Title:    fmt.Sprintf("Job %d %s", i, strings.Repeat("x", 220)),
				Schedule: Schedule{Kind: ScheduleCron, CronExpr: "0 2 * * *"},
			},
			Command:     "echo secret",
			ContentHash: strings.Repeat("a", 64),
		})
	}
	raw, err := json.Marshal(proposalsFileEnvelope{
		SchemaVersion: currentProposalsSchemaVersion,
		Proposals:     list,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(propPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	sum := ReadProposalsSummary(context.Background(), propPath, ExportOptions{})
	if sum.State != ProposalsSummaryOK || sum.PendingCount != 60 || !sum.Truncated || len(sum.Items) != MaxDumpProposalSummaries {
		t.Fatalf("IN-8 VIOLATION: expected 60 pending capped at %d with truncated=true, got %+v", MaxDumpProposalSummaries, sum)
	}
	if len(sum.Items[0].Title) > maxDumpProposalTitleBytes {
		t.Fatalf("IN-4 VIOLATION: oversized title: %q (len=%d)", sum.Items[0].Title, len(sum.Items[0].Title))
	}

	// Verify consumer-boundary sanitization strips ANSI/bidi even from hostile remote wire payloads (IN-4).
	wire := &DumpProposalsSummary{
		State:        ProposalsSummaryOK,
		PendingCount: 1,
		TotalCount:   1,
		Items: []DumpProposalItem{{
			ID:       "prop-wire-1",
			Title:    "Hostile \x1b[31mRED\x1b[0m \u202Ebidi",
			Target:   ExportTargetSystemd,
			Schedule: "0 2 * * *",
			UIStatus: "waiting on you",
		}},
	}
	if err := sanitizeAndValidateDumpProposalsSummary(wire); err != nil {
		t.Fatalf("sanitizeAndValidateDumpProposalsSummary failed: %v", err)
	}
	if strings.Contains(wire.Items[0].Title, "\x1b") || strings.ContainsRune(wire.Items[0].Title, '\u202E') {
		t.Fatalf("IN-4 VIOLATION: wire sanitizer failed to strip ANSI/bidi: %q", wire.Items[0].Title)
	}

	// 2. Hostile 10k-entry proposals file fails cleanly with ProposalsSummaryError (IN-8).
	hostilePath := filepath.Join(cfgDir, "hostile.json")
	var hostile bytes.Buffer
	hostile.WriteString(`{"schema_version":1,"proposals":[`)
	for i := 0; i < 10000; i++ {
		if i > 0 {
			hostile.WriteByte(',')
		}
		fmt.Fprintf(&hostile, `{"id":"prop-%05d","state":"pending","target":"systemd","proposer":"x","created_at":"2026-12-13T00:00:00Z","job":{"title":"t","schedule":{"kind":"cron","cron_expr":"0 1 * * *"}},"command":"true","content_hash":"%s"}`, i, strings.Repeat("b", 64))
	}
	hostile.WriteString(`]}`)
	if err := os.WriteFile(hostilePath, hostile.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	hostileSum := ReadProposalsSummary(context.Background(), hostilePath, ExportOptions{})
	if hostileSum.State != ProposalsSummaryError {
		t.Fatalf("IN-8 VIOLATION: expected error for 10k-entry hostile store, got %+v", hostileSum)
	}
}
