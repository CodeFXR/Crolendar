package core

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuditG01_BuildDumpEnvelopeReportsTruncationAndReconcilesStatuses(t *testing.T) {
	total := maxDumpJobs + 7
	jobs := make([]JobSpec, total)
	for i := 0; i < total; i++ {
		jobs[i] = JobSpec{
			SchemaVersion: CurrentJobSpecSchemaVersion,
			ID:            fmt.Sprintf("cron-%d", i),
			Source:        "cron",
			Title:         fmt.Sprintf("job-%d", i),
			Schedule:      Schedule{Kind: ScheduleCron, CronExpr: "0 1 * * *"},
		}
	}
	res := ProviderLoadResult{
		Jobs: jobs,
		Statuses: []ProviderStatus{{
			Name:  "cron",
			Kind:  SourceKindLocal,
			Count: total,
		}},
	}
	env, err := BuildDumpEnvelope(res, "UTC", time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("BuildDumpEnvelope failed: %v", err)
	}
	if len(env.Jobs) != maxDumpJobs {
		t.Fatalf("G-01 expected %d jobs, got %d", maxDumpJobs, len(env.Jobs))
	}
	if len(env.Warnings) == 0 || !strings.Contains(env.Warnings[0], "omitted") {
		t.Fatalf("G-01 expected truncation warning in env.Warnings, got %v", env.Warnings)
	}
	if len(env.Statuses) != 1 || env.Statuses[0].Count != maxDumpJobs || env.Statuses[0].SkippedCount != 7 {
		t.Fatalf("G-01 expected reconciled status count=%d skipped=7, got %+v", maxDumpJobs, env.Statuses)
	}
}

func TestAuditG02L2L8W1_CachedCrontabCancelErrorReadOnlyListAndWarningLengthCap(t *testing.T) {
	// L2: List() and Get() on a missing dir/file must NOT create dirs or lock files.
	baseDir := t.TempDir()
	missingDir := filepath.Join(baseDir, "never-created")
	missingStore, err := NewProposalStore(filepath.Join(missingDir, "proposals.json"))
	if err != nil {
		t.Fatal(err)
	}
	if ps, _, err := missingStore.List(); err != nil || len(ps) != 0 {
		t.Fatalf("L2 expected empty List without error, got ps=%d err=%v", len(ps), err)
	}
	if _, err := missingStore.Get("p-abcdef123456"); err == nil {
		t.Fatal("L2 expected Get on missing store to return not found")
	}
	if _, statErr := os.Stat(missingDir); !os.IsNotExist(statErr) {
		t.Fatalf("L2 read-only List/Get created directory %s", missingDir)
	}

	// G-02 / L8: ReadProposalsSummary caches crontab -l to at most 1 call across multiple
	// exported crontab proposals, and canceled ctx returns ProposalsSummaryError + Truncated=true.
	store, _ := newTestProposalStore(t)
	approver, _ := NewHumanApprover("cli")
	crontabRaw := ""
	var readCalls atomic.Int32
	fakeCrontabIO := CrontabExportIO{
		Read: func(ctx context.Context) (string, bool, error) {
			readCalls.Add(1)
			return crontabRaw, crontabRaw != "", nil
		},
		Install: func(ctx context.Context, tmpPath string) error {
			b, err := os.ReadFile(tmpPath)
			if err != nil {
				return err
			}
			crontabRaw = string(b)
			return nil
		},
	}
	for i := 0; i < 4; i++ {
		p, err := store.Propose(ProposeInput{
			Title:        fmt.Sprintf("Cron batch %d", i),
			Command:      fmt.Sprintf("/usr/bin/true %d", i),
			ScheduleExpr: "0 2 * * *",
			Target:       ExportTargetCrontab,
			Proposer:     "user",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.ApproveAndExport(context.Background(), approver, p.ID, p.ContentHash, ExportOptions{CrontabIO: fakeCrontabIO}); err != nil {
			t.Fatal(err)
		}
	}
	readCalls.Store(0)
	sum := ReadProposalsSummary(context.Background(), store.Path(), ExportOptions{CrontabIO: fakeCrontabIO})
	if sum.State != ProposalsSummaryOK {
		t.Fatalf("G-02 expected OK summary, got %+v", sum)
	}
	if got := readCalls.Load(); got != 1 {
		t.Fatalf("G-02 expected crontab -l called exactly once for 4 exported crontab proposals, got %d", got)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	canceledSum := ReadProposalsSummary(canceledCtx, store.Path(), ExportOptions{CrontabIO: fakeCrontabIO})
	if canceledSum.State != ProposalsSummaryError || !canceledSum.Truncated {
		t.Fatalf("L8 expected State=error and Truncated=true on canceled context, got %+v", canceledSum)
	}

	// W1: SanitizeAndCapWarnings caps individual warning length at 512 bytes.
	huge := strings.Repeat("A", 16*1024)
	capped := SanitizeAndCapWarnings([]string{huge})
	if len(capped) != 1 || len(capped[0]) > maxProviderWarningBytes {
		t.Fatalf("W1 expected warning truncated to <=%d bytes, got len=%d", maxProviderWarningBytes, len(capped[0]))
	}
}
