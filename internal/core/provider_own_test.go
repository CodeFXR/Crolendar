package core

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func make0700Dir(t *testing.T, base, name string) string {
	t.Helper()
	dir := filepath.Join(base, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestOwnJobsHandAuthoredDumpImportCorruptIsolationM6M7M9(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	dir := make0700Dir(t, t.TempDir(), "own")

	// 1. Hand-authored jobs.json with non-UTC timezone, suspended job, newer schema fields (M-9),
	//    and one invalid entry (HM-2 per-entry validation).
	jobsPath := filepath.Join(dir, "jobs.json")
	handAuthored := `{
  "schema_version": 2,
  "future_envelope_field": "ignored-safely",
  "host_timezone": "America/Denver",
  "jobs": [
    {
      "schema_version": 1,
      "id": "ny-report",
      "title": "Daily NY Report",
      "timezone": "America/New_York",
      "raw_schedule": "30 6 * * *",
      "color": "#10B981",
      "future_job_field": {"nested": true},
      "schedule": {
        "kind": "cron",
        "cron_expr": "30 6 * * *",
        "timezone": "America/New_York"
      }
    },
    {
      "schema_version": 1,
      "id": "paused-sync",
      "title": "Paused Warehouse Sync",
      "timezone": "UTC",
      "suspended": true,
      "schedule": {
        "kind": "cron",
        "cron_expr": "0 2 * * *",
        "timezone": "UTC"
      }
    },
    {
      "schema_version": 1,
      "id": "bad-entry",
      "title": "Broken Schedule",
      "schedule": {
        "kind": "cron",
        "cron_expr": "99 99 * * *"
      }
    }
  ]
}`
	if err := os.WriteFile(jobsPath, []byte(handAuthored), 0o600); err != nil {
		t.Fatal(err)
	}

	p := NewOwnJobsProvider(jobsPath)
	p.nowFn = func() time.Time { return now }
	res, err := p.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("OwnJobsProvider.ListJobs failed: %v", err)
	}
	if len(res.Jobs) != 2 || res.SkippedCount != 1 {
		t.Fatalf("expected 2 valid own jobs and 1 skipped, got jobs=%d skipped=%d warns=%v", len(res.Jobs), res.SkippedCount, res.Warnings)
	}
	ny := res.Jobs[0]
	if ny.Source != OwnJobsSource || ny.Owner != OwnJobsSource || ny.TimeZone != "America/New_York" {
		t.Fatalf("unexpected ny-report metadata: %+v", ny)
	}
	// June 15 06:30 America/New_York (EDT = UTC-4) -> 10:30 UTC; next after 12:00 UTC is June 16 10:30 UTC.
	wantNext := time.Date(2026, 6, 16, 10, 30, 0, 0, time.UTC)
	if ny.NextRun == nil || !ny.NextRun.Equal(wantNext) {
		t.Fatalf("expected ny-report NextRun=%v, got %v", wantNext, ny.NextRun)
	}
	if ny.LastRun != nil || len(ny.RecentRuns) != 0 {
		t.Fatal("own jobs must never carry fabricated run history")
	}
	if res.History == nil || res.History.Availability != HistoryUnavailable {
		t.Fatalf("expected own jobs HistoryUnavailable, got %+v", res.History)
	}

	paused := res.Jobs[1]
	if !paused.Suspended || paused.NextRun != nil {
		t.Fatalf("suspended own job must keep Suspended=true and NextRun=nil, got %+v", paused)
	}
	if paused.HasOccurrenceInRange(now, now.AddDate(0, 1, 0)) {
		t.Fatal("suspended own job must not produce upcoming calendar occurrences")
	}

	// M-9 warning for newer schema_version and HM-2 warning for bad-entry present.
	joinedW := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joinedW, "schema_version 2") || !strings.Contains(joinedW, "bad-entry") {
		t.Fatalf("expected M-9 and per-entry warnings, got: %s", joinedW)
	}

	// 2. --dump envelope from another machine is directly valid as jobs.json,
	//    normalizing Source/Owner to "crolendar" and stripping stale imported history.
	importedStart := now.Add(-1 * time.Hour)
	dumpEnv, err := BuildDumpEnvelope(ProviderLoadResult{
		Jobs: []JobSpec{
			{
				SchemaVersion: 1,
				ID:            "remote-backup",
				Source:        "cron",
				Owner:         "alice",
				Title:         "/usr/local/bin/backup.sh",
				TimeZone:      "Europe/Berlin",
				LastRun:       &RunRecord{Start: importedStart, Outcome: RunOutcomeSuccess},
				Schedule:      mustCron(t, "0 4 * * *", "Europe/Berlin"),
			},
		},
	}, "Europe/Berlin", now)
	if err != nil {
		t.Fatal(err)
	}
	dumpBlob, err := EncodeDumpEnvelope(dumpEnv)
	if err != nil {
		t.Fatal(err)
	}
	importPath := filepath.Join(dir, "imported-jobs.json")
	if err := os.WriteFile(importPath, dumpBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	pImp := NewOwnJobsProvider(importPath)
	pImp.nowFn = func() time.Time { return now }
	impRes, err := pImp.ListJobs(context.Background())
	if err != nil || len(impRes.Jobs) != 1 {
		t.Fatalf("importing --dump envelope as jobs.json failed: err=%v res=%+v", err, impRes)
	}
	if impRes.Jobs[0].Source != OwnJobsSource || impRes.Jobs[0].Owner != OwnJobsSource || impRes.Jobs[0].LastRun != nil {
		t.Fatalf("imported dump job must normalize source/owner to crolendar and strip history: %+v", impRes.Jobs[0])
	}

	// 3. M-7: own job titled identically to a cron job stays distinct (no cross-source dedupe).
	cronStub := &ownTestStubProvider{
		name: "cron",
		jobs: []JobSpec{
			{
				SchemaVersion: 1,
				ID:            "remote-backup", // even identical ID!
				Source:        "cron",
				Title:         "/usr/local/bin/backup.sh",
				TimeZone:      "Europe/Berlin",
				Schedule:      mustCron(t, "0 4 * * *", "Europe/Berlin"),
			},
		},
	}
	combined := NewProviderLoaderWithHistory([]JobProvider{cronStub, pImp}, NewJournalHistoryProvider()).Load(context.Background())
	if len(combined.Jobs) != 2 {
		t.Fatalf("M-7 expected 2 distinct jobs across cron and crolendar, got %d", len(combined.Jobs))
	}
	if combined.Jobs[0].Key() == combined.Jobs[1].Key() {
		t.Fatalf("M-7 cross-source key collision: %+v", combined.Jobs[0].Key())
	}

	// 4. M-6: corrupt jobs file -> warning + empty own-jobs source, other sources unaffected, file never clobbered.
	corruptPath := filepath.Join(dir, "corrupt-jobs.json")
	corruptPayload := []byte("{not-valid-json!!!")
	if err := os.WriteFile(corruptPath, corruptPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	beforeHash := sha256.Sum256(corruptPayload)

	pCorrupt := NewOwnJobsProvider(corruptPath)
	corruptLoad := NewProviderLoader([]JobProvider{cronStub, pCorrupt}).Load(context.Background())
	if len(corruptLoad.Jobs) != 1 || corruptLoad.Jobs[0].Source != "cron" {
		t.Fatalf("M-6 corrupt own jobs must leave other sources unaffected: %+v", corruptLoad.Jobs)
	}
	if len(corruptLoad.Statuses) != 2 || corruptLoad.Statuses[1].Count != 0 || len(corruptLoad.Statuses[1].Warnings) == 0 {
		t.Fatalf("M-6 expected empty crolendar status with warning, got %+v", corruptLoad.Statuses)
	}
	afterBytes, err := os.ReadFile(corruptPath)
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(afterBytes) != beforeHash {
		t.Fatal("M-6 corrupt jobs file was modified/clobbered on disk!")
	}

	// 5. Symlink refusal (Unix) + atomic 0600 SaveOwnJobs round-trip.
	if runtime.GOOS != "windows" {
		symPath := filepath.Join(dir, "symlink-jobs.json")
		if err := os.Symlink(jobsPath, symPath); err != nil {
			t.Fatal(err)
		}
		symJobs, _, symWarns := LoadOwnJobs(symPath, now)
		if len(symJobs) != 0 || len(symWarns) == 0 {
			t.Fatalf("expected symlink jobs.json refusal with warning, got jobs=%d warns=%v", len(symJobs), symWarns)
		}
	}

	savedPath := filepath.Join(dir, "saved-jobs.json")
	if err := SaveOwnJobs(savedPath, []JobSpec{ny, paused}); err != nil {
		t.Fatalf("SaveOwnJobs failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(savedPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions on saved jobs.json, got %o", info.Mode().Perm())
		}
	}
	reloaded, sk, rw := LoadOwnJobs(savedPath, now)
	if len(reloaded) != 2 || sk != 0 || len(rw) != 0 {
		t.Fatalf("SaveOwnJobs round-trip failed: len=%d skipped=%d warns=%v", len(reloaded), sk, rw)
	}
	var envCheck DumpEnvelope
	rawSaved, _ := os.ReadFile(savedPath)
	if err := json.Unmarshal(rawSaved, &envCheck); err != nil || envCheck.SchemaVersion != 1 || len(envCheck.Jobs) != 2 {
		t.Fatalf("saved jobs.json is not valid DumpEnvelope v1: err=%v env=%+v", err, envCheck)
	}

	// 6. SEC-42 / SEC-43: SaveOwnJobs rejects whitespace-only, control-only, and colliding
	// internal-whitespace IDs/titles (full round-trip parity with LoadOwnJobs & MCP).
	if err := SaveOwnJobs(filepath.Join(dir, "ws-id.json"), []JobSpec{
		{SchemaVersion: 1, ID: "   ", Source: OwnJobsSource, Title: "Valid", Schedule: mustCron(t, "0 1 * * *", "UTC")},
	}); err == nil {
		t.Fatal("SEC-42 expected SaveOwnJobs to reject whitespace-only ID")
	}
	if err := SaveOwnJobs(filepath.Join(dir, "ws-title.json"), []JobSpec{
		{SchemaVersion: 1, ID: "ok-id", Source: OwnJobsSource, Title: "   ", Schedule: mustCron(t, "0 1 * * *", "UTC")},
	}); err == nil {
		t.Fatal("SEC-42 expected SaveOwnJobs to reject whitespace-only Title")
	}
	if err := SaveOwnJobs(filepath.Join(dir, "ctrl-title.json"), []JobSpec{
		{SchemaVersion: 1, ID: "ok-id", Source: OwnJobsSource, Title: "\x1b[31m\x07\u202e", Schedule: mustCron(t, "0 1 * * *", "UTC")},
	}); err == nil {
		t.Fatal("SEC-43 expected SaveOwnJobs to reject control-only Title")
	}
	if err := SaveOwnJobs(filepath.Join(dir, "dup-ws-id.json"), []JobSpec{
		{SchemaVersion: 1, ID: "night shift", Source: OwnJobsSource, Title: "One", Schedule: mustCron(t, "0 1 * * *", "UTC")},
		{SchemaVersion: 1, ID: "night  shift", Source: OwnJobsSource, Title: "Two", Schedule: mustCron(t, "0 2 * * *", "UTC")},
	}); err == nil {
		t.Fatal("SEC-43 expected SaveOwnJobs to reject internal-whitespace-colliding IDs")
	}
	// SEC-44: SaveOwnJobs rejects invalid TimeZone and invalid Color symmetrically with LoadOwnJobs.
	if err := SaveOwnJobs(filepath.Join(dir, "bad-tz.json"), []JobSpec{
		{SchemaVersion: 1, ID: "ok-id", Source: OwnJobsSource, Title: "BadTZ", TimeZone: "Mars/Olympus", Schedule: mustCron(t, "0 1 * * *", "UTC")},
	}); err == nil {
		t.Fatal("SEC-44 expected SaveOwnJobs to reject invalid TimeZone")
	}
	if err := SaveOwnJobs(filepath.Join(dir, "bad-color.json"), []JobSpec{
		{SchemaVersion: 1, ID: "ok-id", Source: OwnJobsSource, Title: "BadColor", Color: "not-a-hex", Schedule: mustCron(t, "0 1 * * *", "UTC")},
	}); err == nil {
		t.Fatal("SEC-44 expected SaveOwnJobs to reject invalid Color")
	}

	// 7. SEC-43: LoadOwnJobs collapses internal whitespace in IDs symmetrically and skips duplicates.
	dupPath := filepath.Join(dir, "dup-ws-load.json")
	dupPayload := `{
		"schema_version": 1,
		"jobs": [
			{"schema_version":1,"id":"night shift","source":"crolendar","title":"First","schedule":{"kind":"cron","cron_expr":"0 1 * * *","timezone":"UTC"}},
			{"schema_version":1,"id":"night  shift","source":"crolendar","title":"Second","schedule":{"kind":"cron","cron_expr":"0 2 * * *","timezone":"UTC"}}
		]
	}`
	if err := os.WriteFile(dupPath, []byte(dupPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	dupJobs, dupSkip, dupWarns := LoadOwnJobs(dupPath, now)
	if len(dupJobs) != 1 || dupSkip != 1 || dupJobs[0].ID != "night shift" || len(dupWarns) == 0 {
		t.Fatalf("SEC-43 expected internal-whitespace ID dedup on load, got jobs=%d skip=%d warns=%v", len(dupJobs), dupSkip, dupWarns)
	}

	// 8. SEC-43: NextNOccurrences reports truncated=true even at the MaxOccurrencesPerQuery boundary.
	perMin := mustCron(t, "* * * * *", "UTC")
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 0, 90) // 129,600 minutes > MaxOccurrencesPerQuery (100,000)
	maxRuns, maxTrunc := perMin.NextNOccurrences(start, end, MaxOccurrencesPerQuery, time.UTC)
	if len(maxRuns) != MaxOccurrencesPerQuery || !maxTrunc {
		t.Fatalf("SEC-43 expected NextNOccurrences at MaxOccurrencesPerQuery to return len=%d truncated=true, got len=%d truncated=%v", MaxOccurrencesPerQuery, len(maxRuns), maxTrunc)
	}
}

type ownTestStubProvider struct {
	name string
	jobs []JobSpec
}

func (p *ownTestStubProvider) Name() string { return p.name }

func (p *ownTestStubProvider) ListJobs(ctx context.Context) (ProviderResult, error) {
	return ProviderResult{Jobs: p.jobs}, nil
}

func TestOwnJobsProviderMissingProposalsStoreNoSpuriousWarning(t *testing.T) {
	dir := make0700Dir(t, t.TempDir(), "fresh")
	jobsPath := filepath.Join(dir, "jobs.json")
	proposalsPath := filepath.Join(dir, "proposals.json")

	// Fresh machine: neither jobs.json nor proposals.json exists yet.
	// OwnJobsProvider must succeed with zero jobs and zero warnings.
	p := NewOwnJobsProviderWithProposals(jobsPath, proposalsPath)
	res, err := p.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("OwnJobsProvider.ListJobs on fresh dir failed: %v", err)
	}
	if len(res.Jobs) != 0 {
		t.Fatalf("expected 0 jobs on fresh dir, got %d", len(res.Jobs))
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("expected 0 warnings when proposals.json does not exist yet, got: %v", res.Warnings)
	}

	// Corrupt proposals.json must still surface an honest warning.
	if err := os.WriteFile(proposalsPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	resCorrupt, err := p.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("OwnJobsProvider.ListJobs on corrupt proposals.json failed: %v", err)
	}
	joined := strings.Join(resCorrupt.Warnings, "\n")
	if !strings.Contains(joined, "proposals store unavailable:") {
		t.Fatalf("expected honest warning for corrupt proposals.json, got: %v", resCorrupt.Warnings)
	}
}
