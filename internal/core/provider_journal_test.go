package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func journalJSONLine(fields map[string]string) string {
	b, err := json.Marshal(fields)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func usecStr(t time.Time) string {
	return fmt.Sprintf("%d", t.UnixMicro())
}

func TestJournalJ1UnavailableQuietState(t *testing.T) {
	jobs := []JobSpec{
		{
			SchemaVersion: CurrentJobSpecSchemaVersion,
			ID:            "system:logrotate.timer",
			Source:        "systemd",
			Owner:         "system",
			Title:         "logrotate.timer",
			TargetUnit:    "logrotate.service",
			Schedule:      mustCron(t, "0 0 * * *", "UTC"),
		},
	}

	for name, runner := range map[string]journalRunnerFunc{
		"missing_binary": func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
			return nil, false, "", exec.ErrNotFound
		},
		"no_journal_files": func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
			return nil, false, "No journal files were found.\n", errors.New("exit status 1")
		},
	} {
		p := NewJournalHistoryProvider()
		p.runner = runner
		out, hist := p.EnrichJobs(context.Background(), jobs)
		if hist.Availability != HistoryUnavailable {
			t.Fatalf("J-1 (%s): expected HistoryUnavailable, got %+v", name, hist)
		}
		if len(hist.Warnings) != 0 {
			t.Fatalf("J-1 (%s): expected quiet unavailable state (0 warnings), got %v", name, hist.Warnings)
		}
		if len(out) != 1 || out[0].LastRun != nil || out[0].Duration != 0 {
			t.Fatalf("J-1 (%s): expected job untouched, got %+v", name, out[0])
		}
	}
}

func TestJournalJ2MultiDaemonCronAndSystemdCoverage(t *testing.T) {
	t0 := time.Date(2026, 6, 10, 2, 0, 0, 0, time.UTC)
	t1 := t0.Add(45 * time.Second)
	t2 := time.Date(2026, 6, 11, 2, 0, 0, 0, time.UTC)
	t3 := t2.Add(12 * time.Second)
	t4 := time.Date(2026, 6, 12, 2, 0, 0, 0, time.UTC)
	t5 := t4.Add(5 * time.Second)

	sysOut := strings.Join([]string{
		// Run 1 (logrotate.service): success, 45s
		journalJSONLine(map[string]string{
			"UNIT": "logrotate.service", "MESSAGE_ID": sdMsgUnitStarting, "INVOCATION_ID": "inv-1",
			"_BOOT_ID": "boot-1", "__REALTIME_TIMESTAMP": usecStr(t0), "__MONOTONIC_TIMESTAMP": "100000000",
			"MESSAGE": "Starting logrotate.service...",
		}),
		journalJSONLine(map[string]string{
			"UNIT": "logrotate.service", "MESSAGE_ID": sdMsgUnitStopped, "INVOCATION_ID": "inv-1",
			"_BOOT_ID": "boot-1", "__REALTIME_TIMESTAMP": usecStr(t1), "__MONOTONIC_TIMESTAMP": "145000000",
			"MESSAGE": "logrotate.service: Deactivated successfully.",
		}),
		// Skipped unmet condition must NOT invent a run
		journalJSONLine(map[string]string{
			"UNIT": "logrotate.service", "MESSAGE_ID": sdMsgUnitStarted, "JOB_RESULT": "done", "INVOCATION_ID": "inv-1",
			"_BOOT_ID": "boot-1", "__REALTIME_TIMESTAMP": usecStr(t1.Add(time.Hour)),
			"MESSAGE": "logrotate.service skipped, unmet condition check ConditionACPower=true",
		}),
		// Run 2 (backup.service): failed via UNIT_RESULT=exit-code, 12s
		journalJSONLine(map[string]string{
			"UNIT": "backup.service", "MESSAGE_ID": sdMsgUnitStarting, "INVOCATION_ID": "inv-2",
			"_BOOT_ID": "boot-1", "__REALTIME_TIMESTAMP": usecStr(t2), "__MONOTONIC_TIMESTAMP": "200000000",
		}),
		journalJSONLine(map[string]string{
			"UNIT": "backup.service", "MESSAGE_ID": sdMsgUnitFailed, "UNIT_RESULT": "exit-code", "INVOCATION_ID": "inv-2",
			"_BOOT_ID": "boot-1", "__REALTIME_TIMESTAMP": usecStr(t3), "__MONOTONIC_TIMESTAMP": "212000000",
		}),
		// Run 3 (oom.service): killed via EXIT_CODE=killed, 5s
		journalJSONLine(map[string]string{
			"UNIT": "oom.service", "MESSAGE_ID": sdMsgUnitStarting, "INVOCATION_ID": "inv-3",
			"_BOOT_ID": "boot-1", "__REALTIME_TIMESTAMP": usecStr(t4), "__MONOTONIC_TIMESTAMP": "300000000",
		}),
		journalJSONLine(map[string]string{
			"UNIT": "oom.service", "MESSAGE_ID": sdMsgUnitProcessExit, "EXIT_CODE": "killed", "EXIT_STATUS": "9", "INVOCATION_ID": "inv-3",
			"_BOOT_ID": "boot-1", "__REALTIME_TIMESTAMP": usecStr(t5), "__MONOTONIC_TIMESTAMP": "305000000",
		}),
	}, "\n")

	cronOut := strings.Join([]string{
		// Daemon format 1: cronie CMD + CMDEND (30s, outcome unknown per J-7)
		journalJSONLine(map[string]string{
			"SYSLOG_IDENTIFIER": "CROND", "_BOOT_ID": "boot-1",
			"__REALTIME_TIMESTAMP": usecStr(t0), "__MONOTONIC_TIMESTAMP": "400000000",
			"MESSAGE": "(alice) CMD (/usr/local/bin/sync-data)",
		}),
		journalJSONLine(map[string]string{
			"SYSLOG_IDENTIFIER": "CROND", "_BOOT_ID": "boot-1",
			"__REALTIME_TIMESTAMP": usecStr(t0.Add(30 * time.Second)), "__MONOTONIC_TIMESTAMP": "430000000",
			"MESSAGE": "(alice) CMDEND (/usr/local/bin/sync-data)",
		}),
		// Daemon format 2: anacron started + terminated with exit status: 0
		journalJSONLine(map[string]string{
			"SYSLOG_IDENTIFIER": "anacron", "_BOOT_ID": "boot-1",
			"__REALTIME_TIMESTAMP": usecStr(t2), "__MONOTONIC_TIMESTAMP": "500000000",
			"MESSAGE": "Job `nightly-anacron' started",
		}),
		journalJSONLine(map[string]string{
			"SYSLOG_IDENTIFIER": "anacron", "_BOOT_ID": "boot-1",
			"__REALTIME_TIMESTAMP": usecStr(t2.Add(10 * time.Second)), "__MONOTONIC_TIMESTAMP": "510000000",
			"MESSAGE": "Job `nightly-anacron' terminated (exit status: 0)",
		}),
	}, "\n")

	jobs := []JobSpec{
		{SchemaVersion: 1, ID: "system:logrotate.timer", Source: "systemd", Owner: "system", Title: "logrotate.timer", TargetUnit: "logrotate.service", Schedule: mustCron(t, "0 2 * * *", "UTC")},
		{SchemaVersion: 1, ID: "system:backup.timer", Source: "systemd", Owner: "system", Title: "backup.timer", TargetUnit: "backup.service", Schedule: mustCron(t, "0 2 * * *", "UTC")},
		{SchemaVersion: 1, ID: "system:oom.timer", Source: "systemd", Owner: "system", Title: "oom.timer", TargetUnit: "oom.service", Schedule: mustCron(t, "0 2 * * *", "UTC")},
		{SchemaVersion: 1, ID: "cron-1", Source: "cron", Title: "/usr/local/bin/sync-data", Schedule: mustCron(t, "0 2 * * *", "UTC")},
		{SchemaVersion: 1, ID: "cron-2", Source: "cron", Title: "nightly-anacron", Schedule: mustCron(t, "0 2 * * *", "UTC")},
	}

	p := NewJournalHistoryProvider()
	p.currentUser = "alice"
	p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "SYSLOG_IDENTIFIER=CROND") {
			return []byte(cronOut), false, "", nil
		}
		return []byte(sysOut), false, "", nil
	}

	out, hist := p.EnrichJobs(context.Background(), jobs)
	if hist.Availability != HistoryAvailable {
		t.Fatalf("expected HistoryAvailable, got %+v", hist)
	}
	if strings.Join(hist.CoveredSources, ",") != "systemd,cron" {
		t.Fatalf("J-2 expected covered_sources [systemd cron], got %v", hist.CoveredSources)
	}
	// Verify systemd runs
	if out[0].LastRun == nil || out[0].LastRun.Outcome != RunOutcomeSuccess || !out[0].LastRun.HasDuration || out[0].LastRun.Duration != 45*time.Second || out[0].Duration != 45*time.Second {
		t.Fatalf("logrotate mismatch: %+v dur=%v", out[0].LastRun, out[0].Duration)
	}
	if out[1].LastRun == nil || out[1].LastRun.Outcome != RunOutcomeFailure || out[1].LastRun.Duration != 12*time.Second {
		t.Fatalf("backup failure mismatch: %+v", out[1].LastRun)
	}
	if out[2].LastRun == nil || out[2].LastRun.Outcome != RunOutcomeFailure || out[2].LastRun.Duration != 5*time.Second {
		t.Fatalf("oom killed mismatch: %+v", out[2].LastRun)
	}
	// Verify cronie (unknown outcome, 30s duration) & anacron (success, 10s duration)
	if out[3].LastRun == nil || out[3].LastRun.Outcome != RunOutcomeUnknown || !out[3].LastRun.HasDuration || out[3].LastRun.Duration != 30*time.Second {
		t.Fatalf("cronie mismatch: %+v", out[3].LastRun)
	}
	if out[4].LastRun == nil || out[4].LastRun.Outcome != RunOutcomeSuccess || !out[4].LastRun.HasDuration || out[4].LastRun.Duration != 10*time.Second {
		t.Fatalf("anacron mismatch: %+v", out[4].LastRun)
	}
}

func TestJournalJ3ExactMatchAndUnattributedCronRuns(t *testing.T) {
	t0 := time.Date(2026, 6, 10, 5, 0, 0, 0, time.UTC)
	cronOut := strings.Join([]string{
		// Ambiguous command shared by two cron jobs -> must NOT attach to either!
		journalJSONLine(map[string]string{"SYSLOG_IDENTIFIER": "CROND", "__REALTIME_TIMESTAMP": usecStr(t0), "MESSAGE": "(alice) CMD (/usr/bin/dup-job)"}),
		// Truncated command -> must NOT guess!
		journalJSONLine(map[string]string{"SYSLOG_IDENTIFIER": "CROND", "__REALTIME_TIMESTAMP": usecStr(t0.Add(time.Minute)), "MESSAGE": "(alice) CMD (/usr/bin/unique-cmd...)"}),
		// Different user (root vs alice) -> must NOT attach!
		journalJSONLine(map[string]string{"SYSLOG_IDENTIFIER": "CROND", "__REALTIME_TIMESTAMP": usecStr(t0.Add(2 * time.Minute)), "MESSAGE": "(root) CMD (/usr/bin/unique-cmd)"}),
		// Unrelated unknown command -> counted as unattributed
		journalJSONLine(map[string]string{"SYSLOG_IDENTIFIER": "CROND", "__REALTIME_TIMESTAMP": usecStr(t0.Add(3 * time.Minute)), "MESSAGE": "(alice) CMD (/usr/bin/some-other-script)"}),
		// Exact unambiguous match for alice -> MUST match!
		journalJSONLine(map[string]string{"SYSLOG_IDENTIFIER": "CROND", "__REALTIME_TIMESTAMP": usecStr(t0.Add(4 * time.Minute)), "MESSAGE": "(alice) CMD (/usr/bin/unique-cmd)"}),
	}, "\n")

	jobs := []JobSpec{
		{SchemaVersion: 1, ID: "c-dup-1", Source: "cron", Title: "/usr/bin/dup-job", Schedule: mustCron(t, "0 5 * * *", "UTC")},
		{SchemaVersion: 1, ID: "c-dup-2", Source: "cron", Title: "/usr/bin/dup-job", Schedule: mustCron(t, "0 6 * * *", "UTC")},
		{SchemaVersion: 1, ID: "c-uniq", Source: "cron", Title: "/usr/bin/unique-cmd", Schedule: mustCron(t, "0 7 * * *", "UTC")},
	}

	p := NewJournalHistoryProvider()
	p.currentUser = "alice"
	p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
		return []byte(cronOut), false, "", nil
	}
	out, hist := p.EnrichJobs(context.Background(), jobs)
	if out[0].LastRun != nil || out[1].LastRun != nil {
		t.Fatalf("J-3 violated: ambiguous cron command matched a job: %+v %+v", out[0].LastRun, out[1].LastRun)
	}
	if out[2].LastRun == nil || !out[2].LastRun.Start.Equal(t0.Add(4*time.Minute)) {
		t.Fatalf("J-3 expected exact unique match, got %+v", out[2].LastRun)
	}
	if hist.UnattributedRuns != 4 {
		t.Fatalf("J-3 expected 4 unattributed cron runs, got %d", hist.UnattributedRuns)
	}
}

func TestJournalJ4DecisionBViewerTimezoneAndJ5IncompleteDuration(t *testing.T) {
	nyLoc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skipf("tzdata unavailable: %v", err)
	}
	// Run started at 2026-06-15 02:30 UTC == 2026-06-14 22:30 EDT (America/New_York).
	// Under Decision B / J-4, viewer in NY sees this failure on June 14, while UTC viewer sees June 15.
	runStart := time.Date(2026, 6, 15, 2, 30, 0, 0, time.UTC)

	sysOut := strings.Join([]string{
		// Incomplete start only (no finish) -> J-5: End == nil, HasDuration == false, Duration == 0
		journalJSONLine(map[string]string{
			"UNIT": "hang.service", "MESSAGE_ID": sdMsgUnitStarting, "INVOCATION_ID": "inv-hang",
			"__REALTIME_TIMESTAMP": usecStr(runStart),
		}),
		// Terminal-only failure (no Starting observed) -> J-5: End == nil, HasDuration == false, Outcome == failure
		journalJSONLine(map[string]string{
			"UNIT": "crash.service", "MESSAGE_ID": sdMsgUnitFailed, "UNIT_RESULT": "timeout", "INVOCATION_ID": "inv-crash",
			"__REALTIME_TIMESTAMP": usecStr(runStart),
		}),
	}, "\n")

	jobs := []JobSpec{
		{SchemaVersion: 1, ID: "system:hang.timer", Source: "systemd", Owner: "system", Title: "hang.timer", TargetUnit: "hang.service", TimeZone: "Asia/Tokyo", Schedule: mustCron(t, "0 9 * * *", "Asia/Tokyo")},
		{SchemaVersion: 1, ID: "system:crash.timer", Source: "systemd", Owner: "system", Title: "crash.timer", TargetUnit: "crash.service", TimeZone: "Asia/Tokyo", Schedule: mustCron(t, "0 9 * * *", "Asia/Tokyo")},
	}
	p := NewJournalHistoryProvider()
	p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
		return []byte(sysOut), false, "", nil
	}
	out, _ := p.EnrichJobs(context.Background(), jobs)

	// J-5: neither incomplete run may invent a duration or feed JobSpec.Duration.
	for i, j := range out {
		if j.LastRun == nil || j.LastRun.End != nil || j.LastRun.HasDuration || j.LastRun.Duration != 0 || j.Duration != 0 {
			t.Fatalf("J-5 violated on job %d: lastRun=%+v jobDur=%v", i, j.LastRun, j.Duration)
		}
	}
	if out[0].LastRun.Outcome != RunOutcomeUnknown || out[1].LastRun.Outcome != RunOutcomeFailure {
		t.Fatalf("unexpected outcomes: hang=%v crash=%v", out[0].LastRun.Outcome, out[1].LastRun.Outcome)
	}

	// J-4: viewer in NY sees crash on June 14, not June 15; viewer in UTC sees June 15.
	if got := DayFailureCount(out, time.Date(2026, 6, 14, 12, 0, 0, 0, nyLoc)); got != 1 {
		t.Fatalf("J-4 expected 1 failure on June 14 in NY viewer zone, got %d", got)
	}
	if got := DayFailureCount(out, time.Date(2026, 6, 15, 12, 0, 0, 0, nyLoc)); got != 0 {
		t.Fatalf("J-4 expected 0 failures on June 15 in NY viewer zone, got %d", got)
	}
	if got := DayFailureCount(out, time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)); got != 1 {
		t.Fatalf("J-4 expected 1 failure on June 15 in UTC viewer zone, got %d", got)
	}

	// Wire validation enforces J-5: RunRecord with has_duration=true and nil end must fail UnmarshalJSON.
	badWire := `{"schema_version":1,"id":"a","source":"systemd","title":"t","last_run":{"start":"2026-06-15T00:00:00Z","duration":5000000000,"has_duration":true,"outcome":"unknown"},"schedule":{"kind":"none"}}`
	var spec JobSpec
	if err := json.Unmarshal([]byte(badWire), &spec); err == nil {
		t.Fatal("J-5 wire validation failed: accepted duration without end timestamp")
	}
}

func TestJournalJ6BoundedScanJ7ClassificationJ8NoSecretsJ9Isolation(t *testing.T) {
	base := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	// Build 15 completed runs for one unit to verify MaxRunRecordsPerJob (10) cap and truncation reporting (J-6).
	var sysLines []string
	for i := 0; i < 15; i++ {
		st := base.Add(time.Duration(i) * time.Hour)
		en := st.Add(2 * time.Second)
		inv := fmt.Sprintf("inv-%02d", i)
		sysLines = append(sysLines,
			journalJSONLine(map[string]string{
				"UNIT": "svc.service", "MESSAGE_ID": sdMsgUnitStarting, "INVOCATION_ID": inv,
				"__REALTIME_TIMESTAMP": usecStr(st), "MESSAGE": "Starting SECRET_TOKEN=hunter2",
			}),
			journalJSONLine(map[string]string{
				"UNIT": "svc.service", "MESSAGE_ID": sdMsgUnitStopped, "INVOCATION_ID": inv,
				"__REALTIME_TIMESTAMP": usecStr(en), "MESSAGE": "svc.service: Deactivated successfully. PASSWORD=topsecret",
			}),
		)
	}
	// Cron CMDOUT with secret must be ignored (J-7 & J-8).
	cronLines := strings.Join([]string{
		journalJSONLine(map[string]string{"SYSLOG_IDENTIFIER": "CROND", "__REALTIME_TIMESTAMP": usecStr(base), "MESSAGE": "(alice) CMDOUT (API_KEY=supersecret999)"}),
		journalJSONLine(map[string]string{"SYSLOG_IDENTIFIER": "CROND", "__REALTIME_TIMESTAMP": usecStr(base.Add(time.Minute)), "MESSAGE": "(alice) CMD (/usr/bin/myjob)"}),
	}, "\n")

	jobs := []JobSpec{
		{SchemaVersion: 1, ID: "system:svc.timer", Source: "systemd", Owner: "system", Title: "svc.timer", TargetUnit: "svc.service", Schedule: mustCron(t, "0 * * * *", "UTC")},
		{SchemaVersion: 1, ID: "user:bad.timer", Source: "systemd", Owner: "user", Title: "bad.timer", TargetUnit: "bad.service", Schedule: mustCron(t, "0 * * * *", "UTC")},
		{SchemaVersion: 1, ID: "cron-1", Source: "cron", Title: "/usr/bin/myjob", Schedule: mustCron(t, "0 * * * *", "UTC")},
	}

	failSystem := false
	var seenArgs [][]string
	p := NewJournalHistoryProvider()
	p.currentUser = "alice"
	p.maxLines = 30
	p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
		seenArgs = append(seenArgs, args)
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "--user") {
			// J-9: user scope errors while system + cron still succeed!
			return nil, false, "permission denied on user journal\n", errors.New("exit status 1")
		}
		if strings.Contains(joined, "SYSLOG_IDENTIFIER=CROND") {
			return []byte(cronLines), false, "", nil
		}
		if failSystem {
			return nil, false, "temporary system journal error\n", errors.New("exit status 1")
		}
		return []byte(strings.Join(sysLines, "\n")), false, "", nil
	}

	out, hist := p.EnrichJobs(context.Background(), jobs)
	// J-6: verify --since and -n bounded args were passed, truncation flagged, and per-job capped at 10.
	if len(seenArgs) == 0 || !strings.Contains(strings.Join(seenArgs[0], " "), "--since=-31d") {
		t.Fatalf("J-6 expected bounded --since=-31d in journalctl args, got %v", seenArgs)
	}
	if !hist.Truncated || hist.TruncatedCount != 30 {
		t.Fatalf("J-6 expected Truncated=true count=30, got %+v", hist)
	}
	if len(out[0].RecentRuns) != MaxRunRecordsPerJob {
		t.Fatalf("J-6 expected per-job cap %d, got %d", MaxRunRecordsPerJob, len(out[0].RecentRuns))
	}
	// J-9: user scope failed -> HistoryPartial with warning, while system + cron retained their runs!
	if hist.Availability != HistoryPartial || len(hist.Warnings) == 0 {
		t.Fatalf("J-9 expected HistoryPartial with warning, got %+v", hist)
	}
	if out[0].LastRun == nil || out[2].LastRun == nil {
		t.Fatalf("J-9 expected healthy system and cron jobs to keep history")
	}
	// J-7: CMDOUT must NOT classify cron job as failure.
	if out[2].LastRun.Outcome != RunOutcomeUnknown {
		t.Fatalf("J-7 violated: CMDOUT misclassified cron outcome as %q", out[2].LastRun.Outcome)
	}

	// J-8: zero secrets anywhere in serialized DumpEnvelope!
	env, err := BuildDumpEnvelope(ProviderLoadResult{Jobs: out, History: hist}, "UTC", base)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := EncodeDumpEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"hunter2", "topsecret", "supersecret999"} {
		if strings.Contains(string(blob), secret) {
			t.Fatalf("J-8 violated: secret %q leaked into serialized output!", secret)
		}
	}

	// J-9 reload retention: now transiently fail system scope -> prior svc.timer runs retained!
	failSystem = true
	out2, _ := p.EnrichJobs(context.Background(), jobs)
	if out2[0].LastRun == nil || len(out2[0].RecentRuns) != MaxRunRecordsPerJob {
		t.Fatalf("J-9 expected prior system history retained across transient error, got %+v", out2[0].RecentRuns)
	}
}

func TestJournalTransportRidesFree(t *testing.T) {
	runStart := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	runEnd := runStart.Add(3 * time.Second)
	job := JobSpec{
		SchemaVersion: CurrentJobSpecSchemaVersion,
		ID:            "system:backup.timer",
		Source:        "systemd",
		Owner:         "system",
		Title:         "backup.timer",
		TargetUnit:    "backup.service",
		TimeZone:      "UTC",
		Duration:      3 * time.Second,
		LastRun: &RunRecord{
			Start:       runStart,
			End:         &runEnd,
			Duration:    3 * time.Second,
			HasDuration: true,
			Outcome:     RunOutcomeFailure,
		},
		RecentRuns: []RunRecord{{
			Start:       runStart,
			End:         &runEnd,
			Duration:    3 * time.Second,
			HasDuration: true,
			Outcome:     RunOutcomeFailure,
		}},
		Schedule: mustCron(t, "0 10 * * *", "UTC"),
	}

	// 1. Remote host WITH journald history -> rides across SSH unchanged!
	envWithHist, err := BuildDumpEnvelope(ProviderLoadResult{
		Jobs: []JobSpec{job},
		History: HistorySummary{
			Availability:     HistoryAvailable,
			CoveredSources:   []string{"systemd"},
			UnattributedRuns: 2,
			WindowDays:       31,
		},
	}, "UTC", runEnd)
	if err != nil {
		t.Fatal(err)
	}
	blob1, err := EncodeDumpEnvelope(envWithHist)
	if err != nil {
		t.Fatal(err)
	}
	p1, _ := NewSSHProvider("remote-systemd")
	p1.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		return blob1, false, "", 0, nil
	}
	res1, err := p1.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("SSH ListJobs with history failed: %v", err)
	}
	if len(res1.Jobs) != 1 || res1.Jobs[0].LastRun == nil || res1.Jobs[0].LastRun.Outcome != RunOutcomeFailure || res1.Jobs[0].LastRun.Duration != 3*time.Second {
		t.Fatalf("remote job history lost over transport: %+v", res1.Jobs)
	}
	if res1.History == nil || res1.History.Availability != HistoryAvailable || res1.History.UnattributedRuns != 2 {
		t.Fatalf("remote history summary lost over transport: %+v", res1.History)
	}

	// 2. Remote host WITHOUT journald (e.g. Alpine container) -> reports HistoryUnavailable without failing dump!
	envNoJournal, err := BuildDumpEnvelope(ProviderLoadResult{
		Jobs:    []JobSpec{{SchemaVersion: 1, ID: "cron-1", Source: "cron", Title: "/bin/true", TimeZone: "UTC", Schedule: mustCron(t, "0 1 * * *", "UTC")}},
		History: HistorySummary{Availability: HistoryUnavailable, WindowDays: 31},
	}, "UTC", runEnd)
	if err != nil {
		t.Fatal(err)
	}
	blob2, err := EncodeDumpEnvelope(envNoJournal)
	if err != nil {
		t.Fatal(err)
	}
	p2, _ := NewSSHProvider("remote-alpine")
	p2.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		return blob2, false, "", 0, nil
	}
	res2, err := p2.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("remote without journald should not fail dump: %v", err)
	}
	if res2.History == nil || res2.History.Availability != HistoryUnavailable {
		t.Fatalf("expected remote HistoryUnavailable, got %+v", res2.History)
	}
}
