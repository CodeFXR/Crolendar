package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func rawJournalJSONLine(fields map[string]string) string {
	b, err := json.Marshal(fields)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func journalJSONLine(fields map[string]string) string {
	cp := make(map[string]string, len(fields)+5)
	for k, v := range fields {
		cp[k] = v
	}
	if _, hasComm := cp["_COMM"]; !hasComm {
		switch {
		case cp["USER_UNIT"] != "":
			uid := strconv.Itoa(os.Getuid())
			cp["_COMM"] = "systemd"
			cp["_UID"] = uid
			cp["_PID"] = "1095"
			cp["_SYSTEMD_UNIT"] = "user@" + uid + ".service"
			cp["_SYSTEMD_USER_UNIT"] = "init.scope"
		case cp["UNIT"] != "":
			cp["_COMM"] = "systemd"
			cp["_UID"] = "0"
			cp["_PID"] = "1"
			cp["_SYSTEMD_UNIT"] = "init.scope"
		case cp["SYSLOG_IDENTIFIER"] != "":
			cp["_COMM"] = strings.ToLower(cp["SYSLOG_IDENTIFIER"])
			cp["_UID"] = "0"
			cp["_PID"] = "512"
		}
	}
	return rawJournalJSONLine(cp)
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

func TestJournalHardeningSEC36_OversizedLineUnitCapPerJobCapBatchRetentionAndStrictResults(t *testing.T) {
	base := time.Date(2026, 5, 10, 0, 0, 0, 0, time.UTC)

	newTestProvider := func(fn journalRunnerFunc) *JournalHistoryProvider {
		p := NewJournalHistoryProvider()
		p.runner = fn
		p.currentUser = "alice"
		return p
	}

	// 1. Oversized (>512 KiB) JSON line is skipped without aborting subsequent valid events,
	//    and sets Truncated + HistoryPartial (J-6).
	oversized := `{"UNIT":"a.service","MESSAGE":"` + strings.Repeat("x", maxJournalLineBytes+1024) + `","__REALTIME_TIMESTAMP":"1778371200000000"}`
	validStart := journalJSONLine(map[string]string{
		"UNIT": "a.service", "MESSAGE_ID": sdMsgUnitStarting, "INVOCATION_ID": "inv-ok",
		"__REALTIME_TIMESTAMP": usecStr(base),
	})
	validStop := journalJSONLine(map[string]string{
		"UNIT": "a.service", "MESSAGE_ID": sdMsgUnitStopped, "INVOCATION_ID": "inv-ok",
		"MESSAGE":              "Deactivated successfully.",
		"__REALTIME_TIMESTAMP": usecStr(base.Add(2 * time.Second)),
	})
	p1 := newTestProvider(func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
		return []byte(oversized + "\n" + validStart + "\n" + validStop + "\n"), false, "", nil
	})
	jobs1, sum1 := p1.EnrichJobs(context.Background(), []JobSpec{
		{SchemaVersion: 1, ID: "system:a.timer", Source: "systemd", Owner: "system", TargetUnit: "a.service"},
	})
	if jobs1[0].LastRun == nil || jobs1[0].LastRun.Outcome != RunOutcomeSuccess || jobs1[0].LastRun.Duration != 2*time.Second {
		t.Fatalf("expected valid event after oversized line to parse, got %+v", jobs1[0].LastRun)
	}
	if !sum1.Truncated || sum1.Availability != HistoryPartial {
		t.Fatalf("expected Truncated+Partial when oversized line skipped, got %+v", sum1)
	}

	// 2. Per-job >10 run cap sets Truncated + warning (J-6).
	var twelveRuns []string
	for i := 0; i < 12; i++ {
		st := base.Add(time.Duration(i) * time.Hour)
		inv := fmt.Sprintf("inv-%d", i)
		twelveRuns = append(twelveRuns,
			journalJSONLine(map[string]string{"UNIT": "busy.service", "MESSAGE_ID": sdMsgUnitStarting, "INVOCATION_ID": inv, "__REALTIME_TIMESTAMP": usecStr(st)}),
			journalJSONLine(map[string]string{"UNIT": "busy.service", "MESSAGE_ID": sdMsgUnitStopped, "INVOCATION_ID": inv, "MESSAGE": "Deactivated successfully.", "__REALTIME_TIMESTAMP": usecStr(st.Add(time.Second))}),
		)
	}
	p2 := newTestProvider(func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
		return []byte(strings.Join(twelveRuns, "\n") + "\n"), false, "", nil
	})
	jobs2, sum2 := p2.EnrichJobs(context.Background(), []JobSpec{
		{SchemaVersion: 1, ID: "system:busy.timer", Source: "systemd", Owner: "system", TargetUnit: "busy.service"},
	})
	if len(jobs2[0].RecentRuns) != MaxRunRecordsPerJob {
		t.Fatalf("expected %d runs capped per job, got %d", MaxRunRecordsPerJob, len(jobs2[0].RecentRuns))
	}
	if !sum2.Truncated || sum2.Availability != HistoryPartial {
		t.Fatalf("expected Truncated+Partial when per-job cap dropped runs, got %+v", sum2)
	}

	// 3. >200 units per scope reports omitted units + Truncated + Partial (J-6).
	manyJobs := make([]JobSpec, 0, maxJournalTotalUnits+3)
	for i := 0; i < maxJournalTotalUnits+3; i++ {
		manyJobs = append(manyJobs, JobSpec{
			SchemaVersion: 1, ID: fmt.Sprintf("system:u%03d.timer", i),
			Source: "systemd", Owner: "system", TargetUnit: fmt.Sprintf("u%03d.service", i),
		})
	}
	p3 := newTestProvider(func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
		return nil, false, "", nil
	})
	_, sum3 := p3.EnrichJobs(context.Background(), manyJobs)
	if !sum3.Truncated || sum3.Availability != HistoryPartial {
		t.Fatalf("expected Truncated+Partial when units exceed %d cap, got %+v", maxJournalTotalUnits, sum3)
	}

	// 4. Per-batch partial systemd failure retains cached runs for the failed batch (J-9).
	batchJobs := make([]JobSpec, 0, maxJournalUnitsPerBatch+2)
	for i := 0; i < maxJournalUnitsPerBatch+2; i++ {
		batchJobs = append(batchJobs, JobSpec{
			SchemaVersion: 1, ID: fmt.Sprintf("system:b%03d.timer", i),
			Source: "systemd", Owner: "system", TargetUnit: fmt.Sprintf("b%03d.service", i),
		})
	}
	lastUnit := fmt.Sprintf("b%03d.service", maxJournalUnitsPerBatch+1)
	failBatch2 := false
	p4 := newTestProvider(func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, lastUnit) {
			if failBatch2 {
				return nil, false, "temporary I/O timeout", errors.New("exit status 1")
			}
			return []byte(
				journalJSONLine(map[string]string{"UNIT": lastUnit, "MESSAGE_ID": sdMsgUnitStarting, "INVOCATION_ID": "inv-b2", "__REALTIME_TIMESTAMP": usecStr(base)}) + "\n" +
					journalJSONLine(map[string]string{"UNIT": lastUnit, "MESSAGE_ID": sdMsgUnitStopped, "INVOCATION_ID": "inv-b2", "MESSAGE": "Deactivated successfully.", "__REALTIME_TIMESTAMP": usecStr(base.Add(3 * time.Second))}) + "\n",
			), false, "", nil
		}
		return []byte(
			journalJSONLine(map[string]string{"UNIT": "b000.service", "MESSAGE_ID": sdMsgUnitStarting, "INVOCATION_ID": "inv-b1", "__REALTIME_TIMESTAMP": usecStr(base)}) + "\n" +
				journalJSONLine(map[string]string{"UNIT": "b000.service", "MESSAGE_ID": sdMsgUnitStopped, "INVOCATION_ID": "inv-b1", "MESSAGE": "Deactivated successfully.", "__REALTIME_TIMESTAMP": usecStr(base.Add(1 * time.Second))}) + "\n",
		), false, "", nil
	})
	_, _ = p4.EnrichJobs(context.Background(), batchJobs)
	failBatch2 = true
	jobs4, sum4 := p4.EnrichJobs(context.Background(), batchJobs)
	if jobs4[0].LastRun == nil || jobs4[0].LastRun.Duration != 1*time.Second {
		t.Fatalf("expected batch 1 fresh run, got %+v", jobs4[0].LastRun)
	}
	if jobs4[len(jobs4)-1].LastRun == nil || jobs4[len(jobs4)-1].LastRun.Duration != 3*time.Second {
		t.Fatalf("J-9 expected batch 2 retained run when batch 1 succeeds and batch 2 fails, got %+v", jobs4[len(jobs4)-1].LastRun)
	}
	if sum4.Availability != HistoryPartial {
		t.Fatalf("expected HistoryPartial on partial batch failure, got %+v", sum4)
	}

	// 5. Strict UNIT_RESULT / JOB_RESULT classification (J-7):
	//    exec-condition/skipped ignored; canceled/unrecognized -> unknown; start-limit-hit -> failure.
	evLines := strings.Join([]string{
		journalJSONLine(map[string]string{"UNIT": "cond.service", "UNIT_RESULT": "exec-condition", "INVOCATION_ID": "inv-cond", "__REALTIME_TIMESTAMP": usecStr(base)}),
		journalJSONLine(map[string]string{"UNIT": "cancel.service", "JOB_RESULT": "canceled", "INVOCATION_ID": "inv-can", "__REALTIME_TIMESTAMP": usecStr(base)}),
		journalJSONLine(map[string]string{"UNIT": "future.service", "UNIT_RESULT": "custom-future", "INVOCATION_ID": "inv-fut", "__REALTIME_TIMESTAMP": usecStr(base)}),
		journalJSONLine(map[string]string{"UNIT": "limit.service", "UNIT_RESULT": "start-limit-hit", "INVOCATION_ID": "inv-lim", "__REALTIME_TIMESTAMP": usecStr(base)}),
	}, "\n") + "\n"
	p5 := newTestProvider(func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
		return []byte(evLines), false, "", nil
	})
	jobs5, _ := p5.EnrichJobs(context.Background(), []JobSpec{
		{SchemaVersion: 1, ID: "system:cond.timer", Source: "systemd", Owner: "system", TargetUnit: "cond.service"},
		{SchemaVersion: 1, ID: "system:cancel.timer", Source: "systemd", Owner: "system", TargetUnit: "cancel.service"},
		{SchemaVersion: 1, ID: "system:future.timer", Source: "systemd", Owner: "system", TargetUnit: "future.service"},
		{SchemaVersion: 1, ID: "system:limit.timer", Source: "systemd", Owner: "system", TargetUnit: "limit.service"},
	})
	if jobs5[0].LastRun != nil {
		t.Fatalf("expected UNIT_RESULT=exec-condition to be ignored, got %+v", jobs5[0].LastRun)
	}
	if jobs5[1].LastRun == nil || jobs5[1].LastRun.Outcome != RunOutcomeUnknown {
		t.Fatalf("expected JOB_RESULT=canceled -> unknown, got %+v", jobs5[1].LastRun)
	}
	if jobs5[2].LastRun == nil || jobs5[2].LastRun.Outcome != RunOutcomeUnknown {
		t.Fatalf("expected unrecognized UNIT_RESULT -> unknown, got %+v", jobs5[2].LastRun)
	}
	if jobs5[3].LastRun == nil || jobs5[3].LastRun.Outcome != RunOutcomeFailure {
		t.Fatalf("expected UNIT_RESULT=start-limit-hit -> failure, got %+v", jobs5[3].LastRun)
	}
}

func TestJournalHardeningSEC37_PerJobCoverageCacheInvalidationRawLineCapAndJobExecCondition(t *testing.T) {
	base := time.Date(2026, 5, 11, 0, 0, 0, 0, time.UTC)

	newTestProvider := func(fn journalRunnerFunc) *JournalHistoryProvider {
		p := NewJournalHistoryProvider()
		p.runner = fn
		p.currentUser = "alice"
		return p
	}

	// 1. Per-job HistoryNotCovered: system succeeds while user fails, AND omitted unit (>200 cap).
	p1 := newTestProvider(func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "--user") {
			return nil, false, "user journal inaccessible", errors.New("exit status 1")
		}
		return nil, false, "", nil
	})
	jobs1, sum1 := p1.EnrichJobs(context.Background(), []JobSpec{
		{SchemaVersion: 1, ID: "system:ok.timer", Source: "systemd", Owner: "system", TargetUnit: "ok.service"},
		{SchemaVersion: 1, ID: "user:fail.timer", Source: "systemd", Owner: "user", TargetUnit: "fail.service"},
	})
	if jobs1[0].HistoryNotCovered {
		t.Fatal("expected queried system job to be covered")
	}
	if !jobs1[1].HistoryNotCovered {
		t.Fatal("expected failed user-scope job to have HistoryNotCovered=true even though systemd is in CoveredSources")
	}
	if sum1.Availability != HistoryPartial {
		t.Fatalf("expected HistoryPartial, got %+v", sum1)
	}
	// Verify HistoryNotCovered survives JSON wire round-trip (remote --dump parity).
	jobs1[1].Title = "fail.timer"
	jobs1[1].Schedule = mustCron(t, "0 2 * * *", "UTC")
	rawJob, err := json.Marshal(jobs1[1])
	if err != nil {
		t.Fatalf("marshal job with HistoryNotCovered failed: %v", err)
	}
	var decJob JobSpec
	if err := json.Unmarshal(rawJob, &decJob); err != nil || !decJob.HistoryNotCovered {
		t.Fatalf("expected HistoryNotCovered=true after JSON round-trip, err=%v got=%+v", err, decJob)
	}

	// 2. Stale cache invalidation: run -> clean empty query -> transient failure MUST NOT resurrect expired run.
	phase := 1
	p2 := newTestProvider(func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
		switch phase {
		case 1:
			return []byte(
				journalJSONLine(map[string]string{"UNIT": "aging.service", "MESSAGE_ID": sdMsgUnitStarting, "INVOCATION_ID": "inv-old", "__REALTIME_TIMESTAMP": usecStr(base)}) + "\n" +
					journalJSONLine(map[string]string{"UNIT": "aging.service", "MESSAGE_ID": sdMsgUnitStopped, "INVOCATION_ID": "inv-old", "MESSAGE": "Deactivated successfully.", "__REALTIME_TIMESTAMP": usecStr(base.Add(2 * time.Second))}) + "\n",
			), false, "", nil
		case 2:
			// Clean, non-truncated query with zero runs (old run aged out of 31d window).
			return nil, false, "", nil
		default:
			// Subsequent transient failure must NOT resurrect inv-old!
			return nil, false, "temporary I/O error", errors.New("exit status 1")
		}
	})
	agingJobs := []JobSpec{{SchemaVersion: 1, ID: "system:aging.timer", Source: "systemd", Owner: "system", TargetUnit: "aging.service"}}
	jRun1, _ := p2.EnrichJobs(context.Background(), agingJobs)
	if jRun1[0].LastRun == nil {
		t.Fatal("phase 1 expected run")
	}
	phase = 2
	jRun2, _ := p2.EnrichJobs(context.Background(), agingJobs)
	if jRun2[0].LastRun != nil {
		t.Fatalf("phase 2 expected empty runs, got %+v", jRun2[0].LastRun)
	}
	phase = 3
	jRun3, _ := p2.EnrichJobs(context.Background(), agingJobs)
	if jRun3[0].LastRun != nil {
		t.Fatalf("phase 3 transient failure resurrected stale cached run: %+v", jRun3[0].LastRun)
	}
	if !jRun3[0].HistoryNotCovered {
		t.Fatal("phase 3 failed query should mark job HistoryNotCovered=true")
	}

	// 3. Raw line >512 KiB with padded whitespace triggers oversized truncation BEFORE TrimSpace,
	//    and JOB_RESULT=exec-condition is ignored (not a failure).
	paddedOversized := strings.Repeat(" ", maxJournalLineBytes+64) + `{"UNIT":"pad.service"}`
	execCondLine := journalJSONLine(map[string]string{
		"UNIT": "pad.service", "JOB_RESULT": "exec-condition", "INVOCATION_ID": "inv-jc",
		"__REALTIME_TIMESTAMP": usecStr(base),
	})
	p3 := newTestProvider(func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
		return []byte(paddedOversized + "\n" + execCondLine + "\n"), false, "", nil
	})
	j3, sum3 := p3.EnrichJobs(context.Background(), []JobSpec{
		{SchemaVersion: 1, ID: "system:pad.timer", Source: "systemd", Owner: "system", TargetUnit: "pad.service"},
	})
	if !sum3.Truncated || sum3.Availability != HistoryPartial {
		t.Fatalf("expected raw padded >512KiB line to trigger Truncated+Partial, got %+v", sum3)
	}
	if j3[0].LastRun != nil {
		t.Fatalf("expected JOB_RESULT=exec-condition to be ignored, got %+v", j3[0].LastRun)
	}
}

func TestSoakFinding2_UserScopeFallbackNonSplitJournald(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 9, 30, 0, 0, time.UTC)
	t1 := t0.Add(2 * time.Second)
	userJobs := []JobSpec{
		{
			SchemaVersion: CurrentJobSpecSchemaVersion,
			ID:            "user:soak-nightly-backup.timer",
			Source:        "systemd",
			Owner:         "user",
			Title:         "soak-nightly-backup.timer",
			TargetUnit:    "soak-nightly-backup.service",
			Schedule:      mustCron(t, "30 2 * * *", "UTC"),
		},
	}

	userRunLines := strings.Join([]string{
		journalJSONLine(map[string]string{
			"USER_UNIT": "soak-nightly-backup.service", "MESSAGE_ID": sdMsgUnitStarting,
			"INVOCATION_ID": "inv-rocky-1", "_BOOT_ID": "boot-r",
			"__REALTIME_TIMESTAMP": usecStr(t0), "__MONOTONIC_TIMESTAMP": "10000000",
		}),
		journalJSONLine(map[string]string{
			"USER_UNIT": "soak-nightly-backup.service", "MESSAGE_ID": sdMsgUnitStarted,
			"JOB_RESULT": "done", "INVOCATION_ID": "inv-rocky-1", "_BOOT_ID": "boot-r",
			"__REALTIME_TIMESTAMP": usecStr(t1), "__MONOTONIC_TIMESTAMP": "12000000",
		}),
	}, "\n")

	// (a) --user exits 0 with empty stdout (Rocky 10 non-split --output=json) + system-journal USER_UNIT= hit -> runs found.
	t.Run("user_empty_fallback_hit", func(t *testing.T) {
		var calls [][]string
		p := NewJournalHistoryProvider()
		p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
			calls = append(calls, append([]string(nil), args...))
			joined := strings.Join(args, " ")
			if strings.Contains(joined, "--user") {
				return nil, false, "", nil
			}
			// SF-5 / J1: fallback must never filter by _SYSTEMD_UNIT=<unit> (service stdout),
			// while requesting kernel-trusted sender metadata in --output-fields.
			for _, a := range args {
				if strings.HasPrefix(a, "_SYSTEMD_UNIT=") {
					t.Fatalf("SF-5 violated: fallback args filtered on _SYSTEMD_UNIT=: %v", args)
				}
			}
			if !strings.Contains(joined, "_UID") || !strings.Contains(joined, "_COMM") || !strings.Contains(joined, "_PID") {
				t.Fatalf("J1 violated: fallback args missing trusted metadata fields: %v", args)
			}
			if !strings.Contains(joined, "USER_UNIT=soak-nightly-backup.service") {
				t.Fatalf("expected USER_UNIT= match in fallback args, got %v", args)
			}
			return []byte(userRunLines), false, "", nil
		}
		out, hist := p.EnrichJobs(context.Background(), userJobs)
		if len(calls) != 2 {
			t.Fatalf("expected exactly 2 calls (--user + fallback), got %d: %v", len(calls), calls)
		}
		if hist.Availability != HistoryAvailable || len(hist.Warnings) != 0 {
			t.Fatalf("expected clean HistoryAvailable, got %+v", hist)
		}
		if out[0].LastRun == nil || out[0].LastRun.Outcome != RunOutcomeSuccess || out[0].LastRun.Duration != 2*time.Second || out[0].HistoryNotCovered {
			t.Fatalf("expected fallback user run recovered cleanly, got job=%+v", out[0])
		}
	})

	// (a2) --user returns "No journal files were found." (unavailable) + system-journal USER_UNIT= hit -> runs found.
	t.Run("user_unavailable_fallback_hit", func(t *testing.T) {
		calls := 0
		p := NewJournalHistoryProvider()
		p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
			calls++
			if strings.Contains(strings.Join(args, " "), "--user") {
				return nil, false, "No journal files were found.\n", errors.New("exit status 1")
			}
			return []byte(userRunLines), false, "", nil
		}
		out, hist := p.EnrichJobs(context.Background(), userJobs)
		if calls != 2 || hist.Availability != HistoryAvailable || out[0].LastRun == nil || out[0].HistoryNotCovered {
			t.Fatalf("expected fallback recovery after user journal unavailable, calls=%d hist=%+v job=%+v", calls, hist, out[0])
		}
	})

	// (b) SF-4: split-layout merged journal returning duplicate invocation (and no-inv duplicate) collapses to ONE run.
	t.Run("dedupe_same_invocation_across_scopes", func(t *testing.T) {
		noInvDup := strings.Join([]string{
			journalJSONLine(map[string]string{
				"USER_UNIT": "soak-nightly-backup.service", "MESSAGE_ID": sdMsgUnitStarting,
				"_BOOT_ID": "boot-r", "__REALTIME_TIMESTAMP": usecStr(t0), "__MONOTONIC_TIMESTAMP": "10000000",
			}),
			journalJSONLine(map[string]string{
				"USER_UNIT": "soak-nightly-backup.service", "MESSAGE_ID": sdMsgUnitStarted,
				"JOB_RESULT": "done", "_BOOT_ID": "boot-r",
				"__REALTIME_TIMESTAMP": usecStr(t1), "__MONOTONIC_TIMESTAMP": "12000000",
			}),
		}, "\n")
		// Duplicate both the INVOCATION_ID lines AND a no-INVOCATION_ID copy at the same start timestamp.
		mergedDup := userRunLines + "\n" + userRunLines + "\n" + noInvDup
		p := NewJournalHistoryProvider()
		p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
			if strings.Contains(strings.Join(args, " "), "--user") {
				return nil, false, "", nil
			}
			return []byte(mergedDup), false, "", nil
		}
		out, _ := p.EnrichJobs(context.Background(), userJobs)
		if len(out[0].RecentRuns) != 1 {
			t.Fatalf("SF-4 expected exactly 1 deduplicated run, got %d: %+v", len(out[0].RecentRuns), out[0].RecentRuns)
		}
		if out[0].RecentRuns[0].Outcome != RunOutcomeSuccess || out[0].RecentRuns[0].Duration != 2*time.Second {
			t.Fatalf("unexpected deduplicated run: %+v", out[0].RecentRuns[0])
		}
	})

	// (c) Both --user and fallback empty -> honest no_runs (no new wire strings; SF-9).
	t.Run("both_empty_honest_no_runs", func(t *testing.T) {
		calls := 0
		p := NewJournalHistoryProvider()
		p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
			calls++
			return nil, false, "", nil
		}
		out, hist := p.EnrichJobs(context.Background(), userJobs)
		if calls != 2 {
			t.Fatalf("expected 2 queries (primary + conditional fallback), got %d", calls)
		}
		if hist.Availability != HistoryAvailable || out[0].LastRun != nil || len(out[0].RecentRuns) != 0 || out[0].HistoryNotCovered {
			t.Fatalf("expected honest no_runs with HistoryAvailable, got hist=%+v job=%+v", hist, out[0])
		}
	})

	// (d) --user hard error or missing binary -> ZERO fallback query, existing error/unavailable path unchanged.
	t.Run("user_hard_error_no_fallback", func(t *testing.T) {
		for name, ret := range map[string]struct {
			stderr string
			err    error
			wantAv HistoryAvailability
		}{
			"missing_binary": {"", exec.ErrNotFound, HistoryUnavailable},
			"hard_error":     {"permission denied on user journal\n", errors.New("exit status 1"), HistoryPartial},
		} {
			calls := 0
			p := NewJournalHistoryProvider()
			p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
				calls++
				return nil, false, ret.stderr, ret.err
			}
			out, hist := p.EnrichJobs(context.Background(), userJobs)
			if calls != 1 {
				t.Fatalf("%s: expected 0 fallback calls (1 total), got %d", name, calls)
			}
			if hist.Availability != ret.wantAv || !out[0].HistoryNotCovered {
				t.Fatalf("%s: expected avail=%q HistoryNotCovered=true, got hist=%+v job=%+v", name, ret.wantAv, hist, out[0])
			}
		}
	})

	// (e) SF-6: split-layout host where --user already returns entries must NEVER issue a second query.
	t.Run("split_layout_no_extra_query", func(t *testing.T) {
		calls := 0
		p := NewJournalHistoryProvider()
		p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
			calls++
			return []byte(userRunLines), false, "", nil
		}
		out, hist := p.EnrichJobs(context.Background(), userJobs)
		if calls != 1 {
			t.Fatalf("SF-6 violated: expected 1 query on split-layout host, got %d", calls)
		}
		if hist.Availability != HistoryAvailable || out[0].LastRun == nil {
			t.Fatalf("expected clean run from --user, got hist=%+v job=%+v", hist, out[0])
		}
	})

	// (f) SF-7: failed fallback batch retains last-known runs under J-9 (never wipes history).
	t.Run("fallback_failure_retains_last_known_runs", func(t *testing.T) {
		phase := 1
		p := NewJournalHistoryProvider()
		p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
			if strings.Contains(strings.Join(args, " "), "--user") {
				return nil, false, "", nil
			}
			if phase == 1 {
				return []byte(userRunLines), false, "", nil
			}
			return nil, false, "temporary system journal I/O error\n", errors.New("exit status 1")
		}
		out1, _ := p.EnrichJobs(context.Background(), userJobs)
		if out1[0].LastRun == nil {
			t.Fatal("phase 1 expected fallback run")
		}
		phase = 2
		out2, hist2 := p.EnrichJobs(context.Background(), userJobs)
		if out2[0].LastRun == nil || len(out2[0].RecentRuns) != 1 {
			t.Fatalf("SF-7 violated: failed fallback wiped retained history: %+v", out2[0])
		}
		if !out2[0].HistoryNotCovered || hist2.Availability != HistoryPartial || len(hist2.Warnings) == 0 {
			t.Fatalf("SF-7 expected HistoryNotCovered + HistoryPartial + warning, got job=%+v hist=%+v", out2[0], hist2)
		}
	})
}

func TestJournalJ1AntiForgeryTrustedFields(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	curUID := strconv.Itoa(os.Getuid())

	forgedSys := strings.Join([]string{
		// Unprivileged local process forging UNIT + MESSAGE_ID
		rawJournalJSONLine(map[string]string{
			"UNIT": "backup.service", "MESSAGE_ID": sdMsgUnitFailed, "UNIT_RESULT": "exit-code",
			"INVOCATION_ID": "forged-1", "_COMM": "python3", "_UID": "1000", "_PID": "9999",
			"__REALTIME_TIMESTAMP": usecStr(t0),
		}),
		// Root process that is NOT PID 1 forging system manager event
		rawJournalJSONLine(map[string]string{
			"UNIT": "backup.service", "MESSAGE_ID": sdMsgUnitFailed, "UNIT_RESULT": "exit-code",
			"INVOCATION_ID": "forged-2", "_COMM": "systemd", "_UID": "0", "_PID": "4242",
			"__REALTIME_TIMESTAMP": usecStr(t0.Add(time.Second)),
		}),
		// Missing trusted sender fields altogether
		rawJournalJSONLine(map[string]string{
			"UNIT": "backup.service", "MESSAGE_ID": sdMsgUnitFailed, "UNIT_RESULT": "exit-code",
			"INVOCATION_ID": "forged-3", "__REALTIME_TIMESTAMP": usecStr(t0.Add(2 * time.Second)),
		}),
	}, "\n")

	forgedUser := strings.Join([]string{
		// User service renaming its comm to "systemd" via prctl(PR_SET_NAME) inside its own user unit
		rawJournalJSONLine(map[string]string{
			"USER_UNIT": "nightly.service", "MESSAGE_ID": sdMsgUnitFailed, "UNIT_RESULT": "exit-code",
			"INVOCATION_ID": "forged-u1", "_COMM": "systemd", "_UID": curUID, "_PID": "5555",
			"_SYSTEMD_UNIT": "user@" + curUID + ".service", "_SYSTEMD_USER_UNIT": "evil.service",
			"__REALTIME_TIMESTAMP": usecStr(t0),
		}),
		// Different UID forging user manager event
		rawJournalJSONLine(map[string]string{
			"USER_UNIT": "nightly.service", "MESSAGE_ID": sdMsgUnitFailed, "UNIT_RESULT": "exit-code",
			"INVOCATION_ID": "forged-u2", "_COMM": "systemd", "_UID": "99999", "_PID": "5556",
			"_SYSTEMD_UNIT": "user@99999.service", "_SYSTEMD_USER_UNIT": "init.scope",
			"__REALTIME_TIMESTAMP": usecStr(t0.Add(time.Second)),
		}),
	}, "\n")

	forgedCron := strings.Join([]string{
		// Unprivileged local process spoofing SYSLOG_IDENTIFIER=CROND
		rawJournalJSONLine(map[string]string{
			"SYSLOG_IDENTIFIER": "CROND", "_COMM": "logger", "_UID": "1000", "_PID": "7777",
			"__REALTIME_TIMESTAMP": usecStr(t0),
			"MESSAGE":              "(alice) FAILED (/usr/local/bin/sync-data)",
		}),
		// Unprivileged process renaming comm to crond
		rawJournalJSONLine(map[string]string{
			"SYSLOG_IDENTIFIER": "CROND", "_COMM": "crond", "_UID": "1000", "_PID": "7778",
			"__REALTIME_TIMESTAMP": usecStr(t0.Add(time.Second)),
			"MESSAGE":              "(alice) CMD (/usr/local/bin/sync-data)",
		}),
	}, "\n")

	jobs := []JobSpec{
		{SchemaVersion: 1, ID: "system:backup.timer", Source: "systemd", Owner: "system", Title: "backup.timer", TargetUnit: "backup.service", Schedule: mustCron(t, "0 2 * * *", "UTC")},
		{SchemaVersion: 1, ID: "user:nightly.timer", Source: "systemd", Owner: "user", Title: "nightly.timer", TargetUnit: "nightly.service", Schedule: mustCron(t, "0 3 * * *", "UTC")},
		{SchemaVersion: 1, ID: "cron-1", Source: "cron", Title: "/usr/local/bin/sync-data", Schedule: mustCron(t, "0 4 * * *", "UTC")},
	}

	p := NewJournalHistoryProvider()
	p.currentUser = "alice"
	p.currentUID = curUID
	p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "SYSLOG_IDENTIFIER=CROND"):
			return []byte(forgedCron), false, "", nil
		case strings.Contains(joined, "--user") || strings.Contains(joined, "USER_UNIT="):
			return []byte(forgedUser), false, "", nil
		default:
			return []byte(forgedSys), false, "", nil
		}
	}

	out, _ := p.EnrichJobs(context.Background(), jobs)
	for _, j := range out {
		if j.LastRun != nil || len(j.RecentRuns) != 0 {
			t.Fatalf("J1 anti-forgery violated: forged journal event accepted for %s: %+v", j.ID, j.LastRun)
		}
	}
}

func TestAuditR2_J1_UserScopeRequiresPIDAndSystemdUnit(t *testing.T) {
	curUID := strconv.Itoa(os.Getuid())
	t0 := time.Now().UTC().Add(-2 * time.Minute)
	events := []journalEvent{
		{
			Comm: "systemd", UID: curUID, PID: "", SystemdUnit: "user@" + curUID + ".service", SystemdUserUnit: "init.scope",
			UserUnit: "nightly.service", MessageID: sdMsgUnitFailed, UnitResult: "exit-code", InvocationID: "no-pid", Realtime: t0,
		},
		{
			Comm: "systemd", UID: curUID, PID: "1234", SystemdUnit: "", SystemdUserUnit: "",
			UserUnit: "nightly.service", MessageID: sdMsgUnitFailed, UnitResult: "exit-code", InvocationID: "no-unit", Realtime: t0.Add(time.Second),
		},
		{
			Comm: "systemd", UID: curUID, PID: "0", SystemdUnit: "user@" + curUID + ".service", SystemdUserUnit: "init.scope",
			UserUnit: "nightly.service", MessageID: sdMsgUnitFailed, UnitResult: "exit-code", InvocationID: "zero-pid", Realtime: t0.Add(2 * time.Second),
		},
	}
	runs := buildSystemdUnitRuns(events, "user", curUID)
	if len(runs["nightly.service"]) != 0 {
		t.Fatalf("J1: expected user-scope events without valid _PID or _SYSTEMD_UNIT to be rejected, got %+v", runs["nightly.service"])
	}
	// Positive control: valid user manager event with _PID + _SYSTEMD_UNIT=user@<uid>.service is accepted.
	valid := []journalEvent{
		{
			Comm: "systemd", UID: curUID, PID: "1234", SystemdUnit: "user@" + curUID + ".service", SystemdUserUnit: "init.scope",
			UserUnit: "nightly.service", MessageID: sdMsgUnitFailed, UnitResult: "exit-code", InvocationID: "ok-1", Realtime: t0,
		},
	}
	okRuns := buildSystemdUnitRuns(valid, "user", curUID)
	if len(okRuns["nightly.service"]) != 1 {
		t.Fatalf("J1: expected valid user manager event to be accepted, got %+v", okRuns["nightly.service"])
	}
}
