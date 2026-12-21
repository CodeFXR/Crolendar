package core

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPhase5_P6_ExplainJobSemanticsHistoryAndSuspended(t *testing.T) {
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	// 1. Vixie cron with BOTH DOM and DOW restricted -> MUST explain OR semantics + compute next runs.
	sched, err := NewCronSchedule("0 9 15 * 1", "UTC")
	if err != nil {
		t.Fatal(err)
	}
	runEnd := now.Add(-1 * time.Hour)
	job := JobSpec{
		SchemaVersion: CurrentJobSpecSchemaVersion,
		Source:        "cron",
		ID:            "cron:1",
		Title:         "pg_dump (+2 args)",
		RawSchedule:   "0 9 15 * 1",
		TimeZone:      "UTC",
		Schedule:      sched,
		RecentRuns: []RunRecord{
			{Start: runEnd.Add(-45 * time.Second), End: &runEnd, Duration: 45 * time.Second, HasDuration: true, Outcome: RunOutcomeFailure},
			{Start: runEnd.Add(-24 * time.Hour), End: &runEnd, Duration: 30 * time.Second, HasDuration: true, Outcome: RunOutcomeSuccess},
		},
	}
	expl := ExplainJob(job, HistorySummary{Availability: HistoryAvailable}, now, 14)
	if len(expl.NextRuns) == 0 {
		t.Fatalf("P-6: expected upcoming runs, got %+v", expl)
	}
	notesJoined := strings.Join(expl.Schedule.SemanticsNotes, "\n")
	if !strings.Contains(notesJoined, "OR when both day-of-month and day-of-week") {
		t.Fatalf("P-6: expected Vixie DOM+DOW OR note, got %v", expl.Schedule.SemanticsNotes)
	}
	if expl.RunHistory.FailureCount != 1 || expl.RunHistory.SuccessCount != 1 || !strings.Contains(expl.RunHistory.HealthSummary, "Degraded") {
		t.Fatalf("P-6: unexpected run history explanation: %+v", expl.RunHistory)
	}

	// 2. Suspended K8s CronJob -> zero upcoming runs, explicit suspended note & warning.
	deadline := int64(120)
	suspJob := JobSpec{
		SchemaVersion:           CurrentJobSpecSchemaVersion,
		Source:                  "k8s:prod",
		ID:                      "ops/nightly",
		Title:                   "nightly",
		Namespace:               "ops",
		RawSchedule:             "0 2 * * *",
		TimeZone:                "UTC",
		Suspended:               true,
		ConcurrencyPolicy:       "Forbid",
		StartingDeadlineSeconds: &deadline,
		Schedule:                sched,
		HistoryPruned:           true,
	}
	suspExpl := ExplainJob(suspJob, HistorySummary{Availability: HistoryAvailable}, now, 14)
	if len(suspExpl.NextRuns) != 0 {
		t.Fatalf("P-6/K-3: suspended job must emit 0 next_runs, got %v", suspExpl.NextRuns)
	}
	if !suspExpl.Schedule.Suspended || !strings.Contains(strings.Join(suspExpl.Warnings, "\n"), "suspended") {
		t.Fatalf("P-6: expected suspended flag & warning, got %+v", suspExpl)
	}
}

func TestPhase5_P4_BuildEventStreamMergesFiltersAndNeverLeaksCommands(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	endOK := now.Add(-30 * time.Minute)
	endFail := now.Add(-10 * time.Minute)
	oldEnd := now.Add(-48 * time.Hour)

	jobs := []JobSpec{
		{
			Source: "systemd",
			ID:     "backup.timer",
			Title:  "Nightly backup",
			RecentRuns: []RunRecord{
				{Start: endFail.Add(-10 * time.Second), End: &endFail, Duration: 10 * time.Second, HasDuration: true, Outcome: RunOutcomeFailure},
				{Start: endOK.Add(-5 * time.Second), End: &endOK, Duration: 5 * time.Second, HasDuration: true, Outcome: RunOutcomeSuccess},
				{Start: oldEnd.Add(-5 * time.Second), End: &oldEnd, Duration: 5 * time.Second, HasDuration: true, Outcome: RunOutcomeSuccess},
			},
		},
	}
	statuses := []ProviderStatus{
		{Name: "ssh:prod-1", Err: errors.New("connection refused")},
		{Name: "cron", Unavailable: true},
	}
	proposals := []Proposal{
		{
			ID:          "p-abc123",
			Command:     "SECRET_KEY=do_not_leak_999 /usr/bin/run",
			Target:      ExportTargetSystemd,
			Job:         JobSpec{Title: "Deploy sync"},
			ContentHash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			History: []ProposalAuditEvent{
				{Timestamp: now.Add(-20 * time.Minute), Action: "proposed", Actor: "mcp:claude", ContentHash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
			},
		},
	}

	res := BuildEventStream(jobs, statuses, proposals, EventStreamOptions{
		Now:   now,
		Since: now.Add(-24 * time.Hour),
		Limit: 10,
	})
	// Expected: 2 source anomalies (at now), 1 run.failed (-10m), 1 proposal.proposed (-20m), 1 run.succeeded (-30m); old -48h excluded.
	if res.TotalMatched != 5 || len(res.Events) != 5 {
		t.Fatalf("P-4: expected 5 events in 24h window, got total=%d events=%+v", res.TotalMatched, res.Events)
	}
	for _, ev := range res.Events {
		if strings.Contains(ev.Summary, "do_not_leak_999") || strings.Contains(ev.Title, "do_not_leak_999") {
			t.Fatalf("P-4: raw proposal command leaked into event stream: %+v", ev)
		}
	}

	// Filter by kind="run.failed"
	onlyFail := BuildEventStream(jobs, statuses, proposals, EventStreamOptions{
		Now:        now,
		Since:      now.Add(-24 * time.Hour),
		KindFilter: "run.failed",
	})
	if len(onlyFail.Events) != 1 || onlyFail.Events[0].Kind != "run.failed" {
		t.Fatalf("P-4: expected 1 run.failed event, got %+v", onlyFail.Events)
	}
}
