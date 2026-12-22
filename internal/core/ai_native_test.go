package core

import (
	"errors"
	"fmt"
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
	if !strings.Contains(notesJoined, "Vixie cron OR semantics") {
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
		Now:                 now,
		Since:               now.Add(-24 * time.Hour),
		Limit:               10,
		ScrubProposalTitles: true,
	})
	// Expected: 3 chronological events in 24h window (run.succeeded -30m, proposal.proposed -20m, run.failed -10m),
	// ascending by timestamp, plus 2 live source_health notices (separated from cursor events per M-7); old -48h excluded.
	if res.TotalMatched != 3 || len(res.Events) != 3 {
		t.Fatalf("P-4: expected 3 chronological events in 24h window, got total=%d events=%+v", res.TotalMatched, res.Events)
	}
	if len(res.SourceHealth) != 2 {
		t.Fatalf("P-4/M-7: expected 2 live source_health notices, got %+v", res.SourceHealth)
	}
	if res.Events[0].Kind != "run.succeeded" || res.Events[1].Kind != "proposal.proposed" || res.Events[2].Kind != "run.failed" {
		t.Fatalf("P-4/M-6: expected ascending order [run.succeeded, proposal.proposed, run.failed], got %+v", res.Events)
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
	if len(onlyFail.SourceHealth) != 0 {
		t.Fatalf("P-4/M-7: kind=run.failed should exclude source_health notices, got %+v", onlyFail.SourceHealth)
	}
}

func TestAuditFix_M6_AscendingCursorPagingLosslessAndExactOnce(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	sameTS := now.Add(-30 * time.Minute)
	var runs []RunRecord
	// 10 runs with the EXACT SAME nanosecond timestamp (on distinct jobs) + 45 distinct timestamps = 55 events.
	var jobs []JobSpec
	for i := 0; i < 10; i++ {
		ts := sameTS
		jobs = append(jobs, JobSpec{
			Source: "cron",
			ID:     fmt.Sprintf("cron:tie-%02d", i),
			Title:  fmt.Sprintf("tie-job-%02d", i),
			RecentRuns: []RunRecord{{
				Start:   ts.Add(-5 * time.Second),
				End:     &ts,
				Outcome: RunOutcomeSuccess,
			}},
		})
	}
	for i := 0; i < 45; i++ {
		ts := now.Add(-time.Duration(50-i) * time.Minute)
		runs = append(runs, RunRecord{
			Start:   ts.Add(-2 * time.Second),
			End:     &ts,
			Outcome: RunOutcomeFailure,
		})
	}
	jobs = append(jobs, JobSpec{
		Source:     "systemd",
		ID:         "batch.timer",
		Title:      "batch",
		RecentRuns: runs,
	})

	const totalExpected = 55
	seen := make(map[string]int)
	var observedOrder []ScheduleEvent
	cursor := ""
	pages := 0
	for {
		pages++
		if pages > 10 {
			t.Fatal("M-6: cursor paging did not terminate")
		}
		res := BuildEventStream(jobs, nil, nil, EventStreamOptions{
			Now:    now,
			Since:  now.Add(-2 * time.Hour),
			Cursor: cursor,
			Limit:  12,
		})
		for _, ev := range res.Events {
			seen[ev.EventID]++
			if seen[ev.EventID] > 1 {
				t.Fatalf("M-6: duplicate event %s returned on page %d", ev.EventID, pages)
			}
			observedOrder = append(observedOrder, ev)
		}
		cursor = res.NextCursor
		if !res.HasMore {
			break
		}
	}
	if len(observedOrder) != totalExpected || len(seen) != totalExpected {
		t.Fatalf("M-6: expected every event exactly once (%d), got len=%d unique=%d", totalExpected, len(observedOrder), len(seen))
	}
	// Verify strictly ascending (ts, EventID) across all stitched pages.
	for i := 1; i < len(observedOrder); i++ {
		prev, cur := observedOrder[i-1], observedOrder[i]
		if cur.ts.Before(prev.ts) || (cur.ts.Equal(prev.ts) && cur.EventID <= prev.EventID) {
			t.Fatalf("M-6: non-ascending order between %d (%s/%s) and %d (%s/%s)", i-1, prev.Timestamp, prev.EventID, i, cur.Timestamp, cur.EventID)
		}
	}
	// One extra poll at end cursor must yield 0 events and preserve cursor.
	tail := BuildEventStream(jobs, nil, nil, EventStreamOptions{
		Now:    now,
		Since:  now.Add(-2 * time.Hour),
		Cursor: cursor,
		Limit:  12,
	})
	if len(tail.Events) != 0 || tail.HasMore || tail.NextCursor != cursor {
		t.Fatalf("M-6: expected empty tail poll preserving cursor %q, got %+v", cursor, tail)
	}
}

func TestAuditFix_M7_SourceHealthStateNoFabricationAndTimeUpperBounds(t *testing.T) {
	t1 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(30 * time.Second)
	pastEnd := t1.Add(-15 * time.Minute)
	futureEnd := t1.Add(2 * time.Hour)

	jobs := []JobSpec{{
		Source: "systemd",
		ID:     "sync.timer",
		Title:  "sync",
		RecentRuns: []RunRecord{
			{Start: pastEnd.Add(-5 * time.Second), End: &pastEnd, Outcome: RunOutcomeSuccess},
			{Start: futureEnd.Add(-5 * time.Second), End: &futureEnd, Outcome: RunOutcomeFailure},
		},
	}}
	statuses := []ProviderStatus{
		{Name: "ssh:prod-1", Err: errors.New("connection refused")},
		{Name: "cron", Unavailable: true},
	}
	proposals := []Proposal{{
		ID:     "p-future1",
		Target: ExportTargetSystemd,
		Job:    JobSpec{Title: "TOKEN=secret_title_999 deploy"},
		History: []ProposalAuditEvent{
			{Timestamp: t1.Add(-10 * time.Minute), Action: "proposed", Actor: "user"},
			{Timestamp: t1.Add(1 * time.Hour), Action: "approved", Actor: "user:cli"},
		},
	}}

	// 1. Repeated polls at t1 and t2 must NOT fabricate new source events or advance cursor on source anomalies.
	r1 := BuildEventStream(jobs, statuses, proposals, EventStreamOptions{Now: t1, Since: t1.Add(-1 * time.Hour), ScrubProposalTitles: true})
	if len(r1.Events) != 2 {
		t.Fatalf("M-7: expected exactly 2 non-future events (1 past run + 1 past proposal), got %+v", r1.Events)
	}
	if len(r1.SourceHealth) != 2 {
		t.Fatalf("M-7: expected 2 live source_health entries, got %+v", r1.SourceHealth)
	}
	if !strings.Contains(strings.Join(r1.Warnings, "\n"), "excluded 2 event(s) with future timestamp(s)") {
		t.Fatalf("M-7: expected future-timestamp exclusion warning, got %v", r1.Warnings)
	}
	// Verify L-2 proposal title scrubbing too.
	for _, ev := range r1.Events {
		if strings.Contains(ev.Title, "secret_title_999") {
			t.Fatalf("L-2: secret leaked in proposal title: %+v", ev)
		}
	}
	// Poll again at t2 using r1.NextCursor -> MUST return 0 events (no fabricated now-stamped source events!).
	r2 := BuildEventStream(jobs, statuses, proposals, EventStreamOptions{Now: t2, Cursor: r1.NextCursor})
	if len(r2.Events) != 0 {
		t.Fatalf("M-7: repeated poll fabricated events: %+v", r2.Events)
	}
	if r2.NextCursor != r1.NextCursor {
		t.Fatalf("M-7: cursor unexpectedly changed on empty poll: %q -> %q", r1.NextCursor, r2.NextCursor)
	}

	// 2. Future since must be clamped to now with a warning (never regress/poison next_since).
	rFutureSince := BuildEventStream(jobs, statuses, proposals, EventStreamOptions{Now: t1, Since: t1.Add(4 * time.Hour)})
	if rFutureSince.Since != t1.Format(time.RFC3339) || rFutureSince.NextSince != t1.Format(time.RFC3339) {
		t.Fatalf("M-7: expected future since clamped to %s, got since=%s next_since=%s", t1.Format(time.RFC3339), rFutureSince.Since, rFutureSince.NextSince)
	}
	if !strings.Contains(strings.Join(rFutureSince.Warnings, "\n"), "since timestamp is in the future") {
		t.Fatalf("M-7: expected future-since warning, got %v", rFutureSince.Warnings)
	}
}

func TestAuditFix_M8_ExplainJobEngineFramingSystemdStatesVixieStepAndUnknownHealth(t *testing.T) {
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	// 1. Vixie */2 DOM + restricted DOW MUST NOT trigger Vixie OR note (reuses engine resolvedRules).
	stepSched, err := NewCronSchedule("0 9 */2 * 1", "UTC")
	if err != nil {
		t.Fatal(err)
	}
	stepExpl := ExplainJob(JobSpec{
		Source:      "cron",
		ID:          "cron:step",
		Title:       "step-job",
		RawSchedule: "0 9 */2 * 1",
		TimeZone:    "UTC",
		Schedule:    stepSched,
	}, HistorySummary{Availability: HistoryUnavailable}, now, 14)
	stepNotes := strings.Join(stepExpl.Schedule.SemanticsNotes, "\n")
	if strings.Contains(stepNotes, "Vixie cron OR") {
		t.Fatalf("M-8: */2 DOM + DOW must NOT trigger false Vixie OR note, got: %s", stepNotes)
	}
	if !strings.Contains(stepNotes, "Crolendar's schedule engine computes") {
		t.Fatalf("M-8: expected engine-scoped DST framing, got: %s", stepNotes)
	}

	// 2. Inactive systemd timer MUST be explained as inactive, never monotonic/unparseable.
	inactExpl := ExplainJob(JobSpec{
		Source:        "systemd",
		ID:            "user:nightly.timer",
		Title:         "nightly.timer",
		RawSchedule:   "daily",
		ScheduleLabel: "user · daily (inactive)",
		Schedule:      NewNoneSchedule(),
	}, HistorySummary{Availability: HistoryAvailable}, now, 14)
	inactNotes := strings.Join(inactExpl.Schedule.SemanticsNotes, "\n")
	if !strings.Contains(inactNotes, "Timer is inactive") || strings.Contains(inactNotes, "monotonic") || strings.Contains(inactNotes, "unparseable") {
		t.Fatalf("M-8: inactive systemd timer misdiagnosed: %s", inactNotes)
	}

	// 3. Active monotonic-only systemd timer MUST NOT claim "will not repeat".
	nextMono := now.Add(15 * time.Minute)
	monoExpl := ExplainJob(JobSpec{
		Source:        "systemd",
		ID:            "user:heartbeat.timer",
		Title:         "heartbeat.timer",
		RawSchedule:   "UnitActive 15min",
		ScheduleLabel: "user · monotonic (UnitActive 15min)",
		Schedule:      Schedule{Kind: ScheduleOnce, Instants: []time.Time{nextMono}},
	}, HistorySummary{Availability: HistoryAvailable}, now, 14)
	monoNotes := strings.Join(monoExpl.Schedule.SemanticsNotes, "\n")
	if strings.Contains(monoNotes, "will not repeat") || !strings.Contains(monoNotes, "Monotonic systemd timer") || !strings.Contains(monoNotes, "may repeat") {
		t.Fatalf("M-8: active monotonic timer misexplained: %s", monoNotes)
	}

	// 4. Calendar + monotonic hybrid systemd timer MUST explain both calendar and monotonic triggers.
	calSched, _, err := NewCalendarSchedule([]string{"daily"}, []time.Time{nextMono})
	if err != nil {
		t.Fatal(err)
	}
	hybridExpl := ExplainJob(JobSpec{
		Source:        "systemd",
		ID:            "user:hybrid.timer",
		Title:         "hybrid.timer",
		RawSchedule:   "daily",
		ScheduleLabel: "user · daily + monotonic",
		TimeZone:      "UTC",
		Schedule:      calSched,
	}, HistorySummary{Availability: HistoryAvailable}, now, 14)
	hybridNotes := strings.Join(hybridExpl.Schedule.SemanticsNotes, "\n")
	if !strings.Contains(hybridNotes, "OnCalendar") || !strings.Contains(hybridNotes, "monotonic trigger(s)") {
		t.Fatalf("M-8: calendar+monotonic hybrid timer must explain both halves: %s", hybridNotes)
	}

	// 5. Unknown latest run + earlier failure MUST say "Uncertain", NEVER "Recovered".
	end1 := now.Add(-10 * time.Minute)
	end2 := now.Add(-1 * time.Hour)
	unkExpl := ExplainJob(JobSpec{
		Source:      "systemd",
		ID:          "user:flaky.timer",
		Title:       "flaky.timer",
		RawSchedule: "hourly",
		Schedule:    calSched,
		RecentRuns: []RunRecord{
			{Start: end1.Add(-5 * time.Second), End: &end1, Outcome: RunOutcomeUnknown},
			{Start: end2.Add(-5 * time.Second), End: &end2, Outcome: RunOutcomeFailure},
		},
	}, HistorySummary{Availability: HistoryAvailable}, now, 14)
	if !strings.HasPrefix(unkExpl.RunHistory.HealthSummary, "Uncertain:") || strings.Contains(unkExpl.RunHistory.HealthSummary, "Recovered") {
		t.Fatalf("M-8: unknown latest + earlier failure must say Uncertain, got: %q", unkExpl.RunHistory.HealthSummary)
	}
}
