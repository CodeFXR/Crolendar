package core

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

func TestAuditFix_R3_DistinctSameSecondRunsAndProposalHistoryDoNotCollapse(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	sameEnd := now.Add(-10 * time.Minute)

	// 1. SAME job, SAME end-second, SAME outcome, DIFFERENT start/duration -> MUST yield 2 distinct events
	// AND page exact-once across Limit=1 cursor boundary (fails behaviorally at 7812c13).
	jobs := []JobSpec{{
		Source: "systemd",
		ID:     "user:backup.timer",
		Title:  "backup.timer",
		RecentRuns: []RunRecord{
			{Start: sameEnd.Add(-3 * time.Second), End: &sameEnd, Duration: 3 * time.Second, HasDuration: true, Outcome: RunOutcomeSuccess},
			{Start: sameEnd.Add(-12 * time.Second), End: &sameEnd, Duration: 12 * time.Second, HasDuration: true, Outcome: RunOutcomeSuccess},
			// Overlapping-poll exact duplicate of run #1 MUST still deduplicate to 1.
			{Start: sameEnd.Add(-3 * time.Second), End: &sameEnd, Duration: 3 * time.Second, HasDuration: true, Outcome: RunOutcomeSuccess},
		},
	}}

	page1 := BuildEventStream(jobs, nil, nil, EventStreamOptions{
		Now:   now,
		Since: now.Add(-1 * time.Hour),
		Limit: 1,
	})
	if page1.TotalMatched != 2 || len(page1.Events) != 1 || !page1.HasMore {
		t.Fatalf("R-3: expected 2 distinct runs (not collapsed) with page1 len=1 HasMore=true, got %+v", page1)
	}
	page2 := BuildEventStream(jobs, nil, nil, EventStreamOptions{
		Now:    now,
		Since:  now.Add(-1 * time.Hour),
		Cursor: page1.NextCursor,
		Limit:  1,
	})
	if page2.TotalMatched != 1 || len(page2.Events) != 1 || page2.HasMore {
		t.Fatalf("R-3: expected page2 to return the second same-second run cleanly, got %+v", page2)
	}
	if page1.Events[0].EventID == page2.Events[0].EventID {
		t.Fatalf("R-3: distinct same-second runs produced duplicate EventID %q", page1.Events[0].EventID)
	}
	page3 := BuildEventStream(jobs, nil, nil, EventStreamOptions{
		Now:    now,
		Since:  now.Add(-1 * time.Hour),
		Cursor: page2.NextCursor,
		Limit:  1,
	})
	if len(page3.Events) != 0 || page3.HasMore {
		t.Fatalf("R-3: expected exhausted cursor on page3, got %+v", page3)
	}

	// 2. SAME proposal, SAME timestamp, SAME action, DIFFERENT detail/actor -> MUST yield 2 distinct events
	// while exact overlapping-poll duplicate still dedups to 1.
	propTS := now.Add(-5 * time.Minute)
	proposals := []Proposal{{
		ID:     "p-same-ts",
		Target: ExportTargetSystemd,
		Job:    JobSpec{Title: "Same-second proposal"},
		History: []ProposalAuditEvent{
			{Timestamp: propTS, Action: "export_failed", Actor: "user:cli", ContentHash: strings.Repeat("a", 64), Detail: "step=write_units written=1"},
			{Timestamp: propTS, Action: "export_failed", Actor: "user:tui", ContentHash: strings.Repeat("a", 64), Detail: "step=daemon_reload written=2"},
			// Exact duplicate must dedup.
			{Timestamp: propTS, Action: "export_failed", Actor: "user:cli", ContentHash: strings.Repeat("a", 64), Detail: "step=write_units written=1"},
		},
	}}
	p1 := BuildEventStream(nil, nil, proposals, EventStreamOptions{Now: now, Since: now.Add(-1 * time.Hour), Limit: 1})
	if p1.TotalMatched != 2 || len(p1.Events) != 1 || !p1.HasMore {
		t.Fatalf("R-3: expected 2 distinct same-second proposal events, got %+v", p1)
	}
	p2 := BuildEventStream(nil, nil, proposals, EventStreamOptions{Now: now, Since: now.Add(-1 * time.Hour), Cursor: p1.NextCursor, Limit: 1})
	if len(p2.Events) != 1 || p2.HasMore || p2.Events[0].EventID == p1.Events[0].EventID {
		t.Fatalf("R-3: expected second distinct proposal event across cursor page, got p1=%+v p2=%+v", p1.Events, p2.Events)
	}
}

func TestAuditFix_M6M7_LowRideAlongsClampFutureCursorFilterCountAndCoexistingHealth(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	futureEnd := now.Add(2 * time.Hour)
	jobs := []JobSpec{{
		Source:     "cron",
		ID:         "cron:future",
		Title:      "future",
		RecentRuns: []RunRecord{{Start: futureEnd.Add(-5 * time.Second), End: &futureEnd, Outcome: RunOutcomeSuccess}},
	}}
	statuses := []ProviderStatus{{
		Name:               "ssh:prod-1",
		UnavailableSources: []string{"cron"},
		Warnings:           []string{"warn-1", "warn-2", "warn-3", "warn-4"},
	}}

	// 1. M-7: Filtering to source=systemd must NOT report future-excluded count from cron.
	filtered := BuildEventStream(jobs, statuses, nil, EventStreamOptions{
		Now:          now,
		Since:        now.Add(-40 * 24 * time.Hour), // >30d -> must emit clamp warning (M-6)
		SourceFilter: "systemd",
	})
	joinedW := strings.Join(filtered.Warnings, "\n")
	if strings.Contains(joinedW, "future timestamp") {
		t.Fatalf("M-7: filtered-out cron future event must not inflate systemd future-exclusion warning: %v", filtered.Warnings)
	}
	if !strings.Contains(joinedW, "exceeds 30-day lookback cap") {
		t.Fatalf("M-6: expected explicit 30-day clamp warning, got: %v", filtered.Warnings)
	}

	// 2. M-6: Future cursor must warn AND reset NextCursor to "" (never poison subsequent polls).
	futureCur := EncodeEventCursor(now.Add(1*time.Hour), "ev-0123456789abcdef")
	fcRes := BuildEventStream(nil, nil, nil, EventStreamOptions{Now: now, Cursor: futureCur})
	if fcRes.NextCursor != "" || !strings.Contains(strings.Join(fcRes.Warnings, "\n"), "clock-rollback") {
		t.Fatalf("M-6: future cursor must reset NextCursor and warn, got NextCursor=%q warns=%v", fcRes.NextCursor, fcRes.Warnings)
	}

	// 3. M-7: Coexisting unavailable + warnings must BOTH appear in source_health, surfacing >1 warning.
	shRes := BuildEventStream(nil, statuses, nil, EventStreamOptions{Now: now})
	if len(shRes.SourceHealth) != 2 {
		t.Fatalf("M-7: expected both unavailable and warning source_health entries (no else-if masking), got %+v", shRes.SourceHealth)
	}
	var sawWarn bool
	for _, sh := range shRes.SourceHealth {
		if sh.Status == "warning" && strings.Contains(sh.Summary, "warn-1") && strings.Contains(sh.Summary, "warn-2") && strings.Contains(sh.Summary, "(+1 more)") {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatalf("M-7: expected multi-warning summary in source_health, got %+v", shRes.SourceHealth)
	}
}

func TestAuditFix_R4_ExplainRealProviderInactiveMonotonicAndSweptLabels(t *testing.T) {
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	// 1. REAL provider label from buildSystemdJobSpec (provider_systemd.go:842):
	//    "user · monotonic (Boot 5min, inactive)"
	//    At 7812c13 this fell through to "no next elapse time reported yet" (false armed!).
	inactMonoJob, _ := buildSystemdJobSpec("user", systemdListTimerEntry{Unit: "boot-check.timer"}, systemdUnitProps{
		ID:              "boot-check.timer",
		Unit:            "boot-check.service",
		ActiveState:     "inactive",
		TimersMonotonic: []string{"Boot 5min"},
	}, true)
	if inactMonoJob.ScheduleLabel != "user · monotonic (Boot 5min, inactive)" {
		t.Fatalf("expected exact provider_systemd.go:842 label, got %q", inactMonoJob.ScheduleLabel)
	}
	explInactMono := ExplainJob(inactMonoJob, HistorySummary{Availability: HistoryAvailable}, now, 14)
	notesInactMono := strings.Join(explInactMono.Schedule.SemanticsNotes, "\n")
	if !strings.Contains(notesInactMono, "inactive") || strings.Contains(notesInactMono, "no next elapse") {
		t.Fatalf("R-4: inactive monotonic timer must explain inactive, never armed/no-next-elapse: %s", notesInactMono)
	}

	// 2. REAL provider label from buildSystemdJobSpec (provider_systemd.go:840):
	//    "user · monotonic (Boot 5min, no next run yet)" -> active/armed with no next run.
	armedMonoJob, _ := buildSystemdJobSpec("user", systemdListTimerEntry{Unit: "boot-armed.timer"}, systemdUnitProps{
		ID:              "boot-armed.timer",
		Unit:            "boot-armed.service",
		ActiveState:     "active",
		TimersMonotonic: []string{"Boot 5min"},
	}, true)
	if armedMonoJob.ScheduleLabel != "user · monotonic (Boot 5min, no next run yet)" {
		t.Fatalf("expected exact provider_systemd.go:840 label, got %q", armedMonoJob.ScheduleLabel)
	}
	explArmedMono := ExplainJob(armedMonoJob, HistorySummary{Availability: HistoryAvailable}, now, 14)
	notesArmedMono := strings.Join(explArmedMono.Schedule.SemanticsNotes, "\n")
	if !strings.Contains(notesArmedMono, "active/armed") || strings.Contains(notesArmedMono, "inactive") {
		t.Fatalf("R-4: armed monotonic timer without next run misexplained: %s", notesArmedMono)
	}

	// 3. REAL provider label from buildSystemdJobSpec (provider_systemd.go:850):
	//    "user · inactive" -> inactive.
	bareInactJob, _ := buildSystemdJobSpec("user", systemdListTimerEntry{Unit: "bare.timer"}, systemdUnitProps{
		ID:          "bare.timer",
		Unit:        "bare.service",
		ActiveState: "inactive",
	}, true)
	explBareInact := ExplainJob(bareInactJob, HistorySummary{Availability: HistoryAvailable}, now, 14)
	if !strings.Contains(strings.Join(explBareInact.Schedule.SemanticsNotes, "\n"), "inactive") {
		t.Fatalf("R-4: bare inactive timer misexplained: %v", explBareInact.Schedule.SemanticsNotes)
	}

	// 4. REAL provider label for hybrid calendar+monotonic timer (provider_systemd.go:824):
	//    must explain combined systemd next-elapse provenance honestly (M-8 Low).
	nextUSec := now.Add(30 * time.Minute).UnixMicro()
	hybridJob, _ := buildSystemdJobSpec("user", systemdListTimerEntry{Unit: "hybrid.timer", Next: &nextUSec}, systemdUnitProps{
		ID:              "hybrid.timer",
		Unit:            "hybrid.service",
		ActiveState:     "active",
		TimersCalendar:  []string{"daily"},
		TimersMonotonic: []string{"Boot 5min"},
	}, false)
	explHybrid := ExplainJob(hybridJob, HistorySummary{Availability: HistoryAvailable}, now, 14)
	if !strings.Contains(strings.Join(explHybrid.Schedule.SemanticsNotes, "\n"), "either the calendar or monotonic trigger") {
		t.Fatalf("M-8: hybrid timer note must honestly explain combined next-elapse provenance: %v", explHybrid.Schedule.SemanticsNotes)
	}

	// 5. REAL @reboot cron job from parseCrontabFull (provider_cron.go): must explain startup trigger, not unparseable.
	cronJobs, _, _ := parseCrontabFull("@reboot /usr/bin/init-hook\n", "test.crontab")
	if len(cronJobs) != 1 {
		t.Fatalf("expected 1 @reboot cron job, got %+v", cronJobs)
	}
	explReboot := ExplainJob(cronJobs[0], HistorySummary{Availability: HistoryUnavailable}, now, 14)
	notesReboot := strings.Join(explReboot.Schedule.SemanticsNotes, "\n")
	if !strings.Contains(notesReboot, "@reboot") || strings.Contains(notesReboot, "unparseable") {
		t.Fatalf("M-8: @reboot cron job must not explain as unparseable: %s", notesReboot)
	}

	// 6. REAL K8s invalid-TZ label format (provider_k8s.go:1497): "prod · 0 2 * * * (invalid TZ)".
	invTZExpl := ExplainJob(JobSpec{
		Source:        "k8s:prod",
		ID:            "prod/badtz",
		Title:         "badtz",
		RawSchedule:   "0 2 * * *",
		ScheduleLabel: "prod · 0 2 * * * (invalid TZ)",
		Schedule:      NewNoneSchedule(),
	}, HistorySummary{Availability: HistoryAvailable}, now, 14)
	if !strings.Contains(strings.Join(invTZExpl.Schedule.SemanticsNotes, "\n"), "invalid or unrecognized IANA timezone") {
		t.Fatalf("R-4: K8s (invalid TZ) label misexplained: %v", invTZExpl.Schedule.SemanticsNotes)
	}
}

func TestPhase5_3A_AnacronAndAtJournalExplainAndRemoteSchedulerKind(t *testing.T) {
	tmp := t.TempDir()
	tabPath := filepath.Join(tmp, "anacrontab")
	spoolDir := filepath.Join(tmp, "spool")
	if err := os.MkdirAll(spoolDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tab := "START_HOURS_RANGE=3-22\n1 5 cron.daily /usr/local/bin/daily-job --key=abc\n7 10 cron.weekly /usr/local/bin/weekly-job\n"
	if err := os.WriteFile(tabPath, []byte(tab), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoolDir, "cron.daily"), []byte("20260601\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoolDir, "cron.weekly"), []byte("20260515\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.June, 2, 10, 0, 0, 0, time.UTC)

	ap := NewAnacronProvider(tabPath, spoolDir)
	ap.nowFn = func() time.Time { return now }
	anacronRes, err := ap.ListJobs(context.Background())
	if err != nil || len(anacronRes.Jobs) != 2 {
		t.Fatalf("expected 2 real anacron jobs, got res=%+v err=%v", anacronRes, err)
	}

	atp := NewAtProvider()
	atp.locFn = func() *time.Location { return time.UTC }
	atp.runCmd = func(ctx context.Context) (string, bool, error) {
		return "42\tTue Jun  2 15:30:00 2026 a jvm\n", false, nil
	}
	atRes, err := atp.ListJobs(context.Background())
	if err != nil || len(atRes.Jobs) != 1 {
		t.Fatalf("expected 1 real at job, got res=%+v err=%v", atRes, err)
	}

	// 1. JournalHistoryProvider enriches anacron via SYSLOG_IDENTIFIER=anacron,
	//    preserves spool LastRun on jobs without journald entries, and skips `at`.
	startUS := now.Add(-2 * time.Hour).UnixMicro()
	endUS := now.Add(-2*time.Hour + 4*time.Second).UnixMicro()
	journalOut := fmt.Sprintf(
		"{\"SYSLOG_IDENTIFIER\":\"anacron\",\"_COMM\":\"anacron\",\"_UID\":\"0\",\"_PID\":\"77\",\"__REALTIME_TIMESTAMP\":\"%d\",\"__MONOTONIC_TIMESTAMP\":\"1000000\",\"_BOOT_ID\":\"b1\",\"MESSAGE\":\"Job `cron.daily' started\"}\n"+
			"{\"SYSLOG_IDENTIFIER\":\"anacron\",\"_COMM\":\"anacron\",\"_UID\":\"0\",\"_PID\":\"77\",\"__REALTIME_TIMESTAMP\":\"%d\",\"__MONOTONIC_TIMESTAMP\":\"5000000\",\"_BOOT_ID\":\"b1\",\"MESSAGE\":\"Job `cron.daily' terminated (exit status: 0)\"}\n",
		startUS, endUS,
	)
	jp := NewJournalHistoryProvider()
	jp.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
		return []byte(journalOut), false, "", nil
	}
	combined := append(append([]JobSpec{}, anacronRes.Jobs...), atRes.Jobs...)
	enriched, hist := jp.EnrichJobs(context.Background(), combined)
	if hist.Availability != HistoryAvailable {
		t.Fatalf("expected HistoryAvailable for anacron journal query, got %+v", hist)
	}
	hasAnacronCovered := false
	for _, c := range hist.CoveredSources {
		if c == "anacron" {
			hasAnacronCovered = true
		}
	}
	if !hasAnacronCovered {
		t.Fatalf("expected CoveredSources to include anacron, got %v", hist.CoveredSources)
	}
	// cron.daily enriched with journald success + 4s duration.
	if enriched[0].LastRun == nil || enriched[0].LastRun.Outcome != RunOutcomeSuccess || !enriched[0].LastRun.HasDuration || enriched[0].LastRun.Duration != 4*time.Second {
		t.Fatalf("expected journald-enriched 4s success run for cron.daily, got %+v", enriched[0].LastRun)
	}
	// cron.weekly had no journald lines -> preserves spool LastRun (2026-05-15, unknown).
	if enriched[1].LastRun == nil || enriched[1].LastRun.Outcome != RunOutcomeUnknown || !enriched[1].LastRun.Start.Equal(time.Date(2026, time.May, 15, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("expected cron.weekly to preserve spool LastRun, got %+v", enriched[1].LastRun)
	}
	// at job stays untouched with HistoryNotCovered=true.
	if !enriched[2].HistoryNotCovered || enriched[2].LastRun != nil {
		t.Fatalf("expected at job to remain HistoryNotCovered=true with nil LastRun, got %+v", enriched[2])
	}

	// 2. ExplainJob on real anacron (upcoming + overdue + spool-only) and real at jobs.
	explDaily := ExplainJob(enriched[0], hist, now, 14)
	dailyNotes := strings.Join(explDaily.Schedule.SemanticsNotes, "\n")
	if !strings.Contains(dailyNotes, "Anacron periodic job") || strings.Contains(dailyNotes, "no additional runs") {
		t.Fatalf("anacron ExplainJob must explain periodic spool projection, not one-shot end: %s", dailyNotes)
	}
	if !strings.HasPrefix(explDaily.Schedule.HumanSummary, "anacron ·") {
		t.Fatalf("anacron HumanSummary should preserve honest anacron label, got %q", explDaily.Schedule.HumanSummary)
	}

	explWeeklyUnavail := ExplainJob(enriched[1], HistorySummary{Availability: HistoryUnavailable}, now, 14)
	if !strings.Contains(explWeeklyUnavail.RunHistory.HealthSummary, "Last spool date recorded") {
		t.Fatalf("anacron spool-only HealthSummary unexpected: %q", explWeeklyUnavail.RunHistory.HealthSummary)
	}
	foundOverdueWarn := false
	for _, w := range explWeeklyUnavail.Warnings {
		if strings.Contains(strings.ToLower(w), "overdue") {
			foundOverdueWarn = true
		}
	}
	if !foundOverdueWarn {
		t.Fatalf("overdue anacron job expected overdue warning, got %v", explWeeklyUnavail.Warnings)
	}

	explAt := ExplainJob(enriched[2], hist, now, 14)
	atNotes := strings.Join(explAt.Schedule.SemanticsNotes, "\n")
	if !strings.Contains(atNotes, "at -c") || !strings.Contains(explAt.RunHistory.HealthSummary, "`at` jobs") {
		t.Fatalf("at ExplainJob missing atq-only or history note: notes=%q health=%q", atNotes, explAt.RunHistory.HealthSummary)
	}

	// 3. Remote SSH JobSchedulerKind recognition for anacron and at.
	remoteAnacron := JobSpec{Source: "ssh:prod", ID: "anacron:cron.daily", Owner: "anacron"}
	remoteAt := JobSpec{Source: "ssh:prod", ID: "at:42", Owner: "at/jvm"}
	if got := JobSchedulerKind(remoteAnacron); got != "anacron" {
		t.Fatalf("expected remote anacron JobSchedulerKind=anacron, got %q", got)
	}
	if got := JobSchedulerKind(remoteAt); got != "at" {
		t.Fatalf("expected remote at JobSchedulerKind=at, got %q", got)
	}

	// 4. AppState.RebuildProviders preserves everSucceeded on AnacronProvider and AtProvider.
	app := NewAppState(nil, nil)
	app.LocalAnacrontabPath = tabPath
	app.LocalAnacronSpoolDir = spoolDir
	app.LocalSystemdScope = "off"
	app.EphemeralKubeContext = "off"
	if err := app.RebuildProviders(); err != nil {
		t.Fatalf("initial RebuildProviders failed: %v", err)
	}
	for _, pr := range app.Providers {
		switch p := pr.(type) {
		case *AnacronProvider:
			p.everSucceeded = true
		case *AtProvider:
			p.everSucceeded = true
		}
	}
	if err := app.RebuildProviders(); err != nil {
		t.Fatalf("second RebuildProviders failed: %v", err)
	}
	var sawAnacronCarry, sawAtCarry bool
	for _, pr := range app.Providers {
		switch p := pr.(type) {
		case *AnacronProvider:
			sawAnacronCarry = p.everSucceeded
		case *AtProvider:
			sawAtCarry = p.everSucceeded
		}
	}
	if !sawAnacronCarry || !sawAtCarry {
		t.Fatalf("RebuildProviders must carry over everSucceeded for anacron=%v and at=%v", sawAnacronCarry, sawAtCarry)
	}

	// 5. Explicit --anacron auto / --at auto with --crontab, and --anacron off + --anacrontab refusal.
	if _, err := BuildProvidersWithOptions(ProviderBuildOptions{
		CrontabPath:    filepath.Join(tmp, "c"),
		AnacrontabPath: tabPath,
		DisableAnacron: true,
	}); err == nil || !strings.Contains(err.Error(), "cannot combine") {
		t.Fatalf("expected error combining --anacron off with --anacrontab, got %v", err)
	}
	provsExplicit, err := BuildProvidersWithOptions(ProviderBuildOptions{
		CrontabPath:     filepath.Join(tmp, "c"),
		SystemdScope:    "off",
		ExplicitAnacron: true,
		ExplicitAt:      true,
		DisableOwnJobs:  true,
		KubeContext:     "off",
	})
	if err != nil {
		t.Fatalf("explicit anacron+at with --crontab failed: %v", err)
	}
	var hasExpAnacron, hasExpAt bool
	for _, pr := range provsExplicit {
		if pr.Name() == "anacron" {
			hasExpAnacron = true
		}
		if pr.Name() == "at" {
			hasExpAt = true
		}
	}
	if !hasExpAnacron || !hasExpAt {
		t.Fatalf("explicit --anacron auto and --at auto must not be suppressed by --crontab (anacron=%v at=%v)", hasExpAnacron, hasExpAt)
	}

	// 6. Journal query failure with spool-only anacron job marks HistoryNotCovered=true
	//    while preserving spool LastRun so ExplainJob reports journald unavailable honestly,
	//    and non-anacron sender cannot enter anacron journal parser.
	if _, ok := parseCronJournalLine("crond", "Job `cron.daily' started"); ok {
		t.Fatalf("parseCronJournalLine must require anacron identifier for anacron-format messages")
	}
	jpFail := NewJournalHistoryProvider()
	jpFail.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
		return nil, false, "permission denied", errors.New("exit status 1")
	}
	failedEnriched, failedHist := jpFail.EnrichJobs(context.Background(), anacronRes.Jobs)
	if !failedEnriched[0].HistoryNotCovered || failedEnriched[0].LastRun == nil {
		t.Fatalf("journal failure on spool-backed anacron job must set HistoryNotCovered=true while keeping spool LastRun: %+v", failedEnriched[0])
	}
	explFailed := ExplainJob(failedEnriched[0], failedHist, now, 14)
	if !strings.Contains(explFailed.RunHistory.HealthSummary, "journald history unavailable") {
		t.Fatalf("expected honest journald-unavailable summary for spool-only anacron on journal error, got %q", explFailed.RunHistory.HealthSummary)
	}
}

func TestPhase5_3B_LaunchdExplainJournalSchedulerKindAndRebuildCarryOver(t *testing.T) {
	tmp := t.TempDir()
	dir := filepath.Join(tmp, "LaunchAgents")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	calPlist := `<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key><string>com.example.daily</string><key>StartCalendarInterval</key><dict><key>Hour</key><integer>9</integer><key>Minute</key><integer>0</integer></dict></dict></plist>`
	disPlist := `<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key><string>com.example.disabled</string><key>Disabled</key><true/><key>StartCalendarInterval</key><dict><key>Hour</key><integer>4</integer><key>Minute</key><integer>0</integer></dict></dict></plist>`
	intPlist := `<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key><string>com.example.interval</string><key>StartInterval</key><integer>300</integer></dict></plist>`
	for name, body := range map[string]string{
		"a-daily.plist":    calPlist,
		"b-disabled.plist": disPlist,
		"c-interval.plist": intPlist,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, time.June, 14, 8, 0, 0, 0, time.UTC)
	lp := NewLaunchdProvider([]string{dir})
	lp.nowFn = func() time.Time { return now }
	res, err := lp.ListJobs(context.Background())
	if err != nil || len(res.Jobs) != 3 {
		t.Fatalf("expected 3 real launchd jobs, got res=%+v err=%v", res, err)
	}

	// 1. JournalHistoryProvider skips launchd without clearing HistoryNotCovered=true.
	jp := NewJournalHistoryProvider()
	jp.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, error) {
		t.Fatalf("journalctl must not be invoked for launchd-only job set")
		return nil, false, "", nil
	}
	enriched, hist := jp.EnrichJobs(context.Background(), res.Jobs)
	for _, j := range enriched {
		if !j.HistoryNotCovered {
			t.Fatalf("JournalHistoryProvider cleared HistoryNotCovered on launchd job %s", j.ID)
		}
	}

	byID := make(map[string]JobSpec, len(enriched))
	for _, j := range enriched {
		byID[j.ID] = j
	}

	// 2. ExplainJob on calendar, disabled, and interval-only launchd jobs.
	explCal := ExplainJob(byID["custom:com.example.daily"], hist, now, 14)
	if !strings.Contains(strings.Join(explCal.Schedule.SemanticsNotes, "\n"), "StartCalendarInterval") ||
		strings.Contains(explCal.Schedule.HumanSummary, "systemd") ||
		!strings.Contains(explCal.RunHistory.HealthSummary, "launchd") ||
		len(explCal.NextRuns) == 0 {
		t.Fatalf("unexpected launchd calendar ExplainJob: %+v", explCal)
	}

	explDis := ExplainJob(byID["custom:com.example.disabled"], hist, now, 14)
	if len(explDis.NextRuns) != 0 || !strings.Contains(strings.Join(explDis.Schedule.SemanticsNotes, "\n"), "launchctl override") {
		t.Fatalf("disabled launchd ExplainJob must emit 0 runs and note launchctl override caveat: %+v", explDis)
	}

	explInt := ExplainJob(byID["custom:com.example.interval"], hist, now, 14)
	if len(explInt.NextRuns) != 0 || !strings.Contains(strings.Join(explInt.Schedule.SemanticsNotes, "\n"), "non-wall-clock") || !strings.Contains(explInt.Schedule.HumanSummary, "interval 300s") {
		t.Fatalf("interval-only launchd ExplainJob must explain non-wall-clock trigger honestly: %+v", explInt)
	}

	// 3. JobSchedulerKind recognizes local and remote ssh: launchd jobs.
	if got := JobSchedulerKind(JobSpec{Source: "ssh:mac-mini", ID: "launchd:user-agent:com.example.daily", Owner: "launchd/user-agent"}); got != "launchd" {
		t.Fatalf("expected remote launchd JobSchedulerKind=launchd, got %q", got)
	}

	// 4. Conflicting --launchd off + --launchd-dir rejected; RebuildProviders carries everSucceeded.
	if _, err := BuildProvidersWithOptions(ProviderBuildOptions{
		LaunchdDirs:    []string{dir},
		DisableLaunchd: true,
	}); err == nil || !strings.Contains(err.Error(), "cannot combine") {
		t.Fatalf("expected error combining --launchd off with --launchd-dir, got %v", err)
	}
	app := NewAppState(nil, nil)
	app.LocalSystemdScope = "off"
	app.DisableAnacron = true
	app.DisableAt = true
	app.LocalLaunchdDirs = []string{dir}
	app.EphemeralKubeContext = "off"
	if err := app.RebuildProviders(); err != nil {
		t.Fatalf("initial RebuildProviders failed: %v", err)
	}
	for _, pr := range app.Providers {
		if l, ok := pr.(*LaunchdProvider); ok {
			l.everSucceeded = true
		}
	}
	if err := app.RebuildProviders(); err != nil {
		t.Fatalf("second RebuildProviders failed: %v", err)
	}
	var sawCarry bool
	for _, pr := range app.Providers {
		if l, ok := pr.(*LaunchdProvider); ok {
			sawCarry = l.everSucceeded
		}
	}
	if !sawCarry {
		t.Fatalf("RebuildProviders must carry over everSucceeded on LaunchdProvider")
	}
}
