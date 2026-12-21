package core

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	defaultExplainHorizonDays = 14
	maxExplainHorizonDays     = 90
	maxExplainNextRuns        = 5
)

// ScheduleExplanation captures deterministic schedule semantics and caveats for one JobSpec (P-6).
type ScheduleExplanation struct {
	Kind           string   `json:"kind"`
	RawExpression  string   `json:"raw_expression"`
	TimeZone       string   `json:"timezone"`
	HumanSummary   string   `json:"human_summary"`
	Suspended      bool     `json:"suspended,omitempty"`
	SemanticsNotes []string `json:"semantics_notes,omitempty"`
}

// RunHistoryExplanation summarizes observed run outcomes and coverage honesty for one JobSpec (P-6).
type RunHistoryExplanation struct {
	Availability      string     `json:"availability"`
	HistoryNotCovered bool       `json:"history_not_covered,omitempty"`
	HistoryPruned     bool       `json:"history_pruned,omitempty"`
	TotalRecentRuns   int        `json:"total_recent_runs"`
	SuccessCount      int        `json:"success_count"`
	FailureCount      int        `json:"failure_count"`
	UnknownCount      int        `json:"unknown_count"`
	TypicalDuration   string     `json:"typical_duration,omitempty"`
	LastRun           *RunRecord `json:"last_run,omitempty"`
	HealthSummary     string     `json:"health_summary"`
}

// JobExplanation is the deterministic, read-only diagnostic view produced by
// ExplainJob (P-6). All text fields are sanitized and bounded.
type JobExplanation struct {
	SchemaVersion           int                   `json:"schema_version"`
	Source                  string                `json:"source"`
	SourceKind              SourceKind            `json:"source_kind"`
	ID                      string                `json:"id"`
	Title                   string                `json:"title"`
	Alias                   string                `json:"alias,omitempty"`
	Owner                   string                `json:"owner,omitempty"`
	Namespace               string                `json:"namespace,omitempty"`
	RawSourceRef            string                `json:"raw_source_ref,omitempty"`
	ConcurrencyPolicy       string                `json:"concurrency_policy,omitempty"`
	StartingDeadlineSeconds *int64                `json:"starting_deadline_seconds,omitempty"`
	Schedule                ScheduleExplanation   `json:"schedule"`
	NextRuns                []string              `json:"next_runs"`
	RunHistory              RunHistoryExplanation `json:"run_history"`
	Warnings                []string              `json:"warnings,omitempty"`
}

// ExplainJob builds a deterministic, structured explanation of a JobSpec's
// schedule semantics, upcoming occurrences, and observed run history (P-6).
// Callers in MCP must pass the already mode-prepared JobSpec (honoring
// mcp_cron_title_mode) so redacted crontab arguments are never exposed.
func ExplainJob(job JobSpec, histSummary HistorySummary, now time.Time, horizonDays int) JobExplanation {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if horizonDays <= 0 {
		horizonDays = defaultExplainHorizonDays
	}
	if horizonDays > maxExplainHorizonDays {
		horizonDays = maxExplainHorizonDays
	}

	tz := strings.TrimSpace(SanitizeText(job.TimeZone))
	tzDisplay := tz
	if tzDisplay == "" {
		tzDisplay = "machine-local"
	}

	var notes []string
	var warnings []string

	switch job.Schedule.Kind {
	case ScheduleCron:
		if cronHasDOMAndDOWRestriction(job.RawSchedule) {
			notes = append(notes, "5-field Vixie cron uses OR when both day-of-month and day-of-week are restricted (fires if either matches).")
		}
		notes = append(notes, "Evaluated in job timezone ("+tzDisplay+"); DST spring-forward gaps are skipped and fall-back folds take the earlier instant.")
	case ScheduleCalendar:
		notes = append(notes, "systemd OnCalendar schedule evaluated in job timezone ("+tzDisplay+"); DST gaps are skipped and fall-back folds take the earlier instant.")
	case ScheduleOnce:
		notes = append(notes, "One-shot schedule with fixed instant(s); will not repeat after its scheduled instant(s) pass.")
	default:
		notes = append(notes, "No calendar/cron wall-clock schedule available (for example, monotonic boot/idle timer or unparseable schedule expression).")
		warnings = append(warnings, "Job has no computed wall-clock occurrences.")
	}

	if job.Suspended {
		notes = append(notes, "Job is suspended; zero upcoming runs will fire until resumed.")
		warnings = append(warnings, "Job is currently suspended.")
	}
	if job.ConcurrencyPolicy != "" {
		notes = append(notes, fmt.Sprintf("Kubernetes concurrencyPolicy is %s.", SanitizeText(job.ConcurrencyPolicy)))
	}
	if job.StartingDeadlineSeconds != nil {
		notes = append(notes, fmt.Sprintf("Kubernetes startingDeadlineSeconds is %ds.", *job.StartingDeadlineSeconds))
	}

	nextRuns := make([]string, 0, maxExplainNextRuns)
	if !job.Suspended && job.Schedule.Kind != ScheduleNone {
		loc := time.Local
		if tz != "" {
			if loaded, err := LoadLocationCached(tz); err == nil && loaded != nil {
				loc = loaded
			}
		}
		end := now.Add(time.Duration(horizonDays) * 24 * time.Hour)
		occs, _ := job.Schedule.NextNOccurrences(now, end, maxExplainNextRuns, loc)
		for _, occ := range occs {
			nextRuns = append(nextRuns, occ.UTC().Format(time.RFC3339))
		}
	}

	histExpl, histWarns := explainRunHistory(job, histSummary)
	warnings = append(warnings, histWarns...)

	var deadlineCopy *int64
	if job.StartingDeadlineSeconds != nil {
		v := *job.StartingDeadlineSeconds
		deadlineCopy = &v
	}

	return JobExplanation{
		SchemaVersion:           CurrentJobSpecSchemaVersion,
		Source:                  SanitizeText(job.Source),
		SourceKind:              ClassifySourceKind(job.Source),
		ID:                      SanitizeText(job.ID),
		Title:                   SanitizeText(job.Title),
		Alias:                   SanitizeText(job.Alias),
		Owner:                   SanitizeText(job.Owner),
		Namespace:               SanitizeText(job.Namespace),
		RawSourceRef:            SanitizeText(job.RawSourceRef),
		ConcurrencyPolicy:       SanitizeText(job.ConcurrencyPolicy),
		StartingDeadlineSeconds: deadlineCopy,
		Schedule: ScheduleExplanation{
			Kind:           string(job.Schedule.Kind),
			RawExpression:  SanitizeText(job.RawSchedule),
			TimeZone:       tzDisplay,
			HumanSummary:   SanitizeText(HumanScheduleSummary(job)),
			Suspended:      job.Suspended,
			SemanticsNotes: notes,
		},
		NextRuns:   nextRuns,
		RunHistory: histExpl,
		Warnings:   sanitizeAndCapWarnings(warnings),
	}
}

func cronHasDOMAndDOWRestriction(raw string) bool {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) != 5 {
		return false
	}
	dom, dow := fields[2], fields[4]
	return dom != "*" && dom != "?" && dow != "*" && dow != "?"
}

func explainRunHistory(job JobSpec, histSummary HistorySummary) (RunHistoryExplanation, []string) {
	avail := string(histSummary.Availability)
	if avail == "" {
		avail = string(HistoryUnavailable)
	}
	if job.HistoryNotCovered {
		avail = string(HistoryUnavailable)
	}

	runs := job.RecentRuns
	if len(runs) == 0 && job.LastRun != nil {
		runs = []RunRecord{*job.LastRun}
	}

	expl := RunHistoryExplanation{
		Availability:      avail,
		HistoryNotCovered: job.HistoryNotCovered,
		HistoryPruned:     job.HistoryPruned,
		TotalRecentRuns:   len(runs),
	}
	var durations []time.Duration
	for _, r := range runs {
		switch r.Outcome {
		case RunOutcomeSuccess:
			expl.SuccessCount++
		case RunOutcomeFailure:
			expl.FailureCount++
		default:
			expl.UnknownCount++
		}
		if r.HasDuration && r.Duration > 0 {
			durations = append(durations, r.Duration)
		}
	}
	if len(runs) > 0 {
		lr := runs[0]
		expl.LastRun = &lr
	}
	if len(durations) > 0 {
		sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
		mid := durations[len(durations)/2]
		expl.TypicalDuration = mid.Round(time.Second).String()
	} else if job.Duration > 0 {
		expl.TypicalDuration = job.Duration.Round(time.Second).String()
	}

	var warns []string
	switch {
	case job.HistoryNotCovered || avail == string(HistoryUnavailable):
		expl.HealthSummary = "Run history is unavailable for this source."
	case len(runs) == 0 && job.HistoryPruned:
		expl.HealthSummary = "No recent runs retained (pruned by scheduler/cluster retention limits)."
		warns = append(warns, "Recent run history was pruned by retention limits.")
	case len(runs) == 0:
		expl.HealthSummary = "No runs recorded within the current history window."
	case expl.LastRun != nil && expl.LastRun.Outcome == RunOutcomeFailure:
		expl.HealthSummary = fmt.Sprintf("Degraded: latest run failed (%d failure(s) in %d recent run(s)).", expl.FailureCount, expl.TotalRecentRuns)
		warns = append(warns, fmt.Sprintf("Latest recorded run failed (%d/%d recent failures).", expl.FailureCount, expl.TotalRecentRuns))
	case expl.FailureCount > 0:
		expl.HealthSummary = fmt.Sprintf("Recovered: latest run succeeded, with %d earlier failure(s) in %d recent run(s).", expl.FailureCount, expl.TotalRecentRuns)
	case expl.UnknownCount == expl.TotalRecentRuns:
		expl.HealthSummary = fmt.Sprintf("%d recent run(s) recorded with unknown outcome (missing exit status signal).", expl.TotalRecentRuns)
	default:
		expl.HealthSummary = fmt.Sprintf("Healthy: %d of %d recent run(s) succeeded.", expl.SuccessCount, expl.TotalRecentRuns)
	}
	if job.HistoryPruned && len(runs) > 0 {
		warns = append(warns, "Older run history was pruned by retention limits.")
	}
	return expl, warns
}
