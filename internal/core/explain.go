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

	labelLower := strings.ToLower(strings.TrimSpace(job.ScheduleLabel))
	rawLower := strings.ToLower(strings.TrimSpace(job.RawSchedule))
	switch job.Schedule.Kind {
	case ScheduleCron:
		if JobSchedulerKind(job) == periodicProviderSource {
			notes = append(notes, "FreeBSD periodic(8) script whose schedule is derived from the host's actual system crontab periodic entry (never hardcoded) and enabled via periodic.conf(5).")
		}
		if strings.EqualFold(strings.TrimSpace(job.Schedule.CronExpr), "@every_second") {
			notes = append(notes, "FreeBSD cron @every_second macro fires once per second; Crolendar bounds projected occurrence queries.")
		}
		if cronScheduleUsesVixieOR(job.Schedule) {
			notes = append(notes, "Crolendar's schedule engine applies 5-field Vixie cron OR semantics because both day-of-month and day-of-week are restricted (fires if either matches).")
		}
		notes = append(notes, "Crolendar's schedule engine computes upcoming runs in job timezone ("+tzDisplay+"), skipping DST spring-forward gaps and taking the earlier instant on fall-back folds (actual cron/Kubernetes scheduler DST handling can differ).")
	case ScheduleCalendar:
		if JobSchedulerKind(job) == launchdProviderSource {
			notes = append(notes, "Crolendar's schedule engine computes macOS launchd StartCalendarInterval runs in job timezone ("+tzDisplay+") using strict AND semantics when both Day and Weekday are specified (skipping DST spring-forward gaps and taking the earlier instant on fall-back folds; actual launchd DST and wake-from-sleep catch-up behavior can differ).")
			if strings.Contains(labelLower, "+ interval ") || strings.Contains(labelLower, "+ keepalive") || strings.Contains(labelLower, "+ runatload") {
				notes = append(notes, "Launchd plist also defines non-wall-clock trigger(s) (StartInterval, KeepAlive, or RunAtLoad); Crolendar projects only StartCalendarInterval calendar occurrences.")
			}
		} else {
			notes = append(notes, "Crolendar's schedule engine computes systemd OnCalendar runs in job timezone ("+tzDisplay+"), skipping DST spring-forward gaps and taking the earlier instant on fall-back folds (actual systemd DST handling can differ).")
			if strings.Contains(labelLower, "+ monotonic") || len(job.Schedule.Instants) > 0 {
				notes = append(notes, "Timer also defines monotonic trigger(s) (relative to boot, activation, or last run). Crolendar projects the calendar rules plus systemd's single reported next elapse instant (which may come from either the calendar or monotonic trigger), not future runtime-dependent monotonic firings.")
			}
		}
	case ScheduleOnce:
		schedKind := JobSchedulerKind(job)
		switch {
		case schedKind == anacronProviderSource || strings.HasPrefix(labelLower, "anacron"):
			notes = append(notes, "Anacron periodic job (runs after its configured period in days and startup delay within START_HOURS_RANGE, not on a fixed cron clock). Crolendar projects the next due instant from /var/spool/anacron (or today if overdue or spool is absent/unreadable); subsequent runs repeat after each completion.")
			if strings.Contains(labelLower, "overdue since") {
				warnings = append(warnings, "Anacron job is overdue based on its spool timestamp.")
			} else if strings.Contains(labelLower, "spool unreadable") || strings.Contains(labelLower, "invalid spool") {
				warnings = append(warnings, "Anacron spool timestamp was unreadable or invalid; next due instant is projected for today.")
			}
		case schedKind == atProviderSource || strings.HasPrefix(labelLower, "at ·"):
			notes = append(notes, "One-shot `at` job read from `atq` metadata only (Crolendar never runs `at -c`, so command body and captured shell environment are intentionally not read). On Linux `atd` executes near the scheduled minute; on FreeBSD `/usr/libexec/atrun` runs from cron (default every 5 minutes), quantizing actual execution to `atrun`'s cadence. The job is removed on execution and keeps no built-in run history.")
		case strings.Contains(labelLower, "monotonic"):
			notes = append(notes, "Monotonic systemd timer (relative to boot, activation, or last run). Crolendar can only project the single next elapse instant reported by systemd; subsequent runs depend on runtime trigger events and may repeat.")
		case job.Source == "systemd" && strings.Contains(labelLower, "· next "):
			notes = append(notes, "Active systemd timer with a single reported next elapse instant; calendar or monotonic trigger details were not available.")
		default:
			notes = append(notes, "One-shot schedule with fixed instant(s); Crolendar computes no additional runs after its scheduled instant(s) pass.")
		}
	default:
		switch {
		case JobSchedulerKind(job) == launchdProviderSource:
			notes = append(notes, "macOS launchd job configured with non-wall-clock trigger(s) (StartInterval, KeepAlive, or RunAtLoad) and no StartCalendarInterval; Crolendar computes no guessed wall-clock occurrences.")
			warnings = append(warnings, "Job has no computed wall-clock occurrences.")
		case JobSchedulerKind(job) == periodicProviderSource:
			switch {
			case strings.Contains(labelLower, "(disabled)"):
				notes = append(notes, "FreeBSD periodic(8) script is disabled in periodic.conf(5); zero upcoming runs are projected.")
			case strings.Contains(labelLower, "(not scheduled)"):
				notes = append(notes, "FreeBSD periodic(8) script has no matching `periodic` entry in system crontabs; Crolendar never hardcodes periodic schedules, so zero upcoming runs are projected.")
				warnings = append(warnings, "Periodic category is not scheduled in system crontab.")
			default:
				notes = append(notes, "FreeBSD periodic(8) script enable state could not be determined statically from periodic.conf(5) (e.g. conditional shell block or script without a matching *_enable toggle); Crolendar leaves it unarmed and computes no guessed occurrences.")
				warnings = append(warnings, "Periodic script enable state is unknown.")
			}
		case JobSchedulerKind(job) == atProviderSource && strings.Contains(labelLower, "at · done "):
			notes = append(notes, "FreeBSD `atq` reports this one-shot `at` job as `(done)`; zero upcoming runs are projected.")
		case func() bool { _, ok := ParseFreeBSDIntervalMacro(rawLower); return ok }():
			notes = append(notes, "FreeBSD cron @<seconds> post-completion non-overlapping interval (fires N seconds after previous run completion rather than on a fixed wall-clock schedule); Crolendar computes no guessed wall-clock occurrences.")
			warnings = append(warnings, "Job uses a post-completion interval with no fixed wall-clock occurrences.")
		case isInactiveScheduleLabel(labelLower):
			if strings.Contains(labelLower, "monotonic") {
				notes = append(notes, "Monotonic systemd timer is inactive (disabled/stopped); Crolendar computes no upcoming runs until the timer is started or enabled.")
			} else {
				notes = append(notes, "Timer is inactive (disabled/stopped); Crolendar computes no upcoming runs until the timer is started or enabled.")
			}
			warnings = append(warnings, "Timer is currently inactive.")
		case rawLower == "@reboot" || labelLower == "@reboot":
			notes = append(notes, "Cron @reboot job (fires once at system or cron daemon startup rather than on a wall-clock calendar); Crolendar computes no wall-clock occurrences.")
		case strings.Contains(labelLower, "(invalid tz)"):
			notes = append(notes, "Schedule specifies an invalid or unrecognized IANA timezone; Crolendar cannot compute wall-clock occurrences without guessing a timezone.")
			warnings = append(warnings, "Job has an invalid or unrecognized timezone.")
		case strings.Contains(labelLower, "no next run"):
			notes = append(notes, "Timer is active/armed with no next elapse time currently reported by systemd.")
			warnings = append(warnings, "Timer has no next elapse time reported.")
		case strings.Contains(labelLower, "monotonic"):
			notes = append(notes, "Monotonic systemd timer with no next elapse time reported yet (relative to boot or unit activation rather than a wall-clock calendar).")
			warnings = append(warnings, "Job has no computed wall-clock occurrences.")
		default:
			notes = append(notes, "No computable wall-clock schedule available (unparseable or non-calendar schedule expression).")
			warnings = append(warnings, "Job has no computed wall-clock occurrences.")
		}
	}

	if job.Suspended {
		if JobSchedulerKind(job) == launchdProviderSource {
			notes = append(notes, "Launchd plist has Disabled=true; zero upcoming runs are projected (note: reflects the plist file and may not reflect runtime launchctl override databases).")
		} else if JobSchedulerKind(job) == periodicProviderSource {
			notes = append(notes, "FreeBSD periodic(8) script is disabled via periodic.conf(5); zero upcoming runs will fire until enabled.")
		} else {
			notes = append(notes, "Job is suspended; zero upcoming runs will fire until resumed.")
		}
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

// isInactiveScheduleLabel matches every real inactive ScheduleLabel emitted by
// buildSystemdJobSpec: "<scope> · <base> (inactive)",
// "<scope> · monotonic (<spec>, inactive)", and "<scope> · inactive" (R-4).
func isInactiveScheduleLabel(labelLower string) bool {
	return strings.Contains(labelLower, "(inactive)") ||
		strings.Contains(labelLower, ", inactive)") ||
		strings.HasSuffix(labelLower, "· inactive") ||
		labelLower == "inactive"
}

func cronScheduleUsesVixieOR(s Schedule) bool {
	for _, r := range s.resolvedRules() {
		if r.mode == matchVixieOR && !r.domWild && !r.dowWild {
			return true
		}
	}
	return false
}

func explainRunHistory(job JobSpec, histSummary HistorySummary) (RunHistoryExplanation, []string) {
	avail := string(histSummary.Availability)
	if avail == "" {
		avail = string(HistoryUnavailable)
	}
	if job.HistoryNotCovered {
		avail = string(HistoryUnavailable)
	}

	schedKind := JobSchedulerKind(job)
	var runs []RunRecord
	if schedKind != atProviderSource && schedKind != launchdProviderSource && schedKind != periodicProviderSource {
		runs = job.RecentRuns
		if len(runs) == 0 && job.LastRun != nil {
			runs = []RunRecord{*job.LastRun}
		}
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
	} else if job.Duration > 0 && schedKind != atProviderSource && schedKind != launchdProviderSource && schedKind != periodicProviderSource {
		expl.TypicalDuration = job.Duration.Round(time.Second).String()
	}

	var warns []string
	switch {
	case JobSchedulerKind(job) == atProviderSource:
		expl.HealthSummary = "Run history is not available for `at` jobs (one-shot queue entries are deleted on execution)."
	case JobSchedulerKind(job) == launchdProviderSource:
		expl.HealthSummary = "Run history is not available for launchd jobs (macOS launchd plists keep no per-job run history database)."
	case JobSchedulerKind(job) == periodicProviderSource:
		expl.HealthSummary = "Run history is not available for periodic(8) scripts (periodic mails or logs text output without a structured per-script exit database)."
	case JobSchedulerKind(job) == anacronProviderSource && len(runs) > 0 && (job.HistoryNotCovered || avail == string(HistoryUnavailable)):
		expl.HealthSummary = "Last spool date recorded with unknown outcome (journald history unavailable)."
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
	case expl.LastRun != nil && expl.LastRun.Outcome == RunOutcomeUnknown && expl.FailureCount > 0:
		expl.HealthSummary = fmt.Sprintf("Uncertain: latest run outcome is unknown, with %d earlier failure(s) in %d recent run(s).", expl.FailureCount, expl.TotalRecentRuns)
		warns = append(warns, fmt.Sprintf("Latest recorded run outcome is unknown after %d earlier failure(s).", expl.FailureCount))
	case expl.LastRun != nil && expl.LastRun.Outcome == RunOutcomeUnknown:
		expl.HealthSummary = fmt.Sprintf("Uncertain: latest run outcome is unknown (%d unknown, %d succeeded in %d recent run(s)).", expl.UnknownCount, expl.SuccessCount, expl.TotalRecentRuns)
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
