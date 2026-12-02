package core

import (
	"context"
	"errors"
	"fmt"
	"time"
)

const (
	// MaxRunRecordsPerJob caps the number of recent run history records carried per JobSpec (J-6).
	MaxRunRecordsPerJob = 10

	// DefaultHistoryWindowDays is the bounded lookback window for journald queries (J-6).
	DefaultHistoryWindowDays = 31

	maxHistoryCoveredSources = 16
	maxHistoryWarnings       = 20
	maxHistoryNamespaces     = 200
)

// RunOutcome classifies the observed outcome of a recorded job execution (J-7).
// Absence of an explicit exit/result signal is always RunOutcomeUnknown, never RunOutcomeSuccess.
type RunOutcome string

const (
	RunOutcomeSuccess RunOutcome = "success"
	RunOutcomeFailure RunOutcome = "failure"
	RunOutcomeUnknown RunOutcome = "unknown"
)

// RunRecord stores a sanitized, secret-free summary of a single job execution (J-8).
// Log bodies, command arguments, and program output are never stored.
type RunRecord struct {
	Start       time.Time     `json:"start"`
	End         *time.Time    `json:"end,omitempty"`
	Duration    time.Duration `json:"duration,omitempty"`
	HasDuration bool          `json:"has_duration,omitempty"`
	Outcome     RunOutcome    `json:"outcome"`
}

// HistoryAvailability distinguishes an unavailable journal (J-1) from an available
// journal with zero recorded runs for a given job, or partial coverage (J-2/J-6/J-9).
type HistoryAvailability string

const (
	HistoryUnavailable HistoryAvailability = "unavailable"
	HistoryAvailable   HistoryAvailability = "available"
	HistoryPartial     HistoryAvailability = "partial"
)

// HistorySummary reports journal coverage, unattributed cron run counts (J-3),
// scan truncation (J-6), and non-fatal warnings for a local or remote host.
type HistorySummary struct {
	Availability            HistoryAvailability `json:"availability"`
	CoveredSources          []string            `json:"covered_sources,omitempty"`
	UnattributedRuns        int                 `json:"unattributed_runs,omitempty"`
	UnattributedByNamespace map[string]int      `json:"unattributed_by_namespace,omitempty"`
	Truncated               bool                `json:"truncated,omitempty"`
	TruncatedCount          int                 `json:"truncated_count,omitempty"`
	WindowDays              int                 `json:"window_days,omitempty"`
	Warnings                []string            `json:"warnings,omitempty"`
}

// HistoryEnricher attaches observed run history onto loaded JobSpecs without
// modifying scheduled occurrence rules.
type HistoryEnricher interface {
	EnrichJobs(ctx context.Context, jobs []JobSpec) ([]JobSpec, HistorySummary)
}

func validateRunRecord(r RunRecord) error {
	if r.Start.IsZero() {
		return errors.New("run_record start timestamp is required")
	}
	switch r.Outcome {
	case RunOutcomeSuccess, RunOutcomeFailure, RunOutcomeUnknown:
	default:
		return fmt.Errorf("invalid run_record outcome %q", SanitizeText(string(r.Outcome)))
	}
	if r.End == nil {
		// J-5: incomplete runs must never invent a duration.
		if r.HasDuration || r.Duration != 0 {
			return errors.New("incomplete run_record without end timestamp must not set duration")
		}
		return nil
	}
	if r.End.IsZero() || r.End.Before(r.Start) {
		return errors.New("run_record end timestamp must not precede start")
	}
	if r.Duration < 0 || r.Duration > MaxDurationLookback {
		return fmt.Errorf("run_record duration out of bounds (0..%v)", MaxDurationLookback)
	}
	return nil
}

func validateHistorySummary(h *HistorySummary) error {
	if h == nil {
		return nil
	}
	switch h.Availability {
	case "", HistoryAvailable, HistoryUnavailable, HistoryPartial:
	default:
		return fmt.Errorf("invalid history availability %q", SanitizeText(string(h.Availability)))
	}
	if h.UnattributedRuns < 0 || h.TruncatedCount < 0 || h.WindowDays < 0 || h.WindowDays > 366 {
		return errors.New("invalid negative or out-of-range history summary count")
	}
	if len(h.CoveredSources) > maxHistoryCoveredSources {
		return fmt.Errorf("history covered_sources exceeds %d cap", maxHistoryCoveredSources)
	}
	for i, src := range h.CoveredSources {
		if len(src) > 64 {
			return errors.New("history covered_source exceeds 64-byte limit")
		}
		h.CoveredSources[i] = SanitizeText(src)
	}
	if len(h.UnattributedByNamespace) > maxHistoryNamespaces {
		return fmt.Errorf("history unattributed_by_namespace exceeds %d cap", maxHistoryNamespaces)
	}
	if len(h.UnattributedByNamespace) > 0 {
		cleanMap := make(map[string]int, len(h.UnattributedByNamespace))
		for ns, count := range h.UnattributedByNamespace {
			if len(ns) == 0 || len(ns) > maxJobSpecOwnerBytes {
				return errors.New("invalid history unattributed_by_namespace key")
			}
			if count < 0 {
				return errors.New("negative count in history unattributed_by_namespace")
			}
			cleanNS := SanitizeText(ns)
			if cleanNS == "" {
				return errors.New("empty sanitized namespace in history unattributed_by_namespace")
			}
			cleanMap[cleanNS] = count
		}
		h.UnattributedByNamespace = cleanMap
	}
	if len(h.Warnings) > maxHistoryWarnings+1 {
		h.Warnings = sanitizeAndCapWarnings(h.Warnings)
	} else {
		for i, w := range h.Warnings {
			h.Warnings[i] = truncateUTF8Bytes(SanitizeText(w), 512)
		}
	}
	return nil
}

// FormatRunDuration formats a completed run's duration concisely for UI display.
// Returns "unknown" when HasDuration is false (J-5).
func FormatRunDuration(r RunRecord) string {
	if !r.HasDuration || r.End == nil {
		return "unknown"
	}
	d := r.Duration
	if d < 0 {
		return "unknown"
	}
	if d < time.Millisecond {
		return "<1ms"
	}
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	if d < time.Minute {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	if d < time.Hour {
		m := int(d / time.Minute)
		s := int((d % time.Minute) / time.Second)
		if s == 0 {
			return fmt.Sprintf("%dm", m)
		}
		return fmt.Sprintf("%dm%ds", m, s)
	}
	h := int(d / time.Hour)
	m := int((d % time.Hour) / time.Minute)
	if m == 0 {
		return fmt.Sprintf("%dh", h)
	}
	return fmt.Sprintf("%dh%dm", h, m)
}

// JobRunsOnDay returns all recorded runs of job whose Start falls on calendar day
// under viewer local location loc (Decision B / J-4).
func JobRunsOnDay(job JobSpec, day time.Time) []RunRecord {
	loc := day.Location()
	if loc == nil {
		loc = time.Local
	}
	dayStart := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, loc)
	dayEnd := dayStart.AddDate(0, 0, 1)

	var out []RunRecord
	if len(job.RecentRuns) > 0 {
		for _, r := range job.RecentRuns {
			if !r.Start.IsZero() && !r.Start.Before(dayStart) && r.Start.Before(dayEnd) {
				out = append(out, r)
			}
		}
		return out
	}
	if job.LastRun != nil && !job.LastRun.Start.IsZero() {
		if !job.LastRun.Start.Before(dayStart) && job.LastRun.Start.Before(dayEnd) {
			out = append(out, *job.LastRun)
		}
	}
	return out
}

// DayFailureCount returns how many jobs in jobs recorded at least one failed run on day
// (evaluated in day's viewer timezone per J-4).
func DayFailureCount(jobs []JobSpec, day time.Time) int {
	failed := 0
	for _, j := range jobs {
		for _, r := range JobRunsOnDay(j, day) {
			if r.Outcome == RunOutcomeFailure {
				failed++
				break
			}
		}
	}
	return failed
}

// IndexDayFailures computes failed-job counts for numDays consecutive days starting at startDate.
func IndexDayFailures(jobs []JobSpec, startDate time.Time, numDays int) []int {
	out := make([]int, numDays)
	if numDays <= 0 || len(jobs) == 0 {
		return out
	}
	loc := startDate.Location()
	if loc == nil {
		loc = time.Local
	}
	dayStarts := make([]time.Time, numDays+1)
	for i := 0; i <= numDays; i++ {
		dayStarts[i] = time.Date(startDate.Year(), startDate.Month(), startDate.Day()+i, 0, 0, 0, 0, loc)
	}
	winStart := dayStarts[0]
	winEnd := dayStarts[numDays]

	for _, j := range jobs {
		runs := j.RecentRuns
		if len(runs) == 0 && j.LastRun != nil {
			runs = []RunRecord{*j.LastRun}
		}
		if len(runs) == 0 {
			continue
		}
		marked := make([]bool, numDays)
		for _, r := range runs {
			if r.Outcome != RunOutcomeFailure || r.Start.IsZero() {
				continue
			}
			if r.Start.Before(winStart) || !r.Start.Before(winEnd) {
				continue
			}
			for d := 0; d < numDays; d++ {
				if !r.Start.Before(dayStarts[d]) && r.Start.Before(dayStarts[d+1]) {
					if !marked[d] {
						marked[d] = true
						out[d]++
					}
					break
				}
			}
		}
	}
	return out
}
