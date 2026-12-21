package core

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	DefaultEventStreamWindow = 24 * time.Hour
	MaxEventStreamWindow     = 30 * 24 * time.Hour
	DefaultEventStreamLimit  = 50
	MaxEventStreamLimit      = 200
)

// ScheduleEvent represents one bounded, read-only item in Crolendar's pull-based
// event stream (P-4): observed job runs, proposal lifecycle events (metadata and
// hash prefixes only -- never raw command text), and source health anomalies.
type ScheduleEvent struct {
	EventID   string    `json:"event_id"`
	Timestamp string    `json:"timestamp"`
	Kind      string    `json:"kind"`     // run.succeeded, run.failed, run.unknown, proposal.<action>, source.error, source.unavailable, source.warning
	Category  string    `json:"category"` // run, proposal, source
	Severity  string    `json:"severity"` // info, warn, error
	Source    string    `json:"source"`
	EntityID  string    `json:"entity_id"`
	Title     string    `json:"title,omitempty"`
	Outcome   string    `json:"outcome,omitempty"`
	Summary   string    `json:"summary"`
	ts        time.Time // unexported sort key
}

// EventStreamOptions filters and bounds BuildEventStream (P-4).
type EventStreamOptions struct {
	Now          time.Time
	Since        time.Time // defaults to Now - 24h; clamped to Now - 30d
	SourceFilter string    // exact source or tier (local/host/cluster)
	KindFilter   string    // category ("run", "proposal", "source") or exact kind prefix (e.g. "run.failed")
	Limit        int       // default 50, max 200
}

// EventStreamResult is the bounded, cursor-addressed output of BuildEventStream (P-4).
type EventStreamResult struct {
	SchemaVersion int             `json:"schema_version"`
	Events        []ScheduleEvent `json:"events"`
	TotalMatched  int             `json:"total_matched"`
	Limit         int             `json:"limit"`
	Truncated     bool            `json:"truncated,omitempty"`
	Since         string          `json:"since"`
	NextSince     string          `json:"next_since"`
}

// BuildEventStream synthesizes a deterministic, bounded chronological event
// stream from observed job runs, proposal audit history, and source statuses
// without running a daemon or leaking raw proposal commands (P-4).
func BuildEventStream(jobs []JobSpec, statuses []ProviderStatus, proposals []Proposal, opts EventStreamOptions) EventStreamResult {
	now := opts.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	since := opts.Since.UTC()
	if since.IsZero() {
		since = now.Add(-DefaultEventStreamWindow)
	}
	minSince := now.Add(-MaxEventStreamWindow)
	if since.Before(minSince) {
		since = minSince
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = DefaultEventStreamLimit
	}
	if limit > MaxEventStreamLimit {
		limit = MaxEventStreamLimit
	}
	srcFilter := strings.ToLower(strings.TrimSpace(SanitizeText(opts.SourceFilter)))
	kindFilter := strings.ToLower(strings.TrimSpace(SanitizeText(opts.KindFilter)))

	var all []ScheduleEvent

	// 1. Observed job run events (already title-mode governed when called from MCP).
	for _, j := range jobs {
		cleanSrc := SanitizeText(j.Source)
		cleanID := SanitizeText(j.ID)
		cleanTitle := TruncateUTF8Bytes(SanitizeText(j.Title), 160)
		runs := j.RecentRuns
		if len(runs) == 0 && j.LastRun != nil {
			runs = []RunRecord{*j.LastRun}
		}
		for _, r := range runs {
			evTime := r.Start.UTC()
			if r.End != nil && !r.End.IsZero() {
				evTime = r.End.UTC()
			}
			if evTime.IsZero() || evTime.Before(since) {
				continue
			}
			kind := "run.unknown"
			sev := "info"
			outcome := string(RunOutcomeUnknown)
			switch r.Outcome {
			case RunOutcomeSuccess:
				kind = "run.succeeded"
				outcome = string(RunOutcomeSuccess)
			case RunOutcomeFailure:
				kind = "run.failed"
				sev = "error"
				outcome = string(RunOutcomeFailure)
			}
			summary := fmt.Sprintf("Job %s %s", cleanID, outcome)
			if r.HasDuration && r.Duration > 0 {
				summary = fmt.Sprintf("%s (duration %s)", summary, r.Duration.Round(time.Second))
			}
			ev := ScheduleEvent{
				EventID:   deterministicEventID(kind, cleanSrc, cleanID, evTime.Format(time.RFC3339Nano), outcome),
				Timestamp: evTime.Format(time.RFC3339),
				Kind:      kind,
				Category:  "run",
				Severity:  sev,
				Source:    cleanSrc,
				EntityID:  cleanID,
				Title:     cleanTitle,
				Outcome:   outcome,
				Summary:   TruncateUTF8Bytes(SanitizeText(summary), 256),
				ts:        evTime,
			}
			if matchesEventFilters(ev, srcFilter, kindFilter) {
				all = append(all, ev)
			}
		}
	}

	// 2. Proposal lifecycle events (metadata + 12-char hash prefix only; NEVER raw command text).
	for _, p := range proposals {
		cleanID := SanitizeText(p.ID)
		cleanTitle := TruncateUTF8Bytes(SanitizeText(p.Job.Title), 160)
		for _, h := range p.History {
			evTime := h.Timestamp.UTC()
			if evTime.IsZero() || evTime.Before(since) {
				continue
			}
			action := sanitizeReasonCode(h.Action)
			if action == "" {
				action = "updated"
			}
			kind := "proposal." + action
			sev := "info"
			if action == "export_failed" || action == "approval_voided" || action == "export_refused" {
				sev = "warn"
			}
			hashShort := sanitizeHexPrefix(h.ContentHash, 12)
			summary := fmt.Sprintf("Proposal %s: %s (target=%s)", cleanID, action, SanitizeText(string(p.Target)))
			if hashShort != "" {
				summary = fmt.Sprintf("%s hash=%s", summary, hashShort)
			}
			ev := ScheduleEvent{
				EventID:   deterministicEventID(kind, "proposals", cleanID, evTime.Format(time.RFC3339Nano), hashShort),
				Timestamp: evTime.Format(time.RFC3339),
				Kind:      kind,
				Category:  "proposal",
				Severity:  sev,
				Source:    "proposals",
				EntityID:  cleanID,
				Title:     cleanTitle,
				Outcome:   action,
				Summary:   TruncateUTF8Bytes(SanitizeText(summary), 256),
				ts:        evTime,
			}
			if matchesEventFilters(ev, srcFilter, kindFilter) {
				all = append(all, ev)
			}
		}
	}

	// 3. Live source health anomalies (errors, unavailable schedulers, warnings).
	for _, st := range statuses {
		cleanSrc := SanitizeText(st.Name)
		if st.Err != nil {
			ev := ScheduleEvent{
				EventID:   deterministicEventID("source.error", cleanSrc, cleanSrc, now.Format(time.RFC3339), "error"),
				Timestamp: now.Format(time.RFC3339),
				Kind:      "source.error",
				Category:  "source",
				Severity:  "error",
				Source:    cleanSrc,
				EntityID:  cleanSrc,
				Outcome:   "error",
				Summary:   TruncateUTF8Bytes(SanitizeText(FormatSafeError(st.Err)), 256),
				ts:        now,
			}
			if matchesEventFilters(ev, srcFilter, kindFilter) {
				all = append(all, ev)
			}
		} else if st.Unavailable || len(st.UnavailableSources) > 0 {
			summary := fmt.Sprintf("Source %s is unavailable", cleanSrc)
			if len(st.UnavailableSources) > 0 {
				summary = fmt.Sprintf("Source %s has unavailable scheduler(s): %s", cleanSrc, strings.Join(st.UnavailableSources, ", "))
			}
			ev := ScheduleEvent{
				EventID:   deterministicEventID("source.unavailable", cleanSrc, cleanSrc, now.Format(time.RFC3339), "unavailable"),
				Timestamp: now.Format(time.RFC3339),
				Kind:      "source.unavailable",
				Category:  "source",
				Severity:  "warn",
				Source:    cleanSrc,
				EntityID:  cleanSrc,
				Outcome:   "unavailable",
				Summary:   TruncateUTF8Bytes(SanitizeText(summary), 256),
				ts:        now,
			}
			if matchesEventFilters(ev, srcFilter, kindFilter) {
				all = append(all, ev)
			}
		} else if len(st.Warnings) > 0 {
			ev := ScheduleEvent{
				EventID:   deterministicEventID("source.warning", cleanSrc, cleanSrc, now.Format(time.RFC3339), "warning"),
				Timestamp: now.Format(time.RFC3339),
				Kind:      "source.warning",
				Category:  "source",
				Severity:  "warn",
				Source:    cleanSrc,
				EntityID:  cleanSrc,
				Outcome:   "warning",
				Summary:   TruncateUTF8Bytes(SanitizeText(st.Warnings[0]), 256),
				ts:        now,
			}
			if matchesEventFilters(ev, srcFilter, kindFilter) {
				all = append(all, ev)
			}
		}
	}

	sort.Slice(all, func(i, j int) bool {
		if !all[i].ts.Equal(all[j].ts) {
			return all[i].ts.After(all[j].ts)
		}
		return all[i].EventID < all[j].EventID
	})

	total := len(all)
	truncated := total > limit
	if truncated {
		all = all[:limit]
	}
	if all == nil {
		all = []ScheduleEvent{}
	}

	nextSince := now.Format(time.RFC3339)
	if len(all) > 0 {
		nextSince = all[0].Timestamp
	}

	return EventStreamResult{
		SchemaVersion: CurrentJobSpecSchemaVersion,
		Events:        all,
		TotalMatched:  total,
		Limit:         limit,
		Truncated:     truncated,
		Since:         since.Format(time.RFC3339),
		NextSince:     nextSince,
	}
}

func matchesEventFilters(ev ScheduleEvent, srcFilter, kindFilter string) bool {
	if srcFilter != "" {
		evSrc := strings.ToLower(ev.Source)
		if evSrc != srcFilter {
			kind := string(ClassifySourceKind(ev.Source))
			if kind != srcFilter {
				return false
			}
		}
	}
	if kindFilter != "" {
		if strings.ToLower(ev.Category) != kindFilter && strings.ToLower(ev.Kind) != kindFilter && !strings.HasPrefix(strings.ToLower(ev.Kind), kindFilter+".") {
			return false
		}
	}
	return true
}

func deterministicEventID(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return "ev-" + hex.EncodeToString(h.Sum(nil)[:8])
}
