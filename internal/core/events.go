package core

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultEventStreamWindow = 24 * time.Hour
	MaxEventStreamWindow     = 30 * 24 * time.Hour
	DefaultEventStreamLimit  = 50
	MaxEventStreamLimit      = 200
)

// ScheduleEvent represents one bounded, read-only chronological event in
// Crolendar's pull-based event stream (P-4): observed job runs and proposal
// lifecycle history events (metadata and hash prefixes only -- never raw
// command text).
type ScheduleEvent struct {
	EventID   string    `json:"event_id"`
	Timestamp string    `json:"timestamp"`
	Kind      string    `json:"kind"`     // run.succeeded, run.failed, run.unknown, proposal.<action>
	Category  string    `json:"category"` // run, proposal
	Severity  string    `json:"severity"` // info, warn, error
	Source    string    `json:"source"`
	EntityID  string    `json:"entity_id"`
	Title     string    `json:"title,omitempty"`
	Outcome   string    `json:"outcome,omitempty"`
	Summary   string    `json:"summary"`
	ts        time.Time // unexported exact sort key
}

// SourceHealthNotice reports current live source health state alongside the
// chronological event stream (M-7). Live state is intentionally separated from
// cursor-addressed events so repeated polls never fabricate new events.
type SourceHealthNotice struct {
	Source   string `json:"source"`
	Status   string `json:"status"`   // error, unavailable, warning
	Severity string `json:"severity"` // error, warn
	Summary  string `json:"summary"`
}

// EventStreamOptions filters and bounds BuildEventStream (P-4, M-6, M-7).
type EventStreamOptions struct {
	Now                 time.Time
	Since               time.Time // defaults to Now - 24h (or MaxEventStreamWindow when Cursor is set); clamped to [Now-30d, Now]
	Cursor              string    // opaque ascending pagination cursor from previous NextCursor ("<RFC3339Nano>|<event_id>")
	SourceFilter        string    // exact source or tier (local/host/cluster)
	KindFilter          string    // category ("run", "proposal", "source") or exact kind prefix (e.g. "run.failed")
	Limit               int       // default 50, max 200
	ScrubProposalTitles bool      // apply best-effort secret scrubbing to proposal titles (L-2)
}

// EventStreamResult is the bounded, ascending cursor-paginated output of
// BuildEventStream (P-4, M-6, M-7). TotalMatched counts matching events
// remaining after applying Since and Cursor (before slicing to Limit).
type EventStreamResult struct {
	SchemaVersion int                  `json:"schema_version"`
	Events        []ScheduleEvent      `json:"events"`
	SourceHealth  []SourceHealthNotice `json:"source_health,omitempty"`
	TotalMatched  int                  `json:"total_matched"`
	Limit         int                  `json:"limit"`
	HasMore       bool                 `json:"has_more,omitempty"`
	Truncated     bool                 `json:"truncated,omitempty"`
	Since         string               `json:"since"`
	Cursor        string               `json:"cursor,omitempty"`
	NextCursor    string               `json:"next_cursor,omitempty"`
	NextSince     string               `json:"next_since"`
	Warnings      []string             `json:"warnings,omitempty"`
}

// EncodeEventCursor builds the opaque ascending cursor token for (ts, eventID).
func EncodeEventCursor(ts time.Time, eventID string) string {
	return ts.UTC().Format(time.RFC3339Nano) + "|" + eventID
}

// ParseEventCursor strictly parses an opaque ascending event stream cursor.
func ParseEventCursor(raw string) (time.Time, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, "", nil
	}
	if len(s) > 128 {
		return time.Time{}, "", errors.New("cursor exceeds maximum length")
	}
	tsPart, idPart, ok := strings.Cut(s, "|")
	if !ok || tsPart == "" || idPart == "" {
		return time.Time{}, "", errors.New("invalid cursor format (expected '<RFC3339Nano>|<event_id>')")
	}
	ts, err := time.Parse(time.RFC3339Nano, tsPart)
	if err != nil {
		return time.Time{}, "", fmt.Errorf("invalid cursor timestamp: %w", err)
	}
	if !strings.HasPrefix(idPart, "ev-") || len(idPart) != 19 {
		return time.Time{}, "", errors.New("invalid cursor event_id")
	}
	for _, r := range idPart[3:] {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return time.Time{}, "", errors.New("invalid cursor event_id hex")
		}
	}
	return ts.UTC(), idPart, nil
}

// BuildEventStream synthesizes a deterministic, bounded ascending chronological
// event stream from observed job runs and proposal audit history, paired with
// current live SourceHealth state, without running a daemon, fabricating poll
// events, or leaking raw proposal commands (P-4, M-6, M-7, L-2).
func BuildEventStream(jobs []JobSpec, statuses []ProviderStatus, proposals []Proposal, opts EventStreamOptions) EventStreamResult {
	now := opts.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var warnings []string
	var cursorTS time.Time
	var cursorID string
	hasCursor := false
	cursorInFuture := false
	rawCursor := strings.TrimSpace(opts.Cursor)
	if rawCursor != "" {
		if ts, id, err := ParseEventCursor(rawCursor); err == nil {
			cursorTS = ts
			cursorID = id
			hasCursor = true
			if cursorTS.After(now) {
				cursorInFuture = true
				warnings = append(warnings, "cursor timestamp is in the future relative to current time; cursor reset to prevent clock-rollback blind spot")
			}
		} else {
			warnings = append(warnings, fmt.Sprintf("ignored invalid event cursor: %s", SanitizeText(err.Error())))
			rawCursor = ""
		}
	}

	minSince := now.Add(-MaxEventStreamWindow)
	since := opts.Since.UTC()
	explicitSince := !since.IsZero()
	if since.IsZero() {
		if hasCursor {
			since = minSince
		} else {
			since = now.Add(-DefaultEventStreamWindow)
		}
	}
	if since.Before(minSince) {
		since = minSince
		if explicitSince {
			warnings = append(warnings, fmt.Sprintf("since timestamp exceeds 30-day lookback cap; clamped to %s", minSince.Format(time.RFC3339)))
		}
	}
	if since.After(now) {
		since = now
		warnings = append(warnings, "since timestamp is in the future; clamped to current time")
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
	seenKeys := make(map[string]struct{})
	excludedFuture := 0

	addEvent := func(ev ScheduleEvent) {
		if ev.ts.IsZero() || ev.ts.Before(since) {
			return
		}
		if !matchesEventFilters(ev, srcFilter, kindFilter) {
			return
		}
		if ev.ts.After(now) {
			excludedFuture++
			return
		}
		if hasCursor {
			if ev.ts.Before(cursorTS) || (ev.ts.Equal(cursorTS) && ev.EventID <= cursorID) {
				return
			}
		}
		dedupKey := ev.ts.UTC().Format(time.RFC3339Nano) + "|" + ev.EventID
		if _, dup := seenKeys[dedupKey]; dup {
			return
		}
		seenKeys[dedupKey] = struct{}{}
		all = append(all, ev)
	}

	// 1. Observed job run events (already title-mode governed when called from MCP/CLI).
	for _, j := range jobs {
		if sk := JobSchedulerKind(j); sk == atProviderSource || sk == launchdProviderSource || sk == periodicProviderSource {
			continue
		}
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
			if evTime.IsZero() {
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
			// R-3: Include start time, duration, and has_duration in EventID so
			// distinct runs of the same job ending in the same second never collapse,
			// while exact duplicates from overlapping polls still dedup to one.
			addEvent(ScheduleEvent{
				EventID: deterministicEventID(
					kind,
					cleanSrc,
					cleanID,
					r.Start.UTC().Format(time.RFC3339Nano),
					evTime.Format(time.RFC3339Nano),
					r.Duration.String(),
					strconv.FormatBool(r.HasDuration),
					outcome,
				),
				Timestamp: evTime.Format(time.RFC3339Nano),
				Kind:      kind,
				Category:  "run",
				Severity:  sev,
				Source:    cleanSrc,
				EntityID:  cleanID,
				Title:     cleanTitle,
				Outcome:   outcome,
				Summary:   TruncateUTF8Bytes(SanitizeText(summary), 256),
				ts:        evTime,
			})
		}
	}

	// 2. Proposal lifecycle events (metadata + 12-char hash prefix only; NEVER raw command text).
	for _, p := range proposals {
		cleanID := SanitizeText(p.ID)
		rawTitle := SanitizeText(p.Job.Title)
		if opts.ScrubProposalTitles {
			rawTitle = scrubCronCommandForMCP(rawTitle)
		}
		cleanTitle := TruncateUTF8Bytes(rawTitle, 160)
		for _, h := range p.History {
			evTime := h.Timestamp.UTC()
			if evTime.IsZero() {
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
			// R-3: Include actor, artifact_hash prefix, and sanitized detail in
			// EventID so distinct history entries at the same timestamp never collapse,
			// while exact duplicates from overlapping polls still dedup to one.
			addEvent(ScheduleEvent{
				EventID: deterministicEventID(
					kind,
					"proposals",
					cleanID,
					evTime.Format(time.RFC3339Nano),
					hashShort,
					SanitizeText(h.Actor),
					sanitizeHexPrefix(h.ArtifactHash, 12),
					TruncateUTF8Bytes(SanitizeText(h.Detail), 128),
				),
				Timestamp: evTime.Format(time.RFC3339Nano),
				Kind:      kind,
				Category:  "proposal",
				Severity:  sev,
				Source:    "proposals",
				EntityID:  cleanID,
				Title:     cleanTitle,
				Outcome:   action,
				Summary:   TruncateUTF8Bytes(SanitizeText(summary), 256),
				ts:        evTime,
			})
		}
	}

	if excludedFuture > 0 {
		warnings = append(warnings, fmt.Sprintf("excluded %d event(s) with future timestamp(s) beyond current time", excludedFuture))
	}

	// 3. Live source health state (separated from cursor events per M-7 so
	// repeated polls never fabricate new events or advance the cursor).
	// Coexisting error/unavailable/warning states are each emitted independently
	// (no else-if masking) and multiple warnings are summarized up to 3 items.
	var sourceHealth []SourceHealthNotice
	includeSourceHealth := kindFilter == "" || kindFilter == "source" || strings.HasPrefix(kindFilter, "source.")
	if includeSourceHealth {
		for _, st := range statuses {
			cleanSrc := SanitizeText(st.Name)
			if !matchesSourceFilterOnly(cleanSrc, srcFilter) {
				continue
			}
			if st.Err != nil && (kindFilter == "" || kindFilter == "source" || kindFilter == "source.error") {
				sourceHealth = append(sourceHealth, SourceHealthNotice{
					Source:   cleanSrc,
					Status:   "error",
					Severity: "error",
					Summary:  TruncateUTF8Bytes(SanitizeText(FormatSafeError(st.Err)), 256),
				})
			}
			if (st.Unavailable || len(st.UnavailableSources) > 0) && (kindFilter == "" || kindFilter == "source" || kindFilter == "source.unavailable") {
				summary := fmt.Sprintf("Source %s is unavailable", cleanSrc)
				if len(st.UnavailableSources) > 0 {
					summary = fmt.Sprintf("Source %s has unavailable scheduler(s): %s", cleanSrc, strings.Join(st.UnavailableSources, ", "))
				}
				sourceHealth = append(sourceHealth, SourceHealthNotice{
					Source:   cleanSrc,
					Status:   "unavailable",
					Severity: "warn",
					Summary:  TruncateUTF8Bytes(SanitizeText(summary), 256),
				})
			}
			if len(st.Warnings) > 0 && (kindFilter == "" || kindFilter == "source" || kindFilter == "source.warning") {
				maxShow := min(len(st.Warnings), 3)
				parts := make([]string, 0, maxShow)
				for i := 0; i < maxShow; i++ {
					if clean := strings.TrimSpace(SanitizeText(st.Warnings[i])); clean != "" {
						parts = append(parts, clean)
					}
				}
				if len(parts) > 0 {
					summary := strings.Join(parts, "; ")
					if len(st.Warnings) > maxShow {
						summary = fmt.Sprintf("%s (+%d more)", summary, len(st.Warnings)-maxShow)
					}
					sourceHealth = append(sourceHealth, SourceHealthNotice{
						Source:   cleanSrc,
						Status:   "warning",
						Severity: "warn",
						Summary:  TruncateUTF8Bytes(summary, 256),
					})
				}
			}
		}
		sort.Slice(sourceHealth, func(i, j int) bool {
			if sourceHealth[i].Source != sourceHealth[j].Source {
				return sourceHealth[i].Source < sourceHealth[j].Source
			}
			return sourceHealth[i].Status < sourceHealth[j].Status
		})
	}

	// M-6: Sort strictly ascending (ts ASC, EventID ASC) for lossless cursor paging.
	sort.Slice(all, func(i, j int) bool {
		if !all[i].ts.Equal(all[j].ts) {
			return all[i].ts.Before(all[j].ts)
		}
		return all[i].EventID < all[j].EventID
	})

	total := len(all)
	hasMore := total > limit
	if hasMore {
		all = all[:limit]
	}
	if all == nil {
		all = []ScheduleEvent{}
	}

	nextCursor := rawCursor
	if cursorInFuture {
		// M-6: Never preserve a future cursor that would poison subsequent polls after clock rollback.
		nextCursor = ""
	}
	nextSince := now.Format(time.RFC3339)
	if len(all) > 0 {
		last := all[len(all)-1]
		nextCursor = EncodeEventCursor(last.ts, last.EventID)
		nextSince = last.ts.UTC().Format(time.RFC3339Nano)
	} else if hasCursor && !cursorInFuture {
		nextSince = cursorTS.UTC().Format(time.RFC3339Nano)
	}

	return EventStreamResult{
		SchemaVersion: CurrentJobSpecSchemaVersion,
		Events:        all,
		SourceHealth:  sourceHealth,
		TotalMatched:  total,
		Limit:         limit,
		HasMore:       hasMore,
		Truncated:     hasMore,
		Since:         since.Format(time.RFC3339),
		Cursor:        rawCursor,
		NextCursor:    nextCursor,
		NextSince:     nextSince,
		Warnings:      sanitizeAndCapWarnings(warnings),
	}
}

func matchesSourceFilterOnly(source, srcFilter string) bool {
	if srcFilter == "" {
		return true
	}
	evSrc := strings.ToLower(source)
	if evSrc == srcFilter {
		return true
	}
	return string(ClassifySourceKind(source)) == srcFilter
}

func matchesEventFilters(ev ScheduleEvent, srcFilter, kindFilter string) bool {
	if !matchesSourceFilterOnly(ev.Source, srcFilter) {
		return false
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
