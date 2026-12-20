package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	// MaxDumpProposalSummaries caps how many remote proposal summary items cross
	// the read-only --dump wire (IN-8).
	MaxDumpProposalSummaries  = 50
	maxDumpProposalIDBytes    = 64
	maxDumpProposalTitleBytes = 160
	maxDumpProposalSchedBytes = 128
	maxDumpProposalStateBytes = 32
	maxDumpProposalErrBytes   = 256
)

// ProposalsSummaryState distinguishes a clean summary read from an older probe
// ("unknown") or a corrupt/unreadable proposals.json ("error") (IN-3).
type ProposalsSummaryState string

const (
	ProposalsSummaryUnknown ProposalsSummaryState = "unknown"
	ProposalsSummaryOK      ProposalsSummaryState = "ok"
	ProposalsSummaryError   ProposalsSummaryState = "error"
)

// DumpProposalItem is the strictly safe, read-only wire representation of one
// actionable proposal in DumpEnvelope.
//
// Security invariants:
//   - IN-1: NEVER includes raw command text.
//   - IN-2: NEVER includes content_hash (operator must run show-proposal on subject).
//   - IN-4: Title and schedule are sanitized and length-bounded at producer and consumer.
type DumpProposalItem struct {
	ID        string           `json:"id"`
	Title     string           `json:"title"`
	Target    ExportTargetKind `json:"target"`
	Schedule  string           `json:"schedule"`
	UIStatus  string           `json:"ui_status"`
	Drift     DriftState       `json:"drift,omitempty"`
	CreatedAt time.Time        `json:"created_at"`
}

// DumpProposalsSummary carries bounded, read-only proposal visibility inside
// DumpEnvelope so a workstation can show where approvals or drift wait without
// running a daemon or exposing command text/hashes over the read-only wire.
type DumpProposalsSummary struct {
	State        ProposalsSummaryState `json:"state"`
	PendingCount int                   `json:"pending_count"`
	TotalCount   int                   `json:"total_count"`
	Truncated    bool                  `json:"truncated,omitempty"`
	Error        string                `json:"error,omitempty"`
	Items        []DumpProposalItem    `json:"items,omitempty"`
}

// ReadProposalsSummary reads the host's local proposals.json strictly read-only
// (IN-5: zero directory creation, zero file creation, zero lockfile creation,
// zero mutation) and builds a bounded, command-free, hash-free summary (IN-1, IN-2, IN-8).
func ReadProposalsSummary(ctx context.Context, proposalsPath string, opts ExportOptions) *DumpProposalsSummary {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return &DumpProposalsSummary{
			State:     ProposalsSummaryError,
			Truncated: true,
			Error:     truncateUTF8Bytes(SanitizeText("proposal summary canceled or timed out before reading store"), maxDumpProposalErrBytes),
		}
	}

	resolved, err := ResolveProposalsPath(proposalsPath)
	if err != nil {
		return &DumpProposalsSummary{
			State: ProposalsSummaryError,
			Error: truncateUTF8Bytes(SanitizeText(err.Error()), maxDumpProposalErrBytes),
		}
	}

	ps, quarantinedWarns, err := readProposalsStrictlyReadOnly(ctx, resolved)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &DumpProposalsSummary{
				State: ProposalsSummaryOK,
			}
		}
		return &DumpProposalsSummary{
			State: ProposalsSummaryError,
			Error: truncateUTF8Bytes(SanitizeText(err.Error()), maxDumpProposalErrBytes),
		}
	}

	driftChecker := NewDriftChecker(opts)

	// Sort newest-first deterministically before capping.
	sort.SliceStable(ps, func(i, j int) bool {
		if ps[i].CreatedAt.Equal(ps[j].CreatedAt) {
			return ps[i].ID < ps[j].ID
		}
		return ps[i].CreatedAt.After(ps[j].CreatedAt)
	})

	// Pass 1 (in-memory, zero subprocesses): count all pending proposals and capture
	// up to MaxDumpProposalSummaries+1 pending items. If pending items already fill
	// the entire summary cap, skip drift subprocesses completely (P1).
	pendingItems := make([]DumpProposalItem, 0, min(len(ps), MaxDumpProposalSummaries+1))
	pendingTotal := 0
	for _, p := range ps {
		if p.State != ProposalPending {
			continue
		}
		pendingTotal++
		if len(pendingItems) <= MaxDumpProposalSummaries {
			pendingItems = append(pendingItems, DumpProposalItem{
				ID:        truncateUTF8Bytes(SanitizeText(p.ID), maxDumpProposalIDBytes),
				Title:     truncateUTF8Bytes(SanitizeText(p.Job.Title), maxDumpProposalTitleBytes),
				Target:    p.Target,
				Schedule:  truncateUTF8Bytes(SanitizeText(formatProposalSummarySchedule(p)), maxDumpProposalSchedBytes),
				UIStatus:  truncateUTF8Bytes(SanitizeText(UIStatusLabel(p.State, DriftNone)), maxDumpProposalStateBytes),
				CreatedAt: p.CreatedAt.UTC(),
			})
		}
	}

	otherActionable := make([]DumpProposalItem, 0)
	timedOut := false
	driftChecksTruncated := false
	// Pass 2: only check drift on exported/failed proposals while room remains in
	// the summary cap (< MaxDumpProposalSummaries) AND cap total drift checks per
	// summary call to MaxDumpProposalSummaries so hundreds of clean exported
	// proposals never perform unbounded file/subprocess checks on --dump (P1).
	if len(pendingItems) < MaxDumpProposalSummaries {
		driftChecked := 0
		for _, p := range ps {
			if p.State == ProposalPending {
				continue
			}
			if len(pendingItems)+len(otherActionable) > MaxDumpProposalSummaries {
				break
			}
			if ctx.Err() != nil {
				timedOut = true
				break
			}
			var drift DriftState
			if p.Export != nil {
				if driftChecked >= MaxDumpProposalSummaries {
					driftChecksTruncated = true
					break
				}
				driftChecked++
				drift, _ = driftChecker.Check(ctx, p)
				if drift == DriftUnknown {
					otherActionable = append(otherActionable, DumpProposalItem{
						ID:        truncateUTF8Bytes(SanitizeText(p.ID), maxDumpProposalIDBytes),
						Title:     truncateUTF8Bytes(SanitizeText(p.Job.Title), maxDumpProposalTitleBytes),
						Target:    p.Target,
						Schedule:  truncateUTF8Bytes(SanitizeText(formatProposalSummarySchedule(p)), maxDumpProposalSchedBytes),
						UIStatus:  truncateUTF8Bytes(SanitizeText(UIStatusLabel(p.State, drift)), maxDumpProposalStateBytes),
						Drift:     drift,
						CreatedAt: p.CreatedAt.UTC(),
					})
					timedOut = true
					break
				}
			}
			uiStatus := UIStatusLabel(p.State, drift)

			// Surface drifted, missing (IN-7), and failed proposals.
			actionable := p.State == ProposalExportFailed ||
				(p.State == ProposalExported && (drift == DriftDrifted || drift == DriftMissing))
			if !actionable {
				continue
			}
			otherActionable = append(otherActionable, DumpProposalItem{
				ID:        truncateUTF8Bytes(SanitizeText(p.ID), maxDumpProposalIDBytes),
				Title:     truncateUTF8Bytes(SanitizeText(p.Job.Title), maxDumpProposalTitleBytes),
				Target:    p.Target,
				Schedule:  truncateUTF8Bytes(SanitizeText(formatProposalSummarySchedule(p)), maxDumpProposalSchedBytes),
				UIStatus:  truncateUTF8Bytes(SanitizeText(uiStatus), maxDumpProposalStateBytes),
				Drift:     drift,
				CreatedAt: p.CreatedAt.UTC(),
			})
		}
	} else {
		// Pending items already fill all MaxDumpProposalSummaries slots: skip drift
		// subprocesses completely, and honestly mark truncated if any non-pending
		// exported/failed entries were skipped unchecked.
		for _, p := range ps {
			if p.State == ProposalExportFailed || p.Export != nil {
				driftChecksTruncated = true
				break
			}
		}
	}

	combined := make([]DumpProposalItem, 0, len(pendingItems)+len(otherActionable))
	combined = append(combined, pendingItems...)
	combined = append(combined, otherActionable...)

	truncated := driftChecksTruncated
	if len(combined) > MaxDumpProposalSummaries {
		combined = combined[:MaxDumpProposalSummaries]
		truncated = true
	}

	if len(quarantinedWarns) > 0 {
		return &DumpProposalsSummary{
			State:        ProposalsSummaryError,
			PendingCount: pendingTotal,
			TotalCount:   len(ps),
			Truncated:    truncated,
			Error:        truncateUTF8Bytes(SanitizeText(quarantinedWarns[0]), maxDumpProposalErrBytes),
			Items:        combined,
		}
	}

	if timedOut {
		return &DumpProposalsSummary{
			State:        ProposalsSummaryError,
			PendingCount: pendingTotal,
			TotalCount:   len(ps),
			Truncated:    true,
			Error:        truncateUTF8Bytes(SanitizeText("proposal summary canceled or timed out before checking all proposals"), maxDumpProposalErrBytes),
			Items:        combined,
		}
	}

	return &DumpProposalsSummary{
		State:        ProposalsSummaryOK,
		PendingCount: pendingTotal,
		TotalCount:   len(ps),
		Truncated:    truncated,
		Items:        combined,
	}
}

func formatProposalSummarySchedule(p Proposal) string {
	switch p.Job.Schedule.Kind {
	case ScheduleCron:
		if s := strings.TrimSpace(p.Job.Schedule.CronExpr); s != "" {
			return s
		}
	case ScheduleCalendar:
		if len(p.Job.Schedule.Calendars) > 0 {
			return strings.Join(p.Job.Schedule.Calendars, "; ")
		}
	}
	return string(p.Job.Schedule.Kind)
}

// readProposalsStrictlyReadOnly opens proposals.json with O_RDONLY|O_NOFOLLOW
// (via openConfigFileReadOnlyWithLimit) without creating directories, files,
// or lock files (IN-5), honoring ctx cancellation and per-entry quarantine.
func readProposalsStrictlyReadOnly(ctx context.Context, path string) ([]Proposal, []string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
	}
	f, _, err := openConfigFileReadOnlyWithLimit(path, maxProposalsFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, os.ErrNotExist
		}
		return nil, nil, fmt.Errorf("open proposals store: %w", err)
	}
	defer f.Close()

	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxProposalsFileBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read proposals store: %w", err)
	}
	if len(data) > maxProposalsFileBytes {
		return nil, nil, fmt.Errorf("proposals store exceeds %d-byte limit", maxProposalsFileBytes)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil, errors.New("proposals store is empty or corrupt")
	}
	valid, warns, _, err := decodeProposalsStoreBytes(ctx, data, nil, true)
	if err != nil {
		return nil, nil, err
	}
	return valid, warns, nil
}

// sanitizeAndValidateDumpProposalsSummary defensively validates and sanitizes a
// decoded remote DumpProposalsSummary at the workstation consumer boundary (IN-4, IN-8).
func sanitizeAndValidateDumpProposalsSummary(s *DumpProposalsSummary) error {
	if s == nil {
		return nil
	}
	switch s.State {
	case ProposalsSummaryOK, ProposalsSummaryError, ProposalsSummaryUnknown:
	default:
		return fmt.Errorf("invalid proposals summary state %q", SanitizeText(string(s.State)))
	}
	if s.PendingCount < 0 || s.TotalCount < 0 {
		return errors.New("proposals summary counts must be non-negative")
	}
	if len(s.Items) > MaxDumpProposalSummaries {
		return fmt.Errorf("proposals summary exceeds %d-item cap", MaxDumpProposalSummaries)
	}
	s.Error = truncateUTF8Bytes(SanitizeText(s.Error), maxDumpProposalErrBytes)
	for i := range s.Items {
		item := &s.Items[i]
		item.ID = truncateUTF8Bytes(SanitizeText(strings.TrimSpace(item.ID)), maxDumpProposalIDBytes)
		if err := validateProposalID(item.ID); err != nil {
			return fmt.Errorf("invalid remote proposal item[%d] id: %w", i, err)
		}
		if err := ValidateExportTarget(item.Target); err != nil {
			return fmt.Errorf("invalid remote proposal item[%d] target: %w", i, err)
		}
		switch item.Drift {
		case DriftNone, DriftClean, DriftDrifted, DriftMissing, DriftUnknown:
		default:
			return fmt.Errorf("invalid remote proposal item[%d] drift %q", i, SanitizeText(string(item.Drift)))
		}
		item.Title = truncateUTF8Bytes(SanitizeText(item.Title), maxDumpProposalTitleBytes)
		item.Schedule = truncateUTF8Bytes(SanitizeText(item.Schedule), maxDumpProposalSchedBytes)
		item.UIStatus = truncateUTF8Bytes(SanitizeText(item.UIStatus), maxDumpProposalStateBytes)
	}
	return nil
}

// CloneDumpProposalsSummary returns a deep copy of s (or nil if s is nil).
func CloneDumpProposalsSummary(s *DumpProposalsSummary) *DumpProposalsSummary {
	if s == nil {
		return nil
	}
	cp := *s
	if len(s.Items) > 0 {
		cp.Items = make([]DumpProposalItem, len(s.Items))
		copy(cp.Items, s.Items)
	}
	return &cp
}
