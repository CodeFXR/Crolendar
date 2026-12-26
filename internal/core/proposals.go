package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	currentProposalsSchemaVersion = 1
	maxProposalsFileBytes         = 4 * 1024 * 1024 // 4 MiB hard cap (EB-18)
	// MaxPendingProposalsTotal caps total pending proposals in the inbox (EB-14).
	MaxPendingProposalsTotal = 200
	// MaxPendingProposalsPerProposer caps pending proposals per proposer identity (EB-14).
	MaxPendingProposalsPerProposer = 50
	// MaxTotalProposals caps total stored proposals across all states (EB-14).
	MaxTotalProposals       = 1000
	maxProposalReasonBytes  = 512
	maxProposalCommandBytes = 4096
	maxProposalActorBytes   = 128
	maxProposalIDLen        = 48
	maxProposalHistoryItems = 64
)

// ProposalState represents the canonical lifecycle state of a job proposal (P-2).
type ProposalState string

const (
	ProposalPending      ProposalState = "pending"       // UI: "waiting on you"
	ProposalApproved     ProposalState = "approved"      // transient before export; UI: "working"
	ProposalExported     ProposalState = "exported"      // UI: "done"
	ProposalRejected     ProposalState = "rejected"      // UI: "rejected"
	ProposalExportFailed ProposalState = "export_failed" // UI: "failed"
	ProposalWithdrawn    ProposalState = "withdrawn"     // UI: "withdrawn"
)

// ValidateProposalState rejects any unrecognized lifecycle state.
func ValidateProposalState(state ProposalState) error {
	switch state {
	case ProposalPending, ProposalApproved, ProposalExported, ProposalRejected, ProposalExportFailed, ProposalWithdrawn:
		return nil
	default:
		return fmt.Errorf("invalid proposal state %q", SanitizeText(string(state)))
	}
}

// UIStatusLabel maps a ProposalState (and optional DriftState) to the canonical
// user-facing vocabulary shared across TUI, CLI, and MCP read-back (P-2).
func UIStatusLabel(state ProposalState, drift DriftState) string {
	if state == ProposalExported {
		switch drift {
		case DriftDrifted:
			return "drifted"
		case DriftMissing:
			return "missing"
		case DriftUnknown:
			return "unknown"
		}
	}
	switch state {
	case ProposalPending:
		return "waiting on you"
	case ProposalApproved:
		return "working"
	case ProposalExported:
		return "done"
	case ProposalRejected:
		return "rejected"
	case ProposalExportFailed:
		return "failed"
	case ProposalWithdrawn:
		return "withdrawn"
	default:
		return string(state)
	}
}

// ExportTargetKind enumerates the strictly fenced export targets (EB-13).
type ExportTargetKind string

const (
	ExportTargetSystemd ExportTargetKind = "systemd"  // user scope only (~/.config/systemd/user)
	ExportTargetCrontab ExportTargetKind = "crontab"  // user's own crontab only
	ExportTargetK8sYAML ExportTargetKind = "k8s_yaml" // file export only (never cluster API)
)

// ValidateExportTarget rejects any target outside the Step 7 scope fence (EB-13).
func ValidateExportTarget(t ExportTargetKind) error {
	switch t {
	case ExportTargetSystemd, ExportTargetCrontab, ExportTargetK8sYAML:
		return nil
	default:
		return fmt.Errorf("unsupported export target %q (allowed: systemd, crontab, k8s_yaml; EB-13)", SanitizeText(string(t)))
	}
}

// DriftState describes on-disk verification of an exported artifact (EB-9).
type DriftState string

const (
	DriftNone    DriftState = ""
	DriftClean   DriftState = "clean"
	DriftDrifted DriftState = "drifted"
	DriftMissing DriftState = "missing"
	DriftUnknown DriftState = "unknown"
)

// HumanApprover is an in-process type guard separating operator-client calls
// ("tui", "cli", or "inbox") from internal/mcp (EB-1). By itself NewHumanApprover
// only validates its clientKind string; the actual MCP zero-approval boundary is
// enforced jointly by call-site discipline and static AST/import boundary tests
// guaranteeing internal/mcp never references HumanApprover or store mutators,
// paired with the CLI interactive TTY confirmation friction guard.
type HumanApprover struct {
	actor                  string
	client                 string
	channel                string
	approverKeyFingerprint string
	approvalExpiresAt      string
	sealed                 bool
}

// NewHumanApprover constructs a HumanApprover capability for operator clients
// ("tui", "cli", or "inbox"/"crolendar-inbox") only; MCP or arbitrary names are
// rejected (EB-1, M-1).
func NewHumanApprover(clientKind string) (HumanApprover, error) {
	switch strings.ToLower(strings.TrimSpace(clientKind)) {
	case "tui":
		return HumanApprover{actor: "user:tui", client: "tui", channel: AuditChannelTUI, sealed: true}, nil
	case "cli":
		return HumanApprover{actor: "user:cli", client: "cli", channel: AuditChannelCLI, sealed: true}, nil
	case "inbox", "crolendar-inbox":
		return HumanApprover{actor: "user:inbox", client: "inbox", channel: AuditChannelInbox, sealed: true}, nil
	default:
		return HumanApprover{}, fmt.Errorf("approval requires an operator client (tui, cli, or inbox), got %q (EB-1)", SanitizeText(clientKind))
	}
}

func newSignedApprover(keyFingerprint, expiresAt string) (HumanApprover, error) {
	if !IsValidKeyFingerprint(keyFingerprint) {
		return HumanApprover{}, errors.New("invalid signed approver key fingerprint")
	}
	if _, err := parseStrictUTCApprovalTime(expiresAt); err != nil {
		return HumanApprover{}, errors.New("invalid signed approver expiry timestamp")
	}
	shortFP := strings.TrimPrefix(keyFingerprint, keyFingerprintPrefix)
	if len(shortFP) > 12 {
		shortFP = shortFP[:12]
	}
	return HumanApprover{
		actor:                  "signed:ed25519:" + shortFP,
		client:                 "inbox",
		channel:                AuditChannelInbox,
		approverKeyFingerprint: keyFingerprint,
		approvalExpiresAt:      expiresAt,
		sealed:                 true,
	}, nil
}

// Actor returns the canonical audit actor label for this approver.
func (h HumanApprover) Actor() string { return h.actor }

// Channel returns the verified Wave 0 audit channel for this approver (M-1).
func (h HumanApprover) Channel() string { return h.channel }

func (h HumanApprover) valid() error {
	if !h.sealed || (h.client != "tui" && h.client != "cli" && h.client != "inbox") {
		return errors.New("operation requires a valid HumanApprover capability (EB-1)")
	}
	return nil
}

// ProposalAuditEvent is an append-only audit entry attached to a Proposal (EB-17).
// It records hashes, actors, timestamps, and sanitized status details — NEVER command text.
type ProposalAuditEvent struct {
	Timestamp    time.Time `json:"timestamp"`
	Action       string    `json:"action"`
	Actor        string    `json:"actor"`
	ContentHash  string    `json:"content_hash,omitempty"`
	ArtifactHash string    `json:"artifact_hash,omitempty"`
	Detail       string    `json:"detail,omitempty"`
}

// ExportRecord records the materialized native scheduler artifact for an exported
// or partially-exported proposal (EB-7, EB-9).
type ExportRecord struct {
	Target       ExportTargetKind `json:"target"`
	ArtifactIDs  []string         `json:"artifact_ids,omitempty"`
	WrittenPaths []string         `json:"written_paths,omitempty"`
	ArtifactHash string           `json:"artifact_hash,omitempty"`
	ExportedAt   time.Time        `json:"exported_at,omitempty"`
	FailedStep   string           `json:"failed_step,omitempty"`
	FailureError string           `json:"failure_error,omitempty"`
}

// Proposal is the single-file record representing a scheduled job proposal and
// its complete lifecycle + append-only audit trail in proposals.json.
type Proposal struct {
	ID            string               `json:"id"`
	Job           JobSpec              `json:"job"`
	Command       string               `json:"command"`
	Target        ExportTargetKind     `json:"target"`
	K8sNamespace  string               `json:"k8s_namespace,omitempty"`
	K8sImage      string               `json:"k8s_image,omitempty"`
	K8sOutputPath string               `json:"k8s_output_path,omitempty"`
	Proposer      string               `json:"proposer"`
	Reason        string               `json:"reason,omitempty"`
	CreatedAt     time.Time            `json:"created_at"`
	State         ProposalState        `json:"state"`
	ContentHash   string               `json:"content_hash"`
	ApprovedHash  string               `json:"approved_hash,omitempty"`
	ApprovedBy    string               `json:"approved_by,omitempty"`
	ApprovedAt    *time.Time           `json:"approved_at,omitempty"`
	Export        *ExportRecord        `json:"export,omitempty"`
	History       []ProposalAuditEvent `json:"history"`
}

// ProposeInput holds validated fields for creating a new pending proposal.
type ProposeInput struct {
	Title         string
	Command       string
	ScheduleKind  ScheduleKind // ScheduleCron (default) or ScheduleCalendar or ScheduleOnce
	ScheduleExpr  string       // cron expression or systemd OnCalendar expression
	Calendars     []string     // optional multiple OnCalendar expressions
	Instants      []time.Time  // optional one-shot instants
	TimeZone      string
	Target        ExportTargetKind
	K8sNamespace  string
	K8sImage      string
	K8sOutputPath string
	Proposer      string // e.g. "user" or "mcp:<client>/<version>"
	Channel       string // optional verified transport channel (cli, tui, inbox, mcp; M-1)
	Reason        string
}

// ExportOptions configures optional paths, runners, and explicit drift overrides
// when exporting or removing an exported proposal.
type ExportOptions struct {
	SystemdUnitDir string              // optional override for user unit dir (must stay user-scoped)
	SystemdRunner  SystemdExportRunner // optional test seam for systemctl --user
	CrontabIO      CrontabExportIO     // optional test seam for crontab -l / crontab <file>
	K8sOutputPath  string              // user-confirmed file path for k8s_yaml export
	ForceDrift     bool                // explicit user confirmation to overwrite/remove drifted artifact (EB-9)
	NonceStorePath string              // optional override path for subject-host signed approval nonce ledger
}

// ProposalPreview holds the exact operator review payload displayed before confirming approval.
type ProposalPreview struct {
	Proposal      Proposal
	HumanSchedule string
	NextRuns      []time.Time
	FirstInPast   bool
	ArtifactTitle string
	ArtifactText  string
	ArtifactHash  string
	Drift         DriftState
	DriftDetail   string
}

type proposalsFileEnvelope struct {
	SchemaVersion int        `json:"schema_version"`
	Proposals     []Proposal `json:"proposals"`
}

type proposalsRawEnvelope struct {
	SchemaVersion int               `json:"schema_version"`
	Proposals     []json.RawMessage `json:"proposals"`
}

// ResolveProposalsPath resolves $XDG_CONFIG_HOME/crolendar/proposals.json (or override)
// under the exact ConfigStore path validation discipline (EB-18).
func ResolveProposalsPath(override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return validateConfigPath(override)
	}
	cfgPath, err := ResolveConfigPath("")
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(cfgPath), "proposals.json"), nil
}

// rejectControlOrNewline rejects NUL, CR, LF, ESC, ASCII C0/DEL, C1 controls,
// BiDi overrides/isolates, and blocked invisible format runes in prose fields
// (Title, Reason, Proposer, ApprovedBy, History), preserving ZWNJ (\u200C) and
// ZWJ (\u200D) consistently with TUI IsBlockedControlRune for joined scripts.
func rejectControlOrNewline(field, s string) error {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || IsBlockedControlRune(r) {
			return fmt.Errorf("%s contains forbidden control, bidi, or invisible format character (EB-3/EB-4)", field)
		}
	}
	return nil
}

// rejectCommandControlOrSpoof additionally rejects ZWNJ (\u200C) and ZWJ (\u200D)
// in executable commands, schedule expressions, and file paths so invisible
// joiners cannot visually spoof exported artifacts (M4, EB-3/EB-4).
func rejectCommandControlOrSpoof(field, s string) error {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || IsBlockedControlRune(r) || r == '\u200C' || r == '\u200D' {
			return fmt.Errorf("%s contains forbidden control, bidi, or invisible format character (EB-3/EB-4)", field)
		}
	}
	return nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func exportRefTime(p Proposal) time.Time {
	if p.Export != nil && !p.Export.ExportedAt.IsZero() {
		return p.Export.ExportedAt
	}
	if !p.CreatedAt.IsZero() {
		return p.CreatedAt
	}
	return time.Now().UTC()
}

// verifyProposalApprovedIntegrity re-computes the canonical content hash (which
// binds Proposal.ID, JobSpec, Command, Target, and K8s metadata) and verifies
// it against ApprovedHash and ContentHash so tampered store entries cannot
// redirect drift checks, re-exports, or artifact removals (M2, EB-2).
func verifyProposalApprovedIntegrity(p Proposal) error {
	computed, err := ComputeProposalContentHash(p)
	if err != nil {
		return err
	}
	if p.ApprovedHash == "" || !isValidSHA256Hex(p.ApprovedHash) {
		return fmt.Errorf("proposal %s lacks a valid approved content hash (EB-2)", p.ID)
	}
	if computed != p.ApprovedHash {
		return fmt.Errorf("proposal %s content/ID hash does not match approved hash; refusing operation (EB-2)", p.ID)
	}
	if p.ContentHash != "" && computed != p.ContentHash {
		return fmt.Errorf("proposal %s stored content_hash does not match computed hash (EB-2)", p.ID)
	}
	return nil
}

func validateStoredProposal(p Proposal) error {
	if err := validateProposalID(p.ID); err != nil {
		return fmt.Errorf("corrupt proposal id in store: %w", err)
	}
	if p.Job.ID != p.ID {
		return fmt.Errorf("proposal %s has mismatched job.id %q", p.ID, SanitizeText(p.Job.ID))
	}
	if err := ValidateProposalState(p.State); err != nil {
		return fmt.Errorf("proposal %s: %w", p.ID, err)
	}
	if err := ValidateExportTarget(p.Target); err != nil {
		return fmt.Errorf("proposal %s: %w", p.ID, err)
	}
	if p.ContentHash != "" && !isValidSHA256Hex(p.ContentHash) {
		return fmt.Errorf("proposal %s has invalid content_hash format", p.ID)
	}
	if p.ApprovedHash != "" && !isValidSHA256Hex(p.ApprovedHash) {
		return fmt.Errorf("proposal %s has invalid approved_hash format", p.ID)
	}
	if (p.State == ProposalApproved || p.State == ProposalExported) && p.ApprovedHash == "" {
		return fmt.Errorf("proposal %s in state %q is missing approved_hash", p.ID, p.State)
	}
	if len(p.ApprovedBy) > maxProposalActorBytes {
		return fmt.Errorf("proposal %s approved_by exceeds %d-byte limit", p.ID, maxProposalActorBytes)
	}
	if p.ApprovedBy != "" {
		if err := rejectControlOrNewline("proposal approved_by", p.ApprovedBy); err != nil {
			return fmt.Errorf("proposal %s: %w", p.ID, err)
		}
	}
	if len(p.Job.Title) > maxJobSpecTitleBytes {
		return fmt.Errorf("proposal %s title exceeds %d-byte limit", p.ID, maxJobSpecTitleBytes)
	}
	if err := rejectControlOrNewline("proposal title", p.Job.Title); err != nil {
		return fmt.Errorf("proposal %s: %w", p.ID, err)
	}
	// Cap auxiliary JobSpec metadata fields so no single stored string can
	// inflate unchecked up to the 4 MiB file limit (M2).
	if len(p.Job.Source) > maxJobKeyBytes || len(p.Job.Owner) > maxJobSpecOwnerBytes ||
		len(p.Job.Namespace) > maxJobSpecOwnerBytes || len(p.Job.ScheduleLabel) > maxJobSpecScheduleLabelBytes ||
		len(p.Job.RawSourceRef) > maxJobSpecRawSourceRefBytes || len(p.Job.TargetUnit) > 255 ||
		len(p.Job.Color) > maxJobSpecColorBytes || len(p.Job.ConcurrencyPolicy) > 32 {
		return fmt.Errorf("proposal %s auxiliary job metadata exceeds field bounds", p.ID)
	}
	if len(p.Job.RawSchedule) > maxJobSpecRawScheduleBytes {
		return fmt.Errorf("proposal %s raw_schedule exceeds %d-byte limit", p.ID, maxJobSpecRawScheduleBytes)
	}
	if p.Job.RawSchedule != "" {
		if err := rejectCommandControlOrSpoof("proposal raw_schedule", p.Job.RawSchedule); err != nil {
			return fmt.Errorf("proposal %s: %w", p.ID, err)
		}
	}
	if len(p.Job.TimeZone) > 128 {
		return fmt.Errorf("proposal %s timezone exceeds 128-byte limit", p.ID)
	}
	if p.Job.TimeZone != "" {
		if err := rejectCommandControlOrSpoof("proposal timezone", p.Job.TimeZone); err != nil {
			return fmt.Errorf("proposal %s: %w", p.ID, err)
		}
		if _, err := validateExportTimeZone(p.Job.TimeZone); err != nil {
			return fmt.Errorf("proposal %s: %w", p.ID, err)
		}
	}
	if len(p.Job.Schedule.TimeZone) > 128 {
		return fmt.Errorf("proposal %s schedule timezone exceeds 128-byte limit", p.ID)
	}
	if p.Job.Schedule.TimeZone != "" {
		if err := rejectCommandControlOrSpoof("proposal schedule timezone", p.Job.Schedule.TimeZone); err != nil {
			return fmt.Errorf("proposal %s: %w", p.ID, err)
		}
		if _, err := validateExportTimeZone(p.Job.Schedule.TimeZone); err != nil {
			return fmt.Errorf("proposal %s: %w", p.ID, err)
		}
	}
	switch p.Job.Schedule.Kind {
	case ScheduleCron, ScheduleCalendar, ScheduleOnce, ScheduleNone:
	default:
		return fmt.Errorf("proposal %s has unsupported schedule kind %q", p.ID, SanitizeText(string(p.Job.Schedule.Kind)))
	}
	if len(p.Job.Schedule.CronExpr) > 512 {
		return fmt.Errorf("proposal %s cron_expr exceeds 512-byte limit", p.ID)
	}
	if p.Job.Schedule.CronExpr != "" {
		if err := rejectCommandControlOrSpoof("proposal cron_expr", p.Job.Schedule.CronExpr); err != nil {
			return fmt.Errorf("proposal %s: %w", p.ID, err)
		}
	}
	if len(p.Job.Schedule.Calendars) > 64 {
		return fmt.Errorf("proposal %s calendars exceeds 64-entry limit", p.ID)
	}
	for _, cal := range p.Job.Schedule.Calendars {
		if len(cal) > 512 {
			return fmt.Errorf("proposal %s calendar expression exceeds 512-byte limit", p.ID)
		}
		if err := rejectCommandControlOrSpoof("proposal calendar expression", cal); err != nil {
			return fmt.Errorf("proposal %s: %w", p.ID, err)
		}
		rule, warn, err := parseSystemdCalendarRule(strings.TrimSpace(cal))
		if err != nil {
			return fmt.Errorf("proposal %s has invalid calendar expression %q: %w", p.ID, SanitizeText(cal), err)
		}
		if warn != "" {
			return fmt.Errorf("proposal %s calendar expression %q: %s", p.ID, SanitizeText(cal), SanitizeText(warn))
		}
		if effectiveJobTimeZone(p.Job) == "" && rule.hasExplicitLocal && rule.tzName == "" {
			return fmt.Errorf("proposal %s calendar expression uses literal \"Local\" timezone without a concrete IANA zone", p.ID)
		}
	}
	if len(p.Job.Schedule.Instants) > 64 {
		return fmt.Errorf("proposal %s instants exceeds 64-entry limit", p.ID)
	}
	if err := validateExportCommand(p.Command, p.Target); err != nil {
		return fmt.Errorf("proposal %s: %w", p.ID, err)
	}
	if len(p.Reason) > maxProposalReasonBytes {
		return fmt.Errorf("proposal %s reason exceeds %d-byte limit", p.ID, maxProposalReasonBytes)
	}
	if p.Reason != "" {
		if err := rejectControlOrNewline("proposal reason", p.Reason); err != nil {
			return fmt.Errorf("proposal %s: %w", p.ID, err)
		}
	}
	if len(p.Proposer) > maxProposalActorBytes {
		return fmt.Errorf("proposal %s proposer exceeds %d-byte limit", p.ID, maxProposalActorBytes)
	}
	if p.Proposer != "" {
		if err := rejectControlOrNewline("proposal proposer", p.Proposer); err != nil {
			return fmt.Errorf("proposal %s: %w", p.ID, err)
		}
	}
	if len(p.History) > maxProposalHistoryItems {
		return fmt.Errorf("proposal %s history exceeds %d-entry limit", p.ID, maxProposalHistoryItems)
	}
	for _, ev := range p.History {
		if len(ev.Action) > 64 {
			return fmt.Errorf("proposal %s history action exceeds 64-byte limit", p.ID)
		}
		if ev.Action != "" {
			if err := rejectControlOrNewline("proposal history action", ev.Action); err != nil {
				return fmt.Errorf("proposal %s: %w", p.ID, err)
			}
		}
		if len(ev.Actor) > maxProposalActorBytes {
			return fmt.Errorf("proposal %s history actor exceeds %d-byte limit", p.ID, maxProposalActorBytes)
		}
		if ev.Actor != "" {
			if err := rejectControlOrNewline("proposal history actor", ev.Actor); err != nil {
				return fmt.Errorf("proposal %s: %w", p.ID, err)
			}
		}
		if len(ev.Detail) > 512 {
			return fmt.Errorf("proposal %s history detail exceeds 512-byte limit", p.ID)
		}
		if ev.Detail != "" {
			if err := rejectControlOrNewline("proposal history detail", ev.Detail); err != nil {
				return fmt.Errorf("proposal %s: %w", p.ID, err)
			}
		}
		if ev.ContentHash != "" && !isValidSHA256Hex(ev.ContentHash) {
			return fmt.Errorf("proposal %s history has invalid content_hash format", p.ID)
		}
		if ev.ArtifactHash != "" && !isValidSHA256Hex(ev.ArtifactHash) {
			return fmt.Errorf("proposal %s history has invalid artifact_hash format", p.ID)
		}
	}
	if p.Target == ExportTargetK8sYAML {
		if ns := strings.TrimSpace(p.K8sNamespace); ns != "" {
			if err := validateK8sDNS1123Label("k8s_namespace", ns); err != nil {
				return fmt.Errorf("proposal %s: %w", p.ID, err)
			}
		}
		if img := strings.TrimSpace(p.K8sImage); img != "" {
			if err := validateK8sImage(img); err != nil {
				return fmt.Errorf("proposal %s: %w", p.ID, err)
			}
		}
		if out := strings.TrimSpace(p.K8sOutputPath); out != "" {
			if err := rejectCommandControlOrSpoof("k8s_output_path", out); err != nil {
				return fmt.Errorf("proposal %s: %w", p.ID, err)
			}
			if _, err := normalizeK8sOutputPath(out); err != nil {
				return fmt.Errorf("proposal %s: %w", p.ID, err)
			}
		}
	}
	if p.State == ProposalExported && p.Export == nil {
		return fmt.Errorf("proposal %s is exported but missing export record", p.ID)
	}
	if p.Export != nil {
		if p.Export.Target != "" && p.Export.Target != p.Target {
			return fmt.Errorf("proposal %s export target %q does not match proposal target %q", p.ID, SanitizeText(string(p.Export.Target)), p.Target)
		}
		if p.Export.ArtifactHash != "" && !isValidSHA256Hex(p.Export.ArtifactHash) {
			return fmt.Errorf("proposal %s export has invalid artifact_hash format", p.ID)
		}
		if p.State == ProposalExported && p.Export.ArtifactHash == "" {
			return fmt.Errorf("proposal %s exported record is missing artifact_hash", p.ID)
		}
		if len(p.Export.FailedStep) > 64 {
			return fmt.Errorf("proposal %s export failed_step exceeds 64-byte limit", p.ID)
		}
		if p.Export.FailedStep != "" {
			if err := rejectCommandControlOrSpoof("export failed_step", p.Export.FailedStep); err != nil {
				return fmt.Errorf("proposal %s: %w", p.ID, err)
			}
		}
		if len(p.Export.FailureError) > 512 {
			return fmt.Errorf("proposal %s export failure_error exceeds 512-byte limit", p.ID)
		}
		if p.Export.FailureError != "" {
			if err := rejectControlOrNewline("export failure_error", p.Export.FailureError); err != nil {
				return fmt.Errorf("proposal %s: %w", p.ID, err)
			}
		}
		if len(p.Export.WrittenPaths) > 8 || len(p.Export.ArtifactIDs) > 8 {
			return fmt.Errorf("proposal %s export record exceeds artifact bounds", p.ID)
		}
		for _, aid := range p.Export.ArtifactIDs {
			if len(aid) > 512 {
				return fmt.Errorf("proposal %s export artifact_id exceeds 512-byte limit", p.ID)
			}
			if err := rejectCommandControlOrSpoof("export artifact_id", aid); err != nil {
				return fmt.Errorf("proposal %s: %w", p.ID, err)
			}
		}
		for _, wp := range p.Export.WrittenPaths {
			if strings.TrimSpace(wp) == "" || len(wp) > 1024 {
				return fmt.Errorf("proposal %s export written_path out of bounds", p.ID)
			}
			if err := rejectCommandControlOrSpoof("export written_path", wp); err != nil {
				return fmt.Errorf("proposal %s: %w", p.ID, err)
			}
			if _, err := validateConfigPath(wp); err != nil {
				return fmt.Errorf("proposal %s export written_path invalid: %w", p.ID, err)
			}
		}
		switch p.Target {
		case ExportTargetK8sYAML:
			if len(p.Export.WrittenPaths) > 1 {
				return fmt.Errorf("proposal %s k8s_yaml export has unexpected extra written_paths", p.ID)
			}
			if p.State == ProposalExported && len(p.Export.WrittenPaths) != 1 {
				return fmt.Errorf("proposal %s exported k8s_yaml record must include exactly 1 written_path", p.ID)
			}
			if len(p.Export.WrittenPaths) == 1 {
				if strings.TrimSpace(p.K8sOutputPath) == "" {
					return fmt.Errorf("proposal %s export has written_paths without k8s_output_path", p.ID)
				}
				expectedPath, err := normalizeK8sOutputPath(p.K8sOutputPath)
				if err != nil {
					return fmt.Errorf("proposal %s: %w", p.ID, err)
				}
				if p.Export.WrittenPaths[0] != expectedPath {
					return fmt.Errorf("proposal %s export written_paths does not match k8s_output_path", p.ID)
				}
			}
		case ExportTargetCrontab:
			if len(p.Export.WrittenPaths) > 0 {
				return fmt.Errorf("proposal %s crontab export must not record written_paths", p.ID)
			}
		case ExportTargetSystemd:
			if len(p.Export.WrittenPaths) > 2 {
				return fmt.Errorf("proposal %s systemd export exceeds 2 written_paths", p.ID)
			}
			if p.State == ProposalExported && len(p.Export.WrittenPaths) != 2 {
				return fmt.Errorf("proposal %s exported systemd record must include 2 written_paths", p.ID)
			}
			svcName, tmrName := systemdUnitNames(p.ID)
			seenUnits := make(map[string]struct{}, 2)
			for _, wp := range p.Export.WrittenPaths {
				base := filepath.Base(wp)
				if base != svcName && base != tmrName {
					return fmt.Errorf("proposal %s systemd export written_path %q does not match proposal unit names", p.ID, SanitizeText(base))
				}
				if _, dup := seenUnits[base]; dup {
					return fmt.Errorf("proposal %s systemd export contains duplicate written_path %q", p.ID, SanitizeText(base))
				}
				seenUnits[base] = struct{}{}
			}
		}
	}
	return nil
}

// ValidateProposalID validates a proposal identifier (1..64 lowercase
// alphanumeric/hyphen characters starting and ending with alphanumeric).
func ValidateProposalID(id string) error {
	return validateProposalID(id)
}

// OpenRegularFileReadOnly opens a regular file strictly read-only with
// O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC on Unix (refusing symlinks, FIFOs, and dirs).
func OpenRegularFileReadOnly(path string) (*os.File, error) {
	return openRegularFileReadOnly(path)
}

// RejectDuplicateJSONKeys scans a bounded JSON payload and rejects any object
// containing duplicate keys at any depth up to maxDepth.
func RejectDuplicateJSONKeys(data []byte, maxDepth int) error {
	return rejectDuplicateJSONKeys(data, maxDepth)
}

func validateProposalID(id string) error {
	if len(id) == 0 || len(id) > maxProposalIDLen {
		return fmt.Errorf("proposal id must be 1..%d characters", maxProposalIDLen)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
		if !ok {
			return fmt.Errorf("proposal id contains invalid character %q", c)
		}
		if (i == 0 || i == len(id)-1) && c == '-' {
			return errors.New("proposal id must start and end with lowercase alphanumeric")
		}
	}
	return nil
}

// validateExportCommand enforces EB-3, EB-4, and EB-14 on the command string
// without echoing the command back in error messages (EB-17).
func validateExportCommand(cmd string, target ExportTargetKind) error {
	if strings.TrimSpace(cmd) == "" {
		return errors.New("job command must not be empty")
	}
	if len(cmd) > maxProposalCommandBytes {
		return fmt.Errorf("job command exceeds %d-byte limit (EB-14)", maxProposalCommandBytes)
	}
	if err := rejectCommandControlOrSpoof("job command", cmd); err != nil {
		return err
	}
	// EB-4: Unforgeable crontab block markers — reject any marker substring regardless of spacing.
	if target == ExportTargetCrontab {
		low := strings.ToLower(cmd)
		if strings.Contains(low, ">>> crolendar:") || strings.Contains(low, "<<< crolendar:") {
			return errors.New("job command contains reserved Crolendar crontab block marker text (EB-4)")
		}
	}
	return nil
}

const (
	ProposerTrustSelfAsserted = "self-asserted, not authenticated"
	ProposerTrustLocalOSUser  = "local OS user"

	maxMCPClientNameBytes    = 48
	maxMCPClientVersionBytes = 24
)

var reservedMCPClientNames = map[string]struct{}{
	"user":            {},
	"cli":             {},
	"tui":             {},
	"inbox":           {},
	"local":           {},
	"human":           {},
	"operator":        {},
	"admin":           {},
	"root":            {},
	"system":          {},
	"crolendar":       {},
	"crolendar-cli":   {},
	"crolendar-tui":   {},
	"crolendar-inbox": {},
	"crolendar-core":  {},
	"approved":        {},
	"verified":        {},
	"authenticated":   {},
	"trusted":         {},
}

var mcpClientSecretKeywords = map[string]struct{}{
	"token":         {},
	"secret":        {},
	"password":      {},
	"passwd":        {},
	"apikey":        {},
	"api_key":       {},
	"api-key":       {},
	"bearer":        {},
	"credential":    {},
	"credentials":   {},
	"private_key":   {},
	"private-key":   {},
	"authorization": {},
}

// ProposerIsSelfAsserted reports whether a proposal's proposer identity is
// self-asserted (e.g. MCP clientInfo) rather than a local CLI/TUI "user" action.
func ProposerIsSelfAsserted(proposer string) bool {
	return strings.TrimSpace(proposer) != "user"
}

// ProposerTrustLabel returns an honest trust-level label for display and MCP output.
func ProposerTrustLabel(proposer string) string {
	if ProposerIsSelfAsserted(proposer) {
		return ProposerTrustSelfAsserted
	}
	return ProposerTrustLocalOSUser
}

// FormatProposerDisplay formats a proposer identity for operator review without
// mutating stored Proposal.Proposer values (preserving hash binding on existing
// proposals). Self-asserted/MCP proposers carry "(self-asserted, not authenticated)".
func FormatProposerDisplay(proposer string) string {
	clean := strings.TrimSpace(SanitizeText(proposer))
	if clean == "" {
		return "unknown (" + ProposerTrustSelfAsserted + ")"
	}
	if ProposerIsSelfAsserted(clean) {
		return clean + " (" + ProposerTrustSelfAsserted + ")"
	}
	return clean
}

func mcpClientFieldLooksSecret(raw string) bool {
	if raw == "" {
		return false
	}
	if looksLikeSecretValue(raw) {
		return true
	}
	fields := strings.Fields(raw)
	for _, tok := range fields {
		if strings.Contains(tok, "=") {
			return true
		}
		if looksLikeSecretToken(tok) {
			return true
		}
		if len(fields) > 1 {
			lower := strings.ToLower(strings.Trim(tok, ":;,()[]{}<>\"'"))
			if _, ok := mcpClientSecretKeywords[lower]; ok {
				return true
			}
		}
		if lhs, rhs, hasColon := strings.Cut(tok, ":"); hasColon && rhs != "" {
			if _, ok := mcpClientSecretKeywords[strings.ToLower(lhs)]; ok {
				return true
			}
		}
	}
	return false
}

func sanitizeMCPClientComponent(raw string, maxBytes int) string {
	clean := strings.TrimSpace(SanitizeText(raw))
	if clean == "" {
		return ""
	}
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		isSafe := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-'
		if isSafe {
			b.WriteByte(c)
			prevDash = (c == '-')
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > maxBytes {
		out = strings.TrimRight(out[:maxBytes], "-")
	}
	return out
}

func isReservedMCPClientName(rawTrimmed, cleaned string) bool {
	candidates := []string{
		strings.ToLower(rawTrimmed),
		strings.ToLower(cleaned),
	}
	for _, base := range []string{strings.ToLower(rawTrimmed), strings.ToLower(cleaned)} {
		for _, pfx := range []string{"mcp:", "mcp-", "user:", "user-", "cli:", "tui:", "inbox:", "system:"} {
			if strings.HasPrefix(base, pfx) {
				candidates = append(candidates, strings.TrimSpace(strings.TrimPrefix(base, pfx)))
			}
		}
	}
	for _, cand := range candidates {
		if _, reserved := reservedMCPClientNames[cand]; reserved {
			return true
		}
	}
	return false
}

// SanitizeMCPProposerIdentity builds a bounded, separator-safe, secret-scrubbed
// MCP proposer label ("mcp:<name>" or "mcp:<name>/<version>") from the
// unauthenticated MCP initialize clientInfo handshake.
//   - Neutralizes '/', ':', whitespace, and control/spoof characters inside name/version.
//   - Distinguishes reserved/impersonation names (e.g. "user", "mcp:user", "root")
//     with a "claimed-" prefix so they never appear as trusted/local identities.
//   - Redacts 5-shape secret canaries (prefix, embedded, space-separated, key=value,
//     and sibling version field) before storage or audit logging.
func SanitizeMCPProposerIdentity(rawName, rawVersion string) string {
	if mcpClientFieldLooksSecret(rawName) {
		return "mcp:redacted-client"
	}
	rawTrimmed := strings.TrimSpace(SanitizeText(rawName))
	name := sanitizeMCPClientComponent(rawName, maxMCPClientNameBytes)
	if name == "" {
		return "mcp:unknown-client"
	}
	if isReservedMCPClientName(rawTrimmed, name) {
		name = "claimed-" + name
		if len(name) > maxMCPClientNameBytes {
			name = strings.TrimRight(name[:maxMCPClientNameBytes], "-")
		}
	}
	if mcpClientFieldLooksSecret(rawVersion) {
		return "mcp:" + name
	}
	ver := sanitizeMCPClientComponent(rawVersion, maxMCPClientVersionBytes)
	if ver != "" {
		return "mcp:" + name + "/" + ver
	}
	return "mcp:" + name
}

func generateProposalID() (string, error) {
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate proposal id: %w", err)
	}
	return "p-" + hex.EncodeToString(raw[:]), nil
}

// ComputeProposalContentHash returns the canonical SHA-256 hex digest binding
// the JobSpec, command, target kind, and K8s manifest metadata (EB-2).
func ComputeProposalContentHash(p Proposal) (string, error) {
	cleanJob := p.Job
	cleanJob.LastRun = nil
	cleanJob.RecentRuns = nil
	cleanJob.NextRun = nil
	cleanJob.HistoryNotCovered = false
	cleanJob.HistoryPruned = false
	cleanJob.LastScheduleTime = nil
	cleanJob.LastSuccessfulTime = nil

	payload := struct {
		ID            string           `json:"id"`
		Job           JobSpec          `json:"job"`
		Command       string           `json:"command"`
		Target        ExportTargetKind `json:"target"`
		K8sNamespace  string           `json:"k8s_namespace,omitempty"`
		K8sImage      string           `json:"k8s_image,omitempty"`
		K8sOutputPath string           `json:"k8s_output_path,omitempty"`
	}{
		ID:            p.ID,
		Job:           cleanJob,
		Command:       p.Command,
		Target:        p.Target,
		K8sNamespace:  strings.TrimSpace(p.K8sNamespace),
		K8sImage:      strings.TrimSpace(p.K8sImage),
		K8sOutputPath: strings.TrimSpace(p.K8sOutputPath),
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal canonical proposal content: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// ProposalStore manages the proposals.json system of record under ConfigStore
// security rules (held-dirFD O_NOFOLLOW, 0600 atomic write, corruption/quarantine
// pauses writes, and context-cancelable in-process + advisory file locking; EB-15, EB-18).
//
// Lock ordering (M-2 Branch A): ProposalStoreLock -> SecurityAuditLock.
// SecurityAuditLogger never acquires ProposalStoreLock, and neither lock is
// ever held across interactive user prompts.
type ProposalStore struct {
	path        string
	auditLogger *SecurityAuditLogger
	nowFn       func() time.Time
	muOnce      sync.Once
	muCh        chan struct{}

	auditWarnMu            sync.Mutex
	auditWarns             []string
	auditWarnsDropped      int
	lastQuarantineAuditKey string

	// Test-only hooks for deterministic M-2 Branch A verification.
	afterIntentHook func(action string, p *Proposal) error
	afterSaveHook   func(action string) error
}

const maxProposalAuditWarnings = 16

func (s *ProposalStore) recordAuditWarning(msg string) {
	if s == nil || strings.TrimSpace(msg) == "" {
		return
	}
	clean := TruncateUTF8Bytes(SanitizeText(msg), 512)
	s.auditWarnMu.Lock()
	if len(s.auditWarns) < maxProposalAuditWarnings {
		s.auditWarns = append(s.auditWarns, clean)
	} else {
		s.auditWarnsDropped++
	}
	s.auditWarnMu.Unlock()
}

// ConsumeAuditWarnings returns and clears all accumulated non-fatal security
// audit sink warnings recorded on this store (e.g. post-mutation completion
// write failures under M-2 Branch A or non-required emit failures under R-2)
// so CLI/TUI/MCP callers surface every failure without silent overwrite.
func (s *ProposalStore) ConsumeAuditWarnings() []string {
	if s == nil {
		return nil
	}
	s.auditWarnMu.Lock()
	warns := s.auditWarns
	dropped := s.auditWarnsDropped
	s.auditWarns = nil
	s.auditWarnsDropped = 0
	s.auditWarnMu.Unlock()
	if dropped > 0 {
		warns = append(warns, fmt.Sprintf("... (+%d additional security audit warning(s) omitted)", dropped))
	}
	return warns
}

// ConsumeAuditWarning returns and clears all accumulated security audit
// warnings joined into a single bounded summary string.
func (s *ProposalStore) ConsumeAuditWarning() string {
	return strings.Join(s.ConsumeAuditWarnings(), "; ")
}

func (s *ProposalStore) emitAuditNonRequired(in SecurityAuditInput) error {
	if s == nil {
		return nil
	}
	l := s.AuditLogger()
	if l == nil {
		return nil
	}
	err := l.Emit(in)
	if err != nil {
		sinkPath, _ := l.Path()
		s.recordAuditWarning(fmt.Sprintf("security audit write failed for %s (%s): %v", in.Event, sinkPath, err))
	}
	return err
}

// emitAuditBestEffort records a non-required audit event and preserves any
// persistence failure in the store's accumulated warning queue (R-2).
func (s *ProposalStore) emitAuditBestEffort(in SecurityAuditInput) {
	if err := s.emitAuditNonRequired(in); err != nil {
		return
	}
}

func (s *ProposalStore) emitQuarantineAuditDeduped(quarantined map[string]string, focusID string) error {
	if s == nil || len(quarantined) == 0 {
		return nil
	}
	ids := make([]string, 0, len(quarantined))
	for qid := range quarantined {
		ids = append(ids, qid)
	}
	sort.Strings(ids)
	var kb strings.Builder
	for _, qid := range ids {
		kb.WriteString(qid)
		kb.WriteByte('=')
		kb.WriteString(quarantined[qid])
		kb.WriteByte('\n')
	}
	key := kb.String()
	s.auditWarnMu.Lock()
	if s.lastQuarantineAuditKey == key {
		s.auditWarnMu.Unlock()
		return nil
	}
	s.auditWarnMu.Unlock()

	targetID := focusID
	if targetID == "" {
		targetID = ids[0]
	}
	err := s.emitAuditNonRequired(SecurityAuditInput{
		Event:      AuditEventProposalQuarantined,
		Outcome:    AuditOutcomeDenied,
		Channel:    AuditChannelSystem,
		TargetRef:  "proposal:" + targetID,
		ReasonCode: "entry_quarantined",
	})
	if err == nil {
		s.auditWarnMu.Lock()
		s.lastQuarantineAuditKey = key
		s.auditWarnMu.Unlock()
	}
	return err
}

func (s *ProposalStore) clearQuarantineAuditKey() {
	if s == nil {
		return
	}
	s.auditWarnMu.Lock()
	s.lastQuarantineAuditKey = ""
	s.auditWarnMu.Unlock()
}

func (s *ProposalStore) emitRequiredActionIntent(approver HumanApprover, action, propID, boundHash string, forceDrift bool) (SecurityAuditRecord, error) {
	l := s.AuditLogger()
	if l == nil {
		return SecurityAuditRecord{}, fmt.Errorf("refusing %s for proposal %s: security audit logger is unavailable", action, propID)
	}
	rec, err := l.EmitWithResult(SecurityAuditInput{
		Event:                  AuditEventProposalActionIntent,
		Outcome:                AuditOutcomeAttempted,
		Channel:                approver.Channel(),
		TargetRef:              "proposal:" + propID,
		ReasonCode:             action,
		ForceDrift:             forceDrift,
		ContentHashPrefix:      boundHash,
		ProposalHash:           boundHash,
		ApproverKeyFingerprint: approver.approverKeyFingerprint,
		ApprovalExpiresAt:      approver.approvalExpiresAt,
	})
	if err != nil {
		sinkPath, _ := l.Path()
		if sinkPath == "" {
			sinkPath = securityAuditFilename
		}
		return SecurityAuditRecord{}, fmt.Errorf("refusing %s for proposal %s: failed to record audit intent in %s (%v); fix audit log permissions (chmod 0600), clear stale lock or corrupt tail, or run 'crolendar audit verify'", action, propID, sinkPath, err)
	}
	return rec, nil
}

func (s *ProposalStore) emitRequiredActionCompletion(approver HumanApprover, event, outcome, propID, boundHash, reasonCode string, forceDrift bool, intent SecurityAuditRecord) {
	l := s.AuditLogger()
	if l == nil {
		return
	}
	if _, err := l.EmitWithResult(SecurityAuditInput{
		Event:                  event,
		Outcome:                outcome,
		Channel:                approver.Channel(),
		TargetRef:              "proposal:" + propID,
		ReasonCode:             reasonCode,
		ForceDrift:             forceDrift,
		ContentHashPrefix:      boundHash,
		ProposalHash:           boundHash,
		ApproverKeyFingerprint: approver.approverKeyFingerprint,
		ApprovalExpiresAt:      approver.approvalExpiresAt,
		IntentSeq:              intent.Seq,
		IntentHash:             intent.EntryHash,
	}); err != nil {
		sinkPath, _ := l.Path()
		if sinkPath == "" {
			sinkPath = securityAuditFilename
		}
		s.recordAuditWarning(fmt.Sprintf("security audit completion write failed for %s (%s) after intent seq=%d: %v (intent record stands in %s)", propID, event, intent.Seq, err, sinkPath))
	}
}

func resolveProposeAuditChannel(explicitChannel, proposer string) (string, string) {
	derivedCh, clientLbl := AuditChannelFromActor(proposer)
	if norm := normalizeAuditChannel(explicitChannel); norm != "" {
		if norm == AuditChannelMCP {
			return norm, clientLbl
		}
		return norm, ""
	}
	return derivedCh, clientLbl
}

// AuditLogger returns the Wave 0 security audit logger bound to this store.
func (s *ProposalStore) AuditLogger() *SecurityAuditLogger {
	if s == nil {
		return nil
	}
	if s.auditLogger == nil {
		return DefaultSecurityAuditLogger()
	}
	return s.auditLogger
}

// SetAuditLogger overrides the Wave 0 security audit logger for this store
// (nil restores DefaultSecurityAuditLogger).
func (s *ProposalStore) SetAuditLogger(l *SecurityAuditLogger) {
	if s == nil {
		return
	}
	if l == nil {
		s.auditLogger = DefaultSecurityAuditLogger()
		return
	}
	s.auditLogger = l
}

func (s *ProposalStore) initMu() {
	s.muOnce.Do(func() {
		s.muCh = make(chan struct{}, 1)
	})
}

func (s *ProposalStore) lockCtx(ctx context.Context) error {
	s.initMu()
	if ctx == nil {
		s.muCh <- struct{}{}
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case s.muCh <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *ProposalStore) unlock() {
	<-s.muCh
}

// NewProposalStore creates a ProposalStore bound to path (or default XDG path if empty).
func NewProposalStore(path string) (*ProposalStore, error) {
	resolved, err := ResolveProposalsPath(path)
	if err != nil {
		return nil, err
	}
	s := &ProposalStore{
		path:        resolved,
		auditLogger: DefaultSecurityAuditLogger(),
		nowFn:       time.Now,
	}
	s.initMu()
	return s, nil
}

// Path returns the resolved proposals.json file path.
func (s *ProposalStore) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

func (s *ProposalStore) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return time.Now().UTC()
}

// loadLocked reads and strictly validates proposals.json for mutating operations.
// Any structural corruption or quarantined invalid proposal pauses writes so
// proposals.json is never clobbered (EB-18).
func (s *ProposalStore) loadLocked() ([]Proposal, []string, error) {
	ps, warns, quarantinedIDs, err := s.loadLockedContext(context.Background(), false)
	_ = quarantinedIDs
	return ps, warns, err
}

// loadLockedContext reads proposals.json honoring ctx cancellation.
// Structural file/JSON/schema errors always fail closed. When allowQuarantine is
// true (read paths: ListContext/GetContext), individual invalid proposals are
// quarantined with loud sanitized warnings instead of bricking the entire store,
// while mutating paths (allowQuarantine == false) still refuse writes until
// quarantined entries are repaired so proposals.json is never clobbered (EB-18).
func (s *ProposalStore) loadLockedContext(ctx context.Context, allowQuarantine bool) ([]Proposal, []string, map[string]string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, err
		}
	}
	f, dirWarns, err := openConfigFileReadOnlyWithLimit(s.path, maxProposalsFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, dirWarns, nil, nil
		}
		return nil, dirWarns, nil, fmt.Errorf("open proposals store: %w", err)
	}
	defer f.Close()

	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, dirWarns, nil, err
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxProposalsFileBytes+1))
	if err != nil {
		return nil, dirWarns, nil, fmt.Errorf("read proposals store: %w", err)
	}
	if len(data) > maxProposalsFileBytes {
		return nil, dirWarns, nil, fmt.Errorf("proposals store exceeds %d-byte limit", maxProposalsFileBytes)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, dirWarns, nil, errors.New("proposals store is empty/corrupt; refusing writes (EB-18)")
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, dirWarns, nil, err
		}
	}
	ps, warns, quarantined, decErr := decodeProposalsStoreBytes(ctx, data, dirWarns, allowQuarantine)
	if decErr != nil && !allowQuarantine && strings.Contains(decErr.Error(), "quarantined") {
		if auditErr := s.emitAuditNonRequired(SecurityAuditInput{
			Event:      AuditEventProposalIntegrityDenied,
			Outcome:    AuditOutcomeDenied,
			Channel:    AuditChannelSystem,
			ReasonCode: "quarantine_active",
		}); auditErr != nil {
			warns = append(warns, fmt.Sprintf("security audit warning (proposal.integrity_denied): %s", FormatSafeError(auditErr)))
			decErr = fmt.Errorf("%w (security audit warning: %s)", decErr, FormatSafeError(auditErr))
		}
	}
	return ps, warns, quarantined, decErr
}

// rejectOuterEnvelopeDuplicateJSONKeys enforces case-insensitive key uniqueness
// on the top-level proposals.json envelope object without descending into
// individual elements of the "proposals" array, so duplicate JSON keys inside
// one poisoned proposal entry can be quarantined per entry instead of bricking
// the entire store read.
func rejectOuterEnvelopeDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("expected JSON object at top level")
	}
	seen := make(map[string]struct{}, 4)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return errors.New("expected string key in JSON object")
		}
		norm := strings.ToLower(key)
		if _, dup := seen[norm]; dup {
			return fmt.Errorf("duplicate JSON key %q", SanitizeText(key))
		}
		seen[norm] = struct{}{}
		if norm == "proposals" {
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return err
			}
			continue
		}
		if err := checkJSONValueUniqueKeys(dec, 1, maxDumpJSONDepth); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON token")
	}
	return nil
}

// decodeProposalsStoreBytes decodes proposals.json with strict outer-envelope
// validation and per-entry raw-JSON decoding so a single decode-poisoned entry
// (duplicate JSON keys, unknown field, type error, oversized JobSpec, legacy
// schema_version) or validation-poisoned entry quarantines individually on read
// paths while keeping mutating paths (allowQuarantine == false) strictly fail-closed.
func decodeProposalsStoreBytes(ctx context.Context, data []byte, dirWarns []string, allowQuarantine bool) ([]Proposal, []string, map[string]string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, dirWarns, nil, err
		}
	}
	if err := rejectOuterEnvelopeDuplicateJSONKeys(data); err != nil {
		return nil, dirWarns, nil, fmt.Errorf("parse proposals store: %w", err)
	}

	var env proposalsRawEnvelope
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, dirWarns, nil, fmt.Errorf("parse proposals store: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, dirWarns, nil, errors.New("proposals store contains trailing data")
	}
	if env.SchemaVersion != currentProposalsSchemaVersion {
		return nil, dirWarns, nil, fmt.Errorf("unsupported proposals store schema_version %d", env.SchemaVersion)
	}
	if len(env.Proposals) > MaxTotalProposals {
		return nil, dirWarns, nil, fmt.Errorf("proposals store exceeds %d proposal cap", MaxTotalProposals)
	}

	valid := make([]Proposal, 0, len(env.Proposals))
	warns := append([]string(nil), dirWarns...)
	quarantined := make(map[string]string)
	seenID := make(map[string]struct{}, len(env.Proposals))
	suppressed := 0

	for i, rawEntry := range env.Proposals {
		if i&63 == 0 && ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, warns, quarantined, err
			}
		}
		var p Proposal
		var entryErr error
		if dupErr := rejectDuplicateJSONKeys(rawEntry, maxDumpJSONDepth); dupErr != nil {
			entryErr = fmt.Errorf("decode proposal entry #%d: %w", i, dupErr)
		} else {
			entryDec := json.NewDecoder(bytes.NewReader(rawEntry))
			entryDec.DisallowUnknownFields()
			if err := entryDec.Decode(&p); err != nil {
				entryErr = fmt.Errorf("decode proposal entry #%d: %w", i, err)
			} else {
				var extra any
				if err := entryDec.Decode(&extra); err != io.EOF {
					entryErr = fmt.Errorf("proposal entry #%d contains trailing data", i)
				}
			}
		}
		if entryErr == nil {
			if err := validateStoredProposal(p); err != nil {
				entryErr = err
			} else if _, dup := seenID[p.ID]; dup {
				entryErr = fmt.Errorf("duplicate proposal id %q in store", p.ID)
			}
		}
		if entryErr != nil {
			if !allowQuarantine {
				return nil, warns, quarantined, entryErr
			}
			rawID := strings.TrimSpace(p.ID)
			if rawID == "" {
				var peek struct {
					ID string `json:"id"`
				}
				if json.Unmarshal(rawEntry, &peek) == nil {
					rawID = strings.TrimSpace(peek.ID)
				}
			}
			// Truncate rawID BEFORE SanitizeText so a multi-MB invalid ID never
			// allocates or emits an unbounded quarantine warning.
			key := TruncateUTF8Bytes(SanitizeText(TruncateUTF8Bytes(rawID, maxProposalIDLen*4)), maxProposalIDLen)
			if key == "" {
				key = fmt.Sprintf("#%d", i)
			}
			msg := TruncateUTF8Bytes(SanitizeText(TruncateUTF8Bytes(entryErr.Error(), 1024)), 240)
			if _, exists := quarantined[key]; exists {
				quarantined[fmt.Sprintf("%s#%d", key, i)] = msg
			} else {
				quarantined[key] = msg
			}
			if len(warns) < maxProviderWarnings-1 {
				warns = append(warns, fmt.Sprintf("proposals store: quarantined invalid proposal %s (%s)", key, msg))
			} else {
				suppressed++
			}
			continue
		}
		seenID[p.ID] = struct{}{}
		valid = append(valid, p)
	}
	if suppressed > 0 {
		warns = append(warns, fmt.Sprintf("proposals store: %d additional quarantined invalid proposal(s) suppressed", suppressed))
	}
	return valid, warns, quarantined, nil
}

func (s *ProposalStore) saveLocked(proposals []Proposal) error {
	env := proposalsFileEnvelope{
		SchemaVersion: currentProposalsSchemaVersion,
		Proposals:     proposals,
	}
	if env.Proposals == nil {
		env.Proposals = []Proposal{}
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return fmt.Errorf("encode proposals store: %w", err)
	}
	data = append(data, '\n')
	if len(data) > maxProposalsFileBytes {
		return fmt.Errorf("encoded proposals store exceeds %d-byte limit", maxProposalsFileBytes)
	}
	return writeConfigFileAtomic(s.path, data)
}

func (s *ProposalStore) withLock(fn func() error) error {
	return s.withLockContext(context.Background(), fn)
}

func (s *ProposalStore) withLockContext(ctx context.Context, fn func() error) error {
	if s == nil {
		return errors.New("proposal store is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.lockCtx(ctx); err != nil {
		return err
	}
	defer s.unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	unlockFile, err := acquireProposalsFileLockContext(ctx, s.path)
	if err != nil {
		return err
	}
	defer unlockFile()
	return fn()
}

func appendAudit(p *Proposal, ev ProposalAuditEvent) {
	ev.Actor = TruncateUTF8Bytes(SanitizeText(ev.Actor), maxProposalActorBytes)
	ev.Detail = TruncateUTF8Bytes(SanitizeText(ev.Detail), 256)
	p.History = append(p.History, ev)
	if len(p.History) > maxProposalHistoryItems {
		// Preserve the initial "proposed" entry plus the newest events.
		p.History = append([]ProposalAuditEvent{p.History[0]}, p.History[len(p.History)-(maxProposalHistoryItems-1):]...)
	}
}

func checkProposalCaps(ps []Proposal, proposer string) error {
	if len(ps) >= MaxTotalProposals {
		return fmt.Errorf("proposal store reached maximum capacity (%d proposals; EB-14)", MaxTotalProposals)
	}
	pendingTotal := 0
	pendingByProposer := 0
	for _, existing := range ps {
		if existing.State == ProposalPending {
			pendingTotal++
			if existing.Proposer == proposer {
				pendingByProposer++
			}
		}
	}
	if pendingTotal >= MaxPendingProposalsTotal {
		return fmt.Errorf("pending proposal inbox cap reached (%d total; EB-14)", MaxPendingProposalsTotal)
	}
	if pendingByProposer >= MaxPendingProposalsPerProposer {
		return fmt.Errorf("pending proposal cap reached for proposer %q (%d; EB-14)", proposer, MaxPendingProposalsPerProposer)
	}
	return nil
}

// List returns all proposals (sorted newest-first) and any non-fatal store warnings.
// Read-only: avoids creating directories or lock files when proposals.json does not exist (L2).
func (s *ProposalStore) List() ([]Proposal, []string, error) {
	return s.ListContext(context.Background())
}

// ListContext is like List but honors ctx cancellation across mutex wait and
// store load (P1) and quarantines individual invalid entries with warnings so
// one poisoned/legacy proposal never blinds reads of valid entries.
func (s *ProposalStore) ListContext(ctx context.Context) ([]Proposal, []string, error) {
	if s == nil {
		return nil, nil, errors.New("proposal store is nil")
	}
	if err := s.lockCtx(ctx); err != nil {
		return nil, nil, err
	}
	ps, warns, quarantined, err := s.loadLockedContext(ctx, true)
	s.unlock()
	if err != nil {
		return nil, warns, err
	}
	if len(quarantined) > 0 {
		if auditErr := s.emitQuarantineAuditDeduped(quarantined, ""); auditErr != nil {
			warns = append(warns, fmt.Sprintf("security audit warning (proposal.quarantined): %s", FormatSafeError(auditErr)))
		}
	} else {
		s.clearQuarantineAuditKey()
	}
	out := make([]Proposal, len(ps))
	copy(out, ps)
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, warns, nil
}

// Get returns a single proposal by ID without creating directories or lock files (L2).
func (s *ProposalStore) Get(id string) (Proposal, error) {
	return s.GetContext(context.Background(), id)
}

// GetContext is like Get but honors ctx cancellation across mutex wait and store load (P1).
func (s *ProposalStore) GetContext(ctx context.Context, id string) (Proposal, error) {
	if s == nil {
		return Proposal{}, errors.New("proposal store is nil")
	}
	if err := validateProposalID(id); err != nil {
		return Proposal{}, err
	}
	if err := s.lockCtx(ctx); err != nil {
		return Proposal{}, err
	}
	ps, _, quarantined, err := s.loadLockedContext(ctx, true)
	s.unlock()
	if err != nil {
		return Proposal{}, err
	}
	for _, p := range ps {
		if p.ID == id {
			return p, nil
		}
	}
	if reason, bad := quarantined[id]; bad {
		if auditErr := s.emitQuarantineAuditDeduped(quarantined, id); auditErr != nil {
			return Proposal{}, fmt.Errorf("proposal %q is quarantined due to invalid store record: %s (security audit warning: %s)", id, reason, FormatSafeError(auditErr))
		}
		return Proposal{}, fmt.Errorf("proposal %q is quarantined due to invalid store record: %s", id, reason)
	}
	return Proposal{}, fmt.Errorf("proposal %q not found", id)
}

// Propose validates a new job proposal (including 91-day schedule fidelity for
// its target, injection guards, and pending caps) and appends it as "pending".
// Propose NEVER performs any system export or approval side effect (EB-1).
func (s *ProposalStore) Propose(in ProposeInput) (Proposal, error) {
	return s.ProposeContext(context.Background(), in)
}

// ProposeContext is like Propose but honors ctx cancellation/deadline across
// validation, cap pre-check, preview rendering, and store locking (P1).
func (s *ProposalStore) ProposeContext(ctx context.Context, in ProposeInput) (Proposal, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Proposal{}, err
	}
	if err := ValidateExportTarget(in.Target); err != nil {
		return Proposal{}, err
	}
	title := strings.TrimSpace(in.Title)
	if title == "" {
		return Proposal{}, errors.New("proposal title must not be empty")
	}
	if len(title) > maxJobSpecTitleBytes {
		return Proposal{}, fmt.Errorf("proposal title exceeds %d-byte limit", maxJobSpecTitleBytes)
	}
	if err := rejectControlOrNewline("proposal title", title); err != nil {
		return Proposal{}, err
	}
	if err := validateExportCommand(in.Command, in.Target); err != nil {
		return Proposal{}, err
	}

	proposer := strings.TrimSpace(SanitizeText(in.Proposer))
	if proposer == "" {
		return Proposal{}, errors.New("proposer identity must not be empty")
	}
	if len(proposer) > maxProposalActorBytes {
		proposer = TruncateUTF8Bytes(proposer, maxProposalActorBytes)
	}

	reason := strings.TrimSpace(in.Reason)
	if len(reason) > maxProposalReasonBytes {
		return Proposal{}, fmt.Errorf("proposal reason exceeds %d-byte limit (EB-14)", maxProposalReasonBytes)
	}
	if reason != "" {
		if err := rejectControlOrNewline("proposal reason", reason); err != nil {
			return Proposal{}, err
		}
	}

	tz, err := validateExportTimeZone(in.TimeZone)
	if err != nil {
		return Proposal{}, fmt.Errorf("invalid timezone: %w", err)
	}

	kind := in.ScheduleKind
	if kind == "" {
		kind = ScheduleCron
	}
	var sched Schedule
	var rawSched string
	switch kind {
	case ScheduleCron:
		expr := strings.TrimSpace(in.ScheduleExpr)
		if err := rejectCommandControlOrSpoof("schedule", expr); err != nil {
			return Proposal{}, err
		}
		sched, err = NewCronSchedule(expr, tz)
		if err != nil {
			return Proposal{}, fmt.Errorf("invalid cron schedule: %w", err)
		}
		rawSched = expr
	case ScheduleCalendar:
		cals := in.Calendars
		if len(cals) == 0 && strings.TrimSpace(in.ScheduleExpr) != "" {
			cals = []string{strings.TrimSpace(in.ScheduleExpr)}
		}
		for _, c := range cals {
			if err := rejectCommandControlOrSpoof("calendar schedule", c); err != nil {
				return Proposal{}, err
			}
		}
		var calWarns []string
		sched, calWarns, err = NewCalendarSchedule(cals, nil)
		if err != nil || len(calWarns) > 0 {
			if err == nil {
				err = fmt.Errorf("invalid OnCalendar expression: %s", SanitizeText(calWarns[0]))
			}
			return Proposal{}, fmt.Errorf("invalid calendar schedule: %w", err)
		}
		sched.TimeZone = tz
		rawSched = strings.Join(cals, "; ")
	case ScheduleOnce:
		sched, err = NewOnceSchedule(in.Instants...)
		if err != nil {
			return Proposal{}, fmt.Errorf("invalid one-shot schedule: %w", err)
		}
		sched.TimeZone = tz
		rawSched = "once"
	default:
		return Proposal{}, fmt.Errorf("unsupported schedule kind %q", kind)
	}

	k8sNS := strings.TrimSpace(in.K8sNamespace)
	k8sImg := strings.TrimSpace(in.K8sImage)
	k8sOut := strings.TrimSpace(in.K8sOutputPath)
	if in.Target == ExportTargetK8sYAML {
		if k8sNS != "" {
			if err := validateK8sDNS1123Label("k8s_namespace", k8sNS); err != nil {
				return Proposal{}, err
			}
		}
		if k8sImg != "" {
			if err := validateK8sImage(k8sImg); err != nil {
				return Proposal{}, err
			}
		}
		if k8sOut != "" {
			if err := rejectCommandControlOrSpoof("k8s_output_path", k8sOut); err != nil {
				return Proposal{}, err
			}
			cleanOut, err := normalizeK8sOutputPath(k8sOut)
			if err != nil {
				return Proposal{}, fmt.Errorf("invalid k8s_output_path: %w", err)
			}
			k8sOut = cleanOut
		}
	} else {
		// Reject unexpected K8s-only fields on non-K8s targets.
		k8sNS, k8sImg, k8sOut = "", "", ""
	}

	// Fast cap pre-check AFTER all input validation (so invalid inputs fail without
	// parsing proposals.json) and BEFORE expensive 91-day equivalence rendering (P1).
	// Authoritative check still runs under the exclusive file lock before saving.
	if err := ctx.Err(); err != nil {
		return Proposal{}, err
	}
	if s != nil {
		if err := s.lockCtx(ctx); err != nil {
			return Proposal{}, err
		}
		prePS, _, _, preErr := s.loadLockedContext(ctx, false)
		s.unlock()
		if preErr != nil {
			return Proposal{}, preErr
		}
		if capErr := checkProposalCaps(prePS, proposer); capErr != nil {
			return Proposal{}, capErr
		}
	}

	id, err := generateProposalID()
	if err != nil {
		return Proposal{}, err
	}
	now := s.now()
	job := JobSpec{
		SchemaVersion: CurrentJobSpecSchemaVersion,
		ID:            id,
		Source:        OwnJobsSource,
		Title:         title,
		Owner:         OwnJobsSource,
		RawSchedule:   rawSched,
		ScheduleLabel: rawSched,
		TimeZone:      tz,
		Color:         ownJobsDefaultColor,
		Schedule:      sched,
	}
	// Validate JobSpec through canonical JSON marshaling/unmarshaling bounds.
	if b, mErr := json.Marshal(job); mErr != nil {
		return Proposal{}, fmt.Errorf("invalid JobSpec: %w", mErr)
	} else {
		var roundTrip JobSpec
		if uErr := json.Unmarshal(b, &roundTrip); uErr != nil {
			return Proposal{}, fmt.Errorf("JobSpec validation failed: %w", uErr)
		}
	}

	prop := Proposal{
		ID:            id,
		Job:           job,
		Command:       in.Command,
		Target:        in.Target,
		K8sNamespace:  k8sNS,
		K8sImage:      k8sImg,
		K8sOutputPath: k8sOut,
		Proposer:      proposer,
		Reason:        reason,
		CreatedAt:     now,
		State:         ProposalPending,
	}

	// Prove schedule fidelity and artifact renderability upfront so unrepresentable
	// targets are refused immediately at proposal time with a named reason (EB-11, EB-12).
	if err := ctx.Err(); err != nil {
		return Proposal{}, err
	}
	if _, err := RenderProposalPreviewContext(ctx, prop, ExportOptions{}, now); err != nil {
		return Proposal{}, err
	}

	hash, err := ComputeProposalContentHash(prop)
	if err != nil {
		return Proposal{}, err
	}
	prop.ContentHash = hash
	appendAudit(&prop, ProposalAuditEvent{
		Timestamp:   now,
		Action:      "proposed",
		Actor:       proposer,
		ContentHash: hash,
		Detail:      fmt.Sprintf("target=%s", in.Target),
	})

	err = s.withLockContext(ctx, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		ps, _, _, loadErr := s.loadLockedContext(ctx, false)
		if loadErr != nil {
			return loadErr
		}
		if capErr := checkProposalCaps(ps, proposer); capErr != nil {
			return capErr
		}
		ps = append(ps, prop)
		return s.saveLocked(ps)
	})
	if err == nil {
		ch, clientLbl := resolveProposeAuditChannel(in.Channel, proposer)
		s.emitAuditBestEffort(SecurityAuditInput{
			Event:             AuditEventProposalCreated,
			Outcome:           AuditOutcomeSuccess,
			Channel:           ch,
			ClientLabel:       clientLbl,
			TargetRef:         "proposal:" + prop.ID,
			ContentHashPrefix: prop.ContentHash,
			ProposalHash:      prop.ContentHash,
		})
	}
	if err != nil {
		return Proposal{}, err
	}
	return prop, nil
}

// RenderProposalPreview generates the complete approval preview (human
// schedule, next 3 runs, past-first-run flag, exact artifact text, and drift status).
func RenderProposalPreview(p Proposal, opts ExportOptions, now time.Time) (ProposalPreview, error) {
	return RenderProposalPreviewContext(context.Background(), p, opts, now)
}

// RenderProposalPreviewContext is like RenderProposalPreview but honors ctx cancellation (P1).
func RenderProposalPreviewContext(ctx context.Context, p Proposal, opts ExportOptions, now time.Time) (ProposalPreview, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ProposalPreview{}, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	runs, firstInPast := NextProposalRuns(p.Job, now, 3)
	prev := ProposalPreview{
		Proposal:      p,
		HumanSchedule: HumanScheduleSummary(p.Job),
		NextRuns:      runs,
		FirstInPast:   firstInPast,
	}

	switch p.Target {
	case ExportTargetSystemd:
		svcName, svcBody, tmrName, tmrBody, artHash, err := RenderSystemdUnits(p, now)
		if err != nil {
			return ProposalPreview{}, err
		}
		prev.ArtifactTitle = fmt.Sprintf("~/.config/systemd/user/{%s, %s}", svcName, tmrName)
		prev.ArtifactText = fmt.Sprintf("--- %s ---\n%s\n--- %s ---\n%s", svcName, svcBody, tmrName, tmrBody)
		prev.ArtifactHash = artHash
		if p.Export != nil {
			if unitDir, dErr := ResolveSystemdUserUnitDir(opts.SystemdUnitDir); dErr == nil {
				prev.Drift, prev.DriftDetail = checkSystemdDrift(ctx, p, unitDir)
			}
		}
	case ExportTargetCrontab:
		block, artHash, err := RenderCrontabBlock(p, "", now)
		if err != nil {
			return ProposalPreview{}, err
		}
		prev.ArtifactTitle = fmt.Sprintf("user crontab managed block (crolendar:%s)", p.ID)
		prev.ArtifactText = block
		prev.ArtifactHash = artHash
		if p.Export != nil {
			ioImpl := opts.CrontabIO
			if ioImpl.Read == nil || ioImpl.Install == nil {
				ioImpl = defaultCrontabExportIO()
			}
			prev.Drift, prev.DriftDetail = checkCrontabDrift(ctx, p, ioImpl)
		}
	case ExportTargetK8sYAML:
		yamlBody, artHash, err := RenderK8sCronJobYAML(p, now)
		if err != nil {
			return ProposalPreview{}, err
		}
		outPath := strings.TrimSpace(p.K8sOutputPath)
		if outPath == "" {
			outPath = "<set output file path before approval>"
		}
		prev.ArtifactTitle = "Kubernetes CronJob YAML -> " + outPath
		prev.ArtifactText = yamlBody
		prev.ArtifactHash = artHash
		if p.Export != nil {
			prev.Drift, prev.DriftDetail = checkK8sYAMLDrift(ctx, p)
		}
	default:
		return ProposalPreview{}, ValidateExportTarget(p.Target)
	}
	return prev, nil
}

// NextProposalRuns wraps NextProposalRuns for a Proposal.
func NextProposalRunsForProposal(p Proposal, now time.Time, count int) ([]time.Time, bool) {
	return NextProposalRuns(p.Job, now, count)
}

// CheckDrift evaluates the on-disk drift status for any proposal carrying an
// Export record (exported, export_failed, or state-flipped pending/approved; EB-9, L5, M2, P1).
// Never short-circuits on export_failed with cleared ArtifactIDs/WrittenPaths so
// state-flip + clear mutations cannot hide live on-disk drift.
func CheckDrift(ctx context.Context, p Proposal, opts ExportOptions) (DriftState, string) {
	if p.Export == nil {
		return DriftNone, ""
	}
	if ctx != nil && ctx.Err() != nil {
		return DriftUnknown, "drift check canceled or timed out"
	}
	switch p.Target {
	case ExportTargetSystemd:
		unitDir, err := ResolveSystemdUserUnitDir(opts.SystemdUnitDir)
		if err != nil {
			return DriftDrifted, "cannot resolve systemd user directory"
		}
		return checkSystemdDrift(ctx, p, unitDir)
	case ExportTargetCrontab:
		ioImpl := opts.CrontabIO
		if ioImpl.Read == nil || ioImpl.Install == nil {
			ioImpl = defaultCrontabExportIO()
		}
		return checkCrontabDrift(ctx, p, ioImpl)
	case ExportTargetK8sYAML:
		return checkK8sYAMLDrift(ctx, p)
	default:
		return DriftNone, ""
	}
}

// SetK8sOutputPath lets an operator client (TUI or CLI) set or confirm the
// destination file path for a pending/failed k8s_yaml proposal, updating
// ContentHash and voiding any prior approval so approval always binds to the
// exact destination path (EB-2).
func (s *ProposalStore) SetK8sOutputPath(approver HumanApprover, id, outPath string) (Proposal, error) {
	return s.SetK8sOutputPathContext(context.Background(), approver, id, outPath)
}

// SetK8sOutputPathContext is like SetK8sOutputPath but honors ctx cancellation
// while waiting on the store lock and reading proposals.json (R3).
func (s *ProposalStore) SetK8sOutputPathContext(ctx context.Context, approver HumanApprover, id, outPath string) (Proposal, error) {
	if err := approver.valid(); err != nil {
		return Proposal{}, err
	}
	if err := validateProposalID(id); err != nil {
		return Proposal{}, err
	}
	cleanPath, err := normalizeK8sOutputPath(outPath)
	if err != nil {
		return Proposal{}, fmt.Errorf("invalid k8s_output_path: %w", err)
	}

	var updated Proposal
	err = s.withLockContext(ctx, func() error {
		ps, _, _, loadErr := s.loadLockedContext(ctx, false)
		if loadErr != nil {
			return loadErr
		}
		idx := -1
		for i := range ps {
			if ps[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("proposal %q not found", id)
		}
		p := &ps[idx]
		if p.Target != ExportTargetK8sYAML {
			return fmt.Errorf("proposal %s target is %s, not k8s_yaml", p.ID, p.Target)
		}
		if p.State != ProposalPending && p.State != ProposalExportFailed && p.State != ProposalApproved {
			return fmt.Errorf("cannot update output path for proposal %s in state %q", p.ID, p.State)
		}
		preHash, err := ComputeProposalContentHash(*p)
		if err != nil {
			return err
		}
		intent, err := s.emitRequiredActionIntent(approver, "set_k8s_output", p.ID, preHash, false)
		if err != nil {
			return err
		}
		if s.afterIntentHook != nil {
			if hookErr := s.afterIntentHook("set_k8s_output", p); hookErr != nil {
				return hookErr
			}
		}
		recheckHash, err := ComputeProposalContentHash(*p)
		if err != nil {
			return err
		}
		if recheckHash != preHash {
			s.emitRequiredActionCompletion(approver, AuditEventProposalIntegrityDenied, AuditOutcomeDenied, p.ID, recheckHash, "hash_changed_after_intent", false, intent)
			return fmt.Errorf("proposal %s content changed after audit intent; refusing set-k8s-output (EB-2/M-2)", p.ID)
		}
		p.K8sOutputPath = cleanPath
		hash, err := ComputeProposalContentHash(*p)
		if err != nil {
			return err
		}
		now := s.now()
		if p.ApprovedHash != "" && p.ApprovedHash != hash {
			p.State = ProposalPending
			p.ApprovedHash = ""
			p.ApprovedAt = nil
			appendAudit(p, ProposalAuditEvent{
				Timestamp:   now,
				Action:      "approval_voided",
				Actor:       approver.Actor(),
				ContentHash: hash,
				Detail:      "k8s_output_path updated; re-approval required (EB-2)",
			})
		}
		p.ContentHash = hash
		appendAudit(p, ProposalAuditEvent{
			Timestamp:   now,
			Action:      "output_path_set",
			Actor:       approver.Actor(),
			ContentHash: hash,
			Detail:      "k8s_yaml output path confirmed",
		})
		if err := s.saveLocked(ps); err != nil {
			return err
		}
		if s.afterSaveHook != nil {
			_ = s.afterSaveHook("set_k8s_output")
		}
		updated = *p
		s.emitRequiredActionCompletion(approver, AuditEventProposalK8sOutputSet, AuditOutcomeSuccess, p.ID, hash, "", false, intent)
		return nil
	})
	return updated, err
}

func (s *ProposalStore) approveLocked(ps []Proposal, idx int, approver HumanApprover, expectedHash string) error {
	p := &ps[idx]
	if p.State != ProposalPending && p.State != ProposalExportFailed {
		return fmt.Errorf("cannot approve proposal %s in state %q (EB-15)", p.ID, p.State)
	}
	if p.Target == ExportTargetK8sYAML && strings.TrimSpace(p.K8sOutputPath) == "" {
		return fmt.Errorf("proposal %s requires a confirmed k8s_output_path before approval (set via TUI [o] or `crolendar set-k8s-output`; EB-2/EB-13)", p.ID)
	}
	computed, err := ComputeProposalContentHash(*p)
	if err != nil {
		return err
	}
	if computed != expectedHash || (p.ContentHash != "" && computed != p.ContentHash) {
		now := s.now()
		p.State = ProposalPending
		p.ApprovedHash = ""
		p.ApprovedAt = nil
		p.ContentHash = computed
		appendAudit(p, ProposalAuditEvent{
			Timestamp:   now,
			Action:      "approval_voided",
			Actor:       approver.Actor(),
			ContentHash: computed,
			Detail:      "content hash mismatch during approval (EB-2)",
		})
		if saveErr := s.saveLocked(ps); saveErr != nil {
			return fmt.Errorf("proposal %s content changed before approval (expected %s, actual %s); approval refused (additionally failed to persist approval_voided: %v; EB-2)",
				p.ID, expectedHash[:min(12, len(expectedHash))], computed[:min(12, len(computed))], saveErr)
		}
		auditSuffix := ""
		if auditErr := s.emitAuditNonRequired(SecurityAuditInput{
			Event:             AuditEventProposalIntegrityDenied,
			Outcome:           AuditOutcomeDenied,
			Channel:           approver.Channel(),
			TargetRef:         "proposal:" + p.ID,
			ReasonCode:        "hash_mismatch",
			ContentHashPrefix: computed,
			ProposalHash:      computed,
		}); auditErr != nil {
			auditSuffix = fmt.Sprintf("; security audit warning: %s", FormatSafeError(auditErr))
		}
		return fmt.Errorf("proposal %s content changed before approval (expected %s, actual %s); approval refused%s (EB-2)", p.ID, expectedHash[:min(12, len(expectedHash))], computed[:min(12, len(computed))], auditSuffix)
	}

	intent, err := s.emitRequiredActionIntent(approver, "approve", p.ID, computed, false)
	if err != nil {
		return err
	}
	if s.afterIntentHook != nil {
		if hookErr := s.afterIntentHook("approve", p); hookErr != nil {
			return hookErr
		}
	}
	recheck, err := ComputeProposalContentHash(*p)
	if err != nil {
		return err
	}
	if recheck != computed {
		s.emitRequiredActionCompletion(approver, AuditEventProposalIntegrityDenied, AuditOutcomeDenied, p.ID, recheck, "hash_changed_after_intent", false, intent)
		return fmt.Errorf("proposal %s content changed after audit intent; approval refused (EB-2/M-2)", p.ID)
	}

	now := s.now()
	p.State = ProposalApproved
	p.ContentHash = computed
	p.ApprovedHash = computed
	p.ApprovedBy = approver.Actor()
	p.ApprovedAt = &now
	appendAudit(p, ProposalAuditEvent{
		Timestamp:   now,
		Action:      "approved",
		Actor:       approver.Actor(),
		ContentHash: computed,
		Detail:      fmt.Sprintf("target=%s", p.Target),
	})
	if err := s.saveLocked(ps); err != nil {
		return err
	}
	if s.afterSaveHook != nil {
		_ = s.afterSaveHook("approve")
	}
	s.emitRequiredActionCompletion(approver, AuditEventProposalApproved, AuditOutcomeSuccess, p.ID, computed, "", false, intent)
	return nil
}

func (s *ProposalStore) exportLocked(ctx context.Context, ps []Proposal, idx int, approver HumanApprover, opts ExportOptions) (Proposal, error) {
	p := &ps[idx]
	if p.State == ProposalExported && !opts.ForceDrift {
		// Re-exporting a missing artifact is the recovery path and does not
		// require --force-drift; intact or drifted exports still refuse (EB-9, EB-15).
		drift, _ := CheckDrift(ctx, *p, opts)
		if drift != DriftMissing {
			// EB-15: Concurrent second export on already-exported proposal is a clean refusal.
			return Proposal{}, fmt.Errorf("proposal %s is already exported (EB-15)", p.ID)
		}
	}
	if p.State != ProposalApproved && p.State != ProposalExportFailed && p.State != ProposalExported {
		return Proposal{}, fmt.Errorf("proposal %s must be approved before export (current state: %s)", p.ID, p.State)
	}

	// EB-2: Re-compute content hash right before export; inconsistent tampering
	// between stored proposal fields and ApprovedHash voids approval.
	computed, err := ComputeProposalContentHash(*p)
	if err != nil {
		return Proposal{}, err
	}
	if p.ApprovedHash == "" || computed != p.ApprovedHash || (p.ContentHash != "" && computed != p.ContentHash) {
		now := s.now()
		p.State = ProposalPending
		p.ApprovedHash = ""
		p.ApprovedAt = nil
		p.ContentHash = computed
		appendAudit(p, ProposalAuditEvent{
			Timestamp:   now,
			Action:      "approval_voided",
			Actor:       approver.Actor(),
			ContentHash: computed,
			Detail:      "proposal content mutated after approval (EB-2)",
		})
		appendAudit(p, ProposalAuditEvent{
			Timestamp:   now,
			Action:      "export_refused",
			Actor:       approver.Actor(),
			ContentHash: computed,
			Detail:      "hash mismatch between approved hash and current JobSpec/target",
		})
		if saveErr := s.saveLocked(ps); saveErr != nil {
			return Proposal{}, saveErr
		}
		auditSuffix := ""
		if auditErr := s.emitAuditNonRequired(SecurityAuditInput{
			Event:             AuditEventProposalIntegrityDenied,
			Outcome:           AuditOutcomeDenied,
			Channel:           approver.Channel(),
			TargetRef:         "proposal:" + p.ID,
			ReasonCode:        "hash_mismatch",
			ContentHashPrefix: computed,
			ProposalHash:      computed,
		}); auditErr != nil {
			auditSuffix = fmt.Sprintf("; security audit warning: %s", FormatSafeError(auditErr))
		}
		return *p, fmt.Errorf("proposal %s content mutated after approval; approval voided and export refused%s (EB-2)", p.ID, auditSuffix)
	}

	intent, err := s.emitRequiredActionIntent(approver, "export", p.ID, computed, opts.ForceDrift)
	if err != nil {
		return Proposal{}, err
	}
	if s.afterIntentHook != nil {
		if hookErr := s.afterIntentHook("export", p); hookErr != nil {
			return Proposal{}, hookErr
		}
	}
	recheck, err := ComputeProposalContentHash(*p)
	if err != nil {
		return Proposal{}, err
	}
	if recheck != computed || recheck != p.ApprovedHash {
		s.emitRequiredActionCompletion(approver, AuditEventProposalIntegrityDenied, AuditOutcomeDenied, p.ID, recheck, "hash_changed_after_intent", opts.ForceDrift, intent)
		return Proposal{}, fmt.Errorf("proposal %s content changed after audit intent; export refused (EB-2/M-2)", p.ID)
	}

	now := s.now()
	configDir := filepath.Dir(s.path)
	var rec ExportRecord
	var failedStep string
	var exportErr error

	switch p.Target {
	case ExportTargetSystemd:
		rec, failedStep, exportErr = exportToSystemd(ctx, *p, opts, now)
	case ExportTargetCrontab:
		rec, failedStep, exportErr = exportToCrontab(ctx, *p, opts, configDir, now)
	case ExportTargetK8sYAML:
		rec, failedStep, exportErr = exportToK8sYAML(ctx, *p, opts, now)
	default:
		failedStep = "validate_target"
		exportErr = ValidateExportTarget(p.Target)
	}

	if exportErr != nil {
		// EB-7 / EB-17: Partial export is a first-class state with failing step & written artifacts preserved.
		// Never echo the proposal command (raw, escaped, normalized, or truncated) or raw subprocess stderr
		// lines into FailureError.
		safeErrMsg := redactProposalFailureError(exportErr.Error(), p.Command)
		safeErrMsg = TruncateUTF8Bytes(safeErrMsg, 256)
		// If export refused before writing (e.g. drift_detected or foreign_collision), preserve any
		// existing ExportRecord metadata so drift detection and remove-export never lose track of
		// previously written artifacts.
		if p.Export != nil && len(rec.WrittenPaths) == 0 && rec.ArtifactHash == "" {
			preserved := *p.Export
			preserved.Target = p.Target
			preserved.FailedStep = failedStep
			preserved.FailureError = safeErrMsg
			rec = preserved
		} else {
			rec.Target = p.Target
			rec.FailedStep = failedStep
			rec.FailureError = safeErrMsg
		}
		p.State = ProposalExportFailed
		p.Export = &rec
		appendAudit(p, ProposalAuditEvent{
			Timestamp:   now,
			Action:      "export_failed",
			Actor:       approver.Actor(),
			ContentHash: computed,
			Detail:      fmt.Sprintf("step=%s written=%d", failedStep, len(rec.WrittenPaths)),
		})
		if saveErr := s.saveLocked(ps); saveErr != nil {
			return Proposal{}, saveErr
		}
		if s.afterSaveHook != nil {
			_ = s.afterSaveHook("export_failed")
		}
		s.emitRequiredActionCompletion(approver, AuditEventProposalExportFailed, AuditOutcomeFailure, p.ID, computed, failedStep, opts.ForceDrift, intent)
		return *p, exportErr
	}

	p.State = ProposalExported
	p.Export = &rec
	appendAudit(p, ProposalAuditEvent{
		Timestamp:    now,
		Action:       "exported",
		Actor:        approver.Actor(),
		ContentHash:  computed,
		ArtifactHash: rec.ArtifactHash,
		Detail:       fmt.Sprintf("target=%s artifacts=%s", p.Target, strings.Join(rec.ArtifactIDs, ",")),
	})
	if err := s.saveLocked(ps); err != nil {
		return Proposal{}, err
	}
	if s.afterSaveHook != nil {
		_ = s.afterSaveHook("export")
	}
	reason := ""
	if opts.ForceDrift {
		reason = "force_drift"
	}
	s.emitRequiredActionCompletion(approver, AuditEventProposalExported, AuditOutcomeSuccess, p.ID, computed, reason, opts.ForceDrift, intent)
	return *p, nil
}

// Approve binds an operator approval strictly to expectedHash (EB-1, EB-2, EB-15).
// Only pending or export_failed proposals may be approved.
func (s *ProposalStore) Approve(approver HumanApprover, id string, expectedHash string) (Proposal, error) {
	return s.ApproveContext(context.Background(), approver, id, expectedHash)
}

// ApproveContext is like Approve but honors ctx cancellation while waiting on
// the store lock and reading proposals.json (R3).
func (s *ProposalStore) ApproveContext(ctx context.Context, approver HumanApprover, id string, expectedHash string) (Proposal, error) {
	if err := approver.valid(); err != nil {
		return Proposal{}, err
	}
	if err := validateProposalID(id); err != nil {
		return Proposal{}, err
	}
	expectedHash = strings.TrimSpace(expectedHash)
	if expectedHash == "" {
		return Proposal{}, errors.New("approval must explicitly bind to the reviewed content hash (EB-2)")
	}

	var updated Proposal
	err := s.withLockContext(ctx, func() error {
		ps, _, _, loadErr := s.loadLockedContext(ctx, false)
		if loadErr != nil {
			return loadErr
		}
		idx := -1
		for i := range ps {
			if ps[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("proposal %q not found", id)
		}
		if err := s.approveLocked(ps, idx, approver, expectedHash); err != nil {
			return err
		}
		updated = ps[idx]
		return nil
	})
	return updated, err
}

// Export materializes an already-approved (or retryable export_failed, or
// ForceDrift re-export of an exported) proposal to its native scheduler target
// after re-verifying its content hash (EB-1, EB-2, EB-7, EB-8, EB-9, EB-15).
func (s *ProposalStore) Export(ctx context.Context, approver HumanApprover, id string, opts ExportOptions) (Proposal, error) {
	if err := approver.valid(); err != nil {
		return Proposal{}, err
	}
	if err := validateProposalID(id); err != nil {
		return Proposal{}, err
	}

	var updated Proposal
	err := s.withLockContext(ctx, func() error {
		ps, _, _, loadErr := s.loadLockedContext(ctx, false)
		if loadErr != nil {
			return loadErr
		}
		idx := -1
		for i := range ps {
			if ps[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("proposal %q not found", id)
		}
		var err error
		updated, err = s.exportLocked(ctx, ps, idx, approver, opts)
		return err
	})
	return updated, err
}

// ApproveAndExport executes Approve bound to expectedHash followed immediately
// by Export under a single store lock acquisition (EB-2, EB-9, EB-15).
// When the proposal is already exported and either opts.ForceDrift is true or
// the exported artifact is missing on disk (DriftMissing), it verifies
// expectedHash against the approved content hash and re-exports the artifact.
func (s *ProposalStore) ApproveAndExport(ctx context.Context, approver HumanApprover, id string, expectedHash string, opts ExportOptions) (Proposal, error) {
	if err := approver.valid(); err != nil {
		return Proposal{}, err
	}
	if err := validateProposalID(id); err != nil {
		return Proposal{}, err
	}
	expectedHash = strings.TrimSpace(expectedHash)
	if expectedHash == "" {
		return Proposal{}, errors.New("approval must explicitly bind to the reviewed content hash (EB-2)")
	}

	var updated Proposal
	err := s.withLockContext(ctx, func() error {
		ps, _, _, loadErr := s.loadLockedContext(ctx, false)
		if loadErr != nil {
			return loadErr
		}
		idx := -1
		for i := range ps {
			if ps[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("proposal %q not found", id)
		}
		p := &ps[idx]
		allowReexport := false
		if p.State == ProposalExported {
			allowReexport = opts.ForceDrift
			if !allowReexport {
				drift, _ := CheckDrift(ctx, *p, opts)
				allowReexport = drift == DriftMissing
			}
		}
		if allowReexport {
			computed, err := ComputeProposalContentHash(*p)
			if err != nil {
				return err
			}
			if computed != expectedHash {
				return fmt.Errorf("proposal %s content hash mismatch on drift re-export (EB-2)", p.ID)
			}
		} else {
			if err := s.approveLocked(ps, idx, approver, expectedHash); err != nil {
				return err
			}
		}
		var err error
		updated, err = s.exportLocked(ctx, ps, idx, approver, opts)
		return err
	})
	return updated, err
}

// ApproveAndExportSigned verifies a workstation-signed approval artifact
// against the subject host's CentralApprovalConfig (toggle on + pinned Ed25519
// public key + subject_host_id + TTL/skew + Ed25519 signature), enforces
// persistent single-use nonce replay protection, re-verifies the local
// proposals.json content hash, records Branch A intent-first audit entries
// (with approver_key_fingerprint and approval_expires_at), and exports.
func (s *ProposalStore) ApproveAndExportSigned(ctx context.Context, cfg CentralApprovalConfig, cfgCorrupt bool, sa SignedApproval, opts ExportOptions) (Proposal, error) {
	now := s.now().UTC()
	emitDenied := func(reasonCode, propID, fp, exp string) {
		targetRef := ""
		if validateProposalID(propID) == nil {
			targetRef = "proposal:" + propID
		}
		if aErr := s.emitAuditNonRequired(SecurityAuditInput{
			Event:                  AuditEventSignedApprovalDenied,
			Outcome:                AuditOutcomeDenied,
			Channel:                AuditChannelInbox,
			TargetRef:              targetRef,
			ReasonCode:             reasonCode,
			ForceDrift:             sa.ForceDrift,
			ApproverKeyFingerprint: fp,
			ApprovalExpiresAt:      exp,
		}); aErr != nil {
			s.recordAuditWarning(fmt.Sprintf("security audit warning (proposal.signed_denied): %s", FormatSafeError(aErr)))
		}
	}

	if cfgCorrupt {
		emitDenied("central_approval_corrupt", sa.ProposalID, "", "")
		return Proposal{}, errors.New("central signed approval config is corrupt; refusing signed approval")
	}
	_, expiresAt, pinnedFP, reasonCode, vErr := VerifySignedApproval(sa, cfg, now)
	if vErr != nil {
		emitDenied(reasonCode, sa.ProposalID, pinnedFP, "")
		return Proposal{}, vErr
	}
	expStr := expiresAt.UTC().Format(time.RFC3339)
	approver, err := newSignedApprover(pinnedFP, expStr)
	if err != nil {
		emitDenied("invalid_approver", sa.ProposalID, pinnedFP, expStr)
		return Proposal{}, err
	}
	nonceStore, err := NewSignedNonceStore(opts.NonceStorePath)
	if err != nil {
		emitDenied("nonce_store_unavailable", sa.ProposalID, pinnedFP, expStr)
		return Proposal{}, fmt.Errorf("signed approval nonce store unavailable: %w", err)
	}

	// Strictly bind ForceDrift to the signed payload; caller flags cannot escalate it.
	opts.ForceDrift = sa.ForceDrift

	var updated Proposal
	err = s.withLockContext(ctx, func() error {
		ps, _, _, loadErr := s.loadLockedContext(ctx, false)
		if loadErr != nil {
			return loadErr
		}
		idx := -1
		for i := range ps {
			if ps[i].ID == sa.ProposalID {
				idx = i
				break
			}
		}
		if idx < 0 {
			emitDenied("proposal_not_found", sa.ProposalID, pinnedFP, expStr)
			return errors.New("signed approval references unknown proposal")
		}
		p := &ps[idx]
		computed, err := ComputeProposalContentHash(*p)
		if err != nil {
			return err
		}
		if computed != sa.ContentHash {
			emitDenied("hash_mismatch", p.ID, pinnedFP, expStr)
			return errors.New("signed approval content_hash does not match local proposal content")
		}
		// Check replay BEFORE mutating proposal state or exporting.
		if err := nonceStore.CheckUnseen(ctx, sa.Nonce, now); err != nil {
			if errors.Is(err, ErrSignedNonceReplayed) {
				emitDenied("nonce_replayed", p.ID, pinnedFP, expStr)
			} else {
				emitDenied("nonce_store_error", p.ID, pinnedFP, expStr)
			}
			return err
		}

		allowReexport := false
		if p.State == ProposalExported {
			allowReexport = opts.ForceDrift
			if !allowReexport {
				drift, _ := CheckDrift(ctx, *p, opts)
				allowReexport = drift == DriftMissing
			}
			if !allowReexport {
				emitDenied("already_exported", p.ID, pinnedFP, expStr)
				return fmt.Errorf("proposal %s is already exported (EB-15)", p.ID)
			}
		} else if p.State != ProposalPending && p.State != ProposalExportFailed {
			emitDenied("invalid_state", p.ID, pinnedFP, expStr)
			return fmt.Errorf("cannot approve proposal %s in state %q (EB-15)", p.ID, p.State)
		}
		if p.Target == ExportTargetK8sYAML && strings.TrimSpace(p.K8sOutputPath) == "" {
			emitDenied("missing_k8s_output", p.ID, pinnedFP, expStr)
			return fmt.Errorf("proposal %s requires a confirmed k8s_output_path before approval (set via TUI [o] or `crolendar set-k8s-output`; EB-2/EB-13)", p.ID)
		}

		// Durably record consumed nonce BEFORE mutating proposals.json or
		// executing export so a nonce-write failure never wedges the proposal
		// in ProposalApproved and a partial/failed export can never be replayed.
		if err := nonceStore.RecordConsumed(ctx, sa.Nonce, expiresAt, now); err != nil {
			if errors.Is(err, ErrSignedNonceReplayed) {
				emitDenied("nonce_replayed", p.ID, pinnedFP, expStr)
			} else {
				emitDenied("nonce_record_failed", p.ID, pinnedFP, expStr)
			}
			return err
		}

		if !allowReexport {
			if err := s.approveLocked(ps, idx, approver, sa.ContentHash); err != nil {
				return err
			}
		} else {
			p.ApprovedBy = approver.Actor()
		}
		updated, err = s.exportLocked(ctx, ps, idx, approver, opts)
		return err
	})
	return updated, err
}

// proposalHasLiveOrRecordedExport reports whether p carries an Export record
// OR un-removed export history events indicating live or partial exported
// artifacts (including state-flipped proposals or stripped Export/WrittenPaths/
// ArtifactIDs), so Reject and Withdraw refuse to strand scheduler artifacts on
// disk (EB-7, M2).
func proposalHasLiveOrRecordedExport(p Proposal) bool {
	if p.Export != nil {
		if p.State != ProposalExportFailed {
			return true
		}
		if len(p.Export.WrittenPaths) > 0 ||
			len(p.Export.ArtifactIDs) > 0 ||
			p.Export.ArtifactHash != "" ||
			!p.Export.ExportedAt.IsZero() ||
			p.Export.FailedStep == "" {
			return true
		}
	}
	// M2: Even if a store edit stripped Export to null while flipping state,
	// audit history showing an export (or partial write) after the last
	// export_removed still blocks Reject/Withdraw from stranding artifacts.
	hasUnremovedExport := false
	for _, ev := range p.History {
		switch ev.Action {
		case "exported":
			hasUnremovedExport = true
		case "export_failed":
			if strings.Contains(ev.Detail, "written=") && !strings.Contains(ev.Detail, "written=0") {
				hasUnremovedExport = true
			}
		case "export_removed":
			hasUnremovedExport = false
		}
	}
	return hasUnremovedExport
}

// Reject transitions a pending or export_failed proposal to rejected (operator TUI/CLI; EB-1).
func (s *ProposalStore) Reject(approver HumanApprover, id, reason string) (Proposal, error) {
	return s.RejectContext(context.Background(), approver, id, reason)
}

// RejectContext is like Reject but honors ctx cancellation while waiting on the
// store lock and reading proposals.json (R3).
func (s *ProposalStore) RejectContext(ctx context.Context, approver HumanApprover, id, reason string) (Proposal, error) {
	if err := approver.valid(); err != nil {
		return Proposal{}, err
	}
	if err := validateProposalID(id); err != nil {
		return Proposal{}, err
	}
	cleanReason := TruncateUTF8Bytes(strings.TrimSpace(SanitizeText(reason)), maxProposalReasonBytes)
	var updated Proposal
	err := s.withLockContext(ctx, func() error {
		ps, _, _, loadErr := s.loadLockedContext(ctx, false)
		if loadErr != nil {
			return loadErr
		}
		idx := -1
		for i := range ps {
			if ps[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("proposal %q not found", id)
		}
		p := &ps[idx]
		if p.State != ProposalPending && p.State != ProposalExportFailed && p.State != ProposalApproved {
			return fmt.Errorf("cannot reject proposal %s in state %q", p.ID, p.State)
		}
		if proposalHasLiveOrRecordedExport(*p) {
			return fmt.Errorf("proposal %s carries exported or partial artifacts; run remove-export first so nothing is stranded (EB-7/M2)", p.ID)
		}
		boundHash, err := ComputeProposalContentHash(*p)
		if err != nil {
			return err
		}
		intent, err := s.emitRequiredActionIntent(approver, "reject", p.ID, boundHash, false)
		if err != nil {
			return err
		}
		if s.afterIntentHook != nil {
			if hookErr := s.afterIntentHook("reject", p); hookErr != nil {
				return hookErr
			}
		}
		recheck, err := ComputeProposalContentHash(*p)
		if err != nil {
			return err
		}
		if recheck != boundHash {
			s.emitRequiredActionCompletion(approver, AuditEventProposalIntegrityDenied, AuditOutcomeDenied, p.ID, recheck, "hash_changed_after_intent", false, intent)
			return fmt.Errorf("proposal %s content changed after audit intent; reject refused (EB-2/M-2)", p.ID)
		}
		now := s.now()
		p.State = ProposalRejected
		p.ApprovedHash = ""
		p.ApprovedAt = nil
		appendAudit(p, ProposalAuditEvent{
			Timestamp:   now,
			Action:      "rejected",
			Actor:       approver.Actor(),
			ContentHash: p.ContentHash,
			Detail:      cleanReason,
		})
		if err := s.saveLocked(ps); err != nil {
			return err
		}
		if s.afterSaveHook != nil {
			_ = s.afterSaveHook("reject")
		}
		updated = *p
		s.emitRequiredActionCompletion(approver, AuditEventProposalRejected, AuditOutcomeSuccess, p.ID, boundHash, "", false, intent)
		return nil
	})
	return updated, err
}

// Withdraw marks a pending proposal as withdrawn (operator TUI/CLI; EB-1).
func (s *ProposalStore) Withdraw(approver HumanApprover, id string) (Proposal, error) {
	return s.WithdrawContext(context.Background(), approver, id)
}

// WithdrawContext is like Withdraw but honors ctx cancellation while waiting on
// the store lock and reading proposals.json (R3).
func (s *ProposalStore) WithdrawContext(ctx context.Context, approver HumanApprover, id string) (Proposal, error) {
	if err := approver.valid(); err != nil {
		return Proposal{}, err
	}
	if err := validateProposalID(id); err != nil {
		return Proposal{}, err
	}
	var updated Proposal
	err := s.withLockContext(ctx, func() error {
		ps, _, _, loadErr := s.loadLockedContext(ctx, false)
		if loadErr != nil {
			return loadErr
		}
		idx := -1
		for i := range ps {
			if ps[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("proposal %q not found", id)
		}
		p := &ps[idx]
		if p.State != ProposalPending && p.State != ProposalExportFailed {
			return fmt.Errorf("cannot withdraw proposal %s in state %q", p.ID, p.State)
		}
		if proposalHasLiveOrRecordedExport(*p) {
			return fmt.Errorf("proposal %s carries exported or partial artifacts; run remove-export first so nothing is stranded (EB-7/M2)", p.ID)
		}
		boundHash, err := ComputeProposalContentHash(*p)
		if err != nil {
			return err
		}
		intent, err := s.emitRequiredActionIntent(approver, "withdraw", p.ID, boundHash, false)
		if err != nil {
			return err
		}
		if s.afterIntentHook != nil {
			if hookErr := s.afterIntentHook("withdraw", p); hookErr != nil {
				return hookErr
			}
		}
		recheck, err := ComputeProposalContentHash(*p)
		if err != nil {
			return err
		}
		if recheck != boundHash {
			s.emitRequiredActionCompletion(approver, AuditEventProposalIntegrityDenied, AuditOutcomeDenied, p.ID, recheck, "hash_changed_after_intent", false, intent)
			return fmt.Errorf("proposal %s content changed after audit intent; withdraw refused (EB-2/M-2)", p.ID)
		}
		now := s.now()
		p.State = ProposalWithdrawn
		p.ApprovedHash = ""
		p.ApprovedAt = nil
		appendAudit(p, ProposalAuditEvent{
			Timestamp:   now,
			Action:      "withdrawn",
			Actor:       approver.Actor(),
			ContentHash: p.ContentHash,
		})
		if err := s.saveLocked(ps); err != nil {
			return err
		}
		if s.afterSaveHook != nil {
			_ = s.afterSaveHook("withdraw")
		}
		updated = *p
		s.emitRequiredActionCompletion(approver, AuditEventProposalWithdrawn, AuditOutcomeSuccess, p.ID, boundHash, "", false, intent)
		return nil
	})
	return updated, err
}

// RemoveExport removes an exported (or partially-exported) proposal's native
// scheduler artifacts after checking ownership and drift (EB-6, EB-9).
func (s *ProposalStore) RemoveExport(ctx context.Context, approver HumanApprover, id string, opts ExportOptions) (Proposal, string, error) {
	if err := approver.valid(); err != nil {
		return Proposal{}, "", err
	}
	if err := validateProposalID(id); err != nil {
		return Proposal{}, "", err
	}
	var updated Proposal
	var summary string
	err := s.withLockContext(ctx, func() error {
		ps, _, _, loadErr := s.loadLockedContext(ctx, false)
		if loadErr != nil {
			return loadErr
		}
		idx := -1
		for i := range ps {
			if ps[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("proposal %q not found", id)
		}
		p := &ps[idx]
		if p.State != ProposalExported && p.State != ProposalExportFailed && !proposalHasLiveOrRecordedExport(*p) {
			return fmt.Errorf("proposal %s has no exported artifact to remove (state: %s)", p.ID, p.State)
		}
		// M2 / EB-2: Re-verify content/ID/destination hash against ApprovedHash before
		// touching any on-disk artifact so hand-mutating K8sOutputPath+WrittenPaths or
		// renaming ID+Job.ID in proposals.json can never redirect remove-export.
		if err := verifyProposalApprovedIntegrity(*p); err != nil {
			auditSuffix := ""
			if auditErr := s.emitAuditNonRequired(SecurityAuditInput{
				Event:             AuditEventProposalIntegrityDenied,
				Outcome:           AuditOutcomeDenied,
				Channel:           approver.Channel(),
				TargetRef:         "proposal:" + p.ID,
				ReasonCode:        "integrity_mismatch",
				ContentHashPrefix: p.ContentHash,
			}); auditErr != nil {
				auditSuffix = fmt.Sprintf(" (security audit warning: %s)", FormatSafeError(auditErr))
			}
			return fmt.Errorf("refusing to remove export: %w%s", err, auditSuffix)
		}
		boundHash := p.ApprovedHash
		intent, err := s.emitRequiredActionIntent(approver, "remove_export", p.ID, boundHash, opts.ForceDrift)
		if err != nil {
			return err
		}
		if s.afterIntentHook != nil {
			if hookErr := s.afterIntentHook("remove_export", p); hookErr != nil {
				return hookErr
			}
		}
		recheck, err := ComputeProposalContentHash(*p)
		if err != nil {
			return err
		}
		if recheck != boundHash {
			s.emitRequiredActionCompletion(approver, AuditEventProposalIntegrityDenied, AuditOutcomeDenied, p.ID, recheck, "hash_changed_after_intent", opts.ForceDrift, intent)
			return fmt.Errorf("proposal %s content changed after audit intent; refusing remove-export (EB-2/M-2)", p.ID)
		}

		configDir := filepath.Dir(s.path)
		var rmErr error
		switch p.Target {
		case ExportTargetSystemd:
			summary, rmErr = removeSystemdExport(ctx, *p, opts)
		case ExportTargetCrontab:
			summary, rmErr = removeCrontabExport(ctx, *p, opts, configDir)
		case ExportTargetK8sYAML:
			summary, rmErr = removeK8sYAMLExport(ctx, *p, opts)
		default:
			rmErr = ValidateExportTarget(p.Target)
		}
		if rmErr != nil {
			s.emitRequiredActionCompletion(approver, AuditEventProposalExportRemoved, AuditOutcomeFailure, p.ID, boundHash, "remove_failed", opts.ForceDrift, intent)
			return rmErr
		}

		now := s.now()
		p.State = ProposalWithdrawn
		p.ApprovedHash = ""
		p.ApprovedAt = nil
		p.Export = nil
		appendAudit(p, ProposalAuditEvent{
			Timestamp:   now,
			Action:      "export_removed",
			Actor:       approver.Actor(),
			ContentHash: p.ContentHash,
			Detail:      summary,
		})
		if err := s.saveLocked(ps); err != nil {
			return err
		}
		if s.afterSaveHook != nil {
			_ = s.afterSaveHook("remove_export")
		}
		updated = *p
		reason := ""
		if opts.ForceDrift {
			reason = "force_drift"
		}
		s.emitRequiredActionCompletion(approver, AuditEventProposalExportRemoved, AuditOutcomeSuccess, p.ID, boundHash, reason, opts.ForceDrift, intent)
		return nil
	})
	return updated, summary, err
}

// LoadExportedProposalJobs loads read-only projected JobSpecs for exported
// proposals that have no live local OS scheduler provider (k8s_yaml file
// exports only). Exported systemd timers and user crontab blocks are read live
// by SystemdProvider and CronProvider directly, preventing phantom duplicates
// or stale projected entries when artifacts are modified or removed externally.
func LoadExportedProposalJobs(proposalsPath string) ([]JobSpec, []string) {
	return LoadExportedProposalJobsContext(context.Background(), proposalsPath)
}

// LoadExportedProposalJobsContext is like LoadExportedProposalJobs but honors ctx.
// Strictly read-only (zero locks, zero audit writes) so crolendar-core --dump
// remains strictly zero-write even when proposals.json has quarantined entries.
func LoadExportedProposalJobsContext(ctx context.Context, proposalsPath string) ([]JobSpec, []string) {
	resolved, err := ResolveProposalsPath(proposalsPath)
	if err != nil {
		return nil, []string{fmt.Sprintf("proposals store path invalid: %s", SanitizeText(err.Error()))}
	}
	ps, warns, err := readProposalsStrictlyReadOnly(ctx, resolved)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, append(warns, fmt.Sprintf("proposals store unavailable: %s", SanitizeText(err.Error())))
	}
	var out []JobSpec
	for _, p := range ps {
		if p.State != ProposalExported || p.Export == nil {
			continue
		}
		// Live OS scheduler targets (systemd, crontab) are already loaded from
		// their authoritative OS sources by SystemdProvider and CronProvider.
		// Project only file-only k8s_yaml exports whose regular managed YAML file
		// still exists on disk and carries this proposal's Crolendar header marker
		// (if deleted or replaced with foreign content externally, do not project a
		// phantom job; Inbox still reports drift=missing/drifted).
		if p.Target != ExportTargetK8sYAML {
			continue
		}
		expectedPath, pathErr := expectedK8sExportPath(p)
		if pathErr != nil {
			continue
		}
		if !k8sExportFileHasManagedMarker(expectedPath, p.ID) {
			continue
		}
		j := p.Job
		j.Source = OwnJobsSource
		j.Owner = OwnJobsSource
		targetRef := "projected:k8s_yaml:" + expectedPath
		j.RawSourceRef = truncateUTF8Bytes(SanitizeText(targetRef), maxJobSpecRawSourceRefBytes)
		out = append(out, j)
	}
	return out, warns
}

func k8sExportFileHasManagedMarker(path, proposalID string) bool {
	f, err := openRegularFileReadOnly(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 256)
	n, _ := io.ReadFull(f, buf)
	if n == 0 {
		return false
	}
	head := string(buf[:n])
	if nl := strings.IndexByte(head, '\n'); nl >= 0 {
		head = head[:nl]
	}
	return strings.TrimRight(head, "\r") == k8sYAMLMarker(proposalID)
}

// redactProposalFailureError strips the proposal command (exact, whitespace-normalized,
// crontab/systemd-escaped, truncated prefixes, and inline secret fragments) from an
// export error before persisting into ExportRecord.FailureError.
func redactProposalFailureError(rawErr, rawCommand string) string {
	msg := SanitizeText(rawErr)
	cmdClean := strings.TrimSpace(SanitizeText(rawCommand))
	if cmdClean == "" {
		return scrubCronCommandForMCP(msg)
	}
	candidates := []string{
		cmdClean,
		strings.Join(strings.Fields(cmdClean), " "),
		escapeCrontabCommand(cmdClean),
		escapeSystemdExecArg(cmdClean),
		escapeSystemdUnitValue(cmdClean),
	}
	// Catch truncated command echoes (e.g. first 24+ chars of a long command).
	if len(cmdClean) >= 24 {
		candidates = append(candidates, cmdClean[:24])
	}
	for _, cand := range candidates {
		if len(cand) >= 4 {
			msg = strings.ReplaceAll(msg, cand, "[command redacted]")
		}
	}
	// Redact individual sensitive tokens/values from the command (secrets/tokens/URLs).
	for _, tok := range splitShellTokens(cmdClean) {
		unq := stripOuterQuotes(tok)
		if len(unq) < 4 {
			continue
		}
		if scrubbed := scrubCronCommandForMCP(tok); scrubbed != tok {
			msg = strings.ReplaceAll(msg, tok, "[command redacted]")
			msg = strings.ReplaceAll(msg, unq, "[command redacted]")
			if eq := strings.IndexByte(unq, '='); eq > 0 && eq+1 < len(unq) {
				if val := unq[eq+1:]; len(val) >= 4 {
					msg = strings.ReplaceAll(msg, val, "[REDACTED]")
				}
			}
			if colon := strings.IndexByte(unq, ':'); colon > 0 && colon+1 < len(unq) {
				if val := strings.TrimSpace(unq[colon+1:]); len(val) >= 4 {
					msg = strings.ReplaceAll(msg, val, "[REDACTED]")
				}
			}
		}
	}
	// Scrub any remaining bearer/URL/token fragments in the error text itself.
	return scrubCronCommandForMCP(msg)
}
