package core

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// SecurityAuditSchemaVersion is the versioned envelope schema for
	// ${XDG_CONFIG_HOME:-~/.config}/crolendar/security_audit.jsonl (Dread Ledger Wave 0).
	SecurityAuditSchemaVersion = 1

	securityAuditFilename     = "security_audit.jsonl"
	maxSecurityAuditBytes     = 1 << 20               // 1 MiB per file (rotates to .1)
	maxSecurityAuditLineBytes = 4096                  // hard cap on one encoded JSONL record
	maxSecurityAuditTailBytes = 16384                 // bounded tail read for hash-chain continuation
	maxSecurityAuditSeq       = (uint64(1) << 53) - 1 // sanity bound against forged u64-max tails (M-3)

	// SecurityAuditGenesisPrevHash is the prev_hash sentinel for sequence 1.
	SecurityAuditGenesisPrevHash = "genesis"
)

// Controlled severity enum (independent of wave priority and detection confidence).
const (
	AuditSeverityInfo  = "INFO"
	AuditSeverityWarn  = "WARN"
	AuditSeverityError = "ERROR"
)

// Controlled outcome enum bound to authoritative decision/commit boundaries.
const (
	AuditOutcomeAttempted  = "attempted"
	AuditOutcomeSuccess    = "success"
	AuditOutcomeDenied     = "denied"
	AuditOutcomeFailure    = "failure"
	AuditOutcomeRolledBack = "rolled_back"
	AuditOutcomeUnknown    = "unknown"
)

// Controlled verified transport/channel enum (never caller-supplied untrusted input).
const (
	AuditChannelCLI    = "cli"
	AuditChannelTUI    = "tui"
	AuditChannelMCP    = "mcp"
	AuditChannelCore   = "core"
	AuditChannelInbox  = "inbox"
	AuditChannelSystem = "system"
)

// Controlled context_status markers when optional context is omitted or invalid.
const (
	AuditContextOmitted = "optional_context_omitted"
	AuditContextInvalid = "optional_context_invalid"
)

// Stable Wave 0 application event catalog.
const (
	AuditEventLogRotated              = "audit.log_rotated"
	AuditEventTailRecovered           = "audit.tail_recovered"
	AuditEventProposalCreated         = "proposal.created"
	AuditEventProposalActionIntent    = "proposal.action_intent"
	AuditEventProposalApproved        = "proposal.approved"
	AuditEventProposalExported        = "proposal.exported"
	AuditEventProposalExportFailed    = "proposal.export_failed"
	AuditEventProposalRejected        = "proposal.rejected"
	AuditEventProposalWithdrawn       = "proposal.withdrawn"
	AuditEventProposalExportRemoved   = "proposal.export_removed"
	AuditEventProposalK8sOutputSet    = "proposal.k8s_output_set"
	AuditEventProposalIntegrityDenied = "proposal.integrity_denied"
	AuditEventProposalQuarantined     = "proposal.quarantined"
	AuditEventCLITTYDenied            = "cli.tty_denied"
	AuditEventConfigWritePaused       = "config.write_paused"
	AuditEventSSHPollFailed           = "ssh.poll_failed"
	AuditEventMCPToolCalled           = "mcp.tool_called"
	AuditEventSigningKeyCreated       = "signing.key_created"
	AuditEventSigningKeyRotated       = "signing.key_rotated"
	AuditEventSigningUnlockFailed     = "signing.unlock_failed"
	AuditEventSigningLockedOut        = "signing.locked_out"
	AuditEventSigningApprovalSigned   = "signing.approval_signed"
	AuditEventCentralApprovalConfig   = "central_approval.config_updated"
	AuditEventSignedApprovalDenied    = "proposal.signed_denied"
	AuditEventK8sPreUse               = "k8s.preuse_decision"
)

type auditEventPolicy struct {
	AuditRequired   bool
	DefaultSeverity string
}

var securityAuditCatalog = map[string]auditEventPolicy{
	AuditEventLogRotated:              {AuditRequired: true, DefaultSeverity: AuditSeverityInfo},
	AuditEventTailRecovered:           {AuditRequired: true, DefaultSeverity: AuditSeverityWarn},
	AuditEventProposalCreated:         {AuditRequired: true, DefaultSeverity: AuditSeverityInfo},
	AuditEventProposalActionIntent:    {AuditRequired: true, DefaultSeverity: AuditSeverityInfo},
	AuditEventProposalApproved:        {AuditRequired: true, DefaultSeverity: AuditSeverityInfo},
	AuditEventProposalExported:        {AuditRequired: true, DefaultSeverity: AuditSeverityInfo},
	AuditEventProposalExportFailed:    {AuditRequired: true, DefaultSeverity: AuditSeverityWarn},
	AuditEventProposalRejected:        {AuditRequired: true, DefaultSeverity: AuditSeverityInfo},
	AuditEventProposalWithdrawn:       {AuditRequired: true, DefaultSeverity: AuditSeverityInfo},
	AuditEventProposalExportRemoved:   {AuditRequired: true, DefaultSeverity: AuditSeverityInfo},
	AuditEventProposalK8sOutputSet:    {AuditRequired: true, DefaultSeverity: AuditSeverityInfo},
	AuditEventProposalIntegrityDenied: {AuditRequired: true, DefaultSeverity: AuditSeverityWarn},
	AuditEventProposalQuarantined:     {AuditRequired: true, DefaultSeverity: AuditSeverityWarn},
	AuditEventCLITTYDenied:            {AuditRequired: true, DefaultSeverity: AuditSeverityWarn},
	AuditEventConfigWritePaused:       {AuditRequired: true, DefaultSeverity: AuditSeverityWarn},
	AuditEventSSHPollFailed:           {AuditRequired: true, DefaultSeverity: AuditSeverityWarn},
	AuditEventMCPToolCalled:           {AuditRequired: false, DefaultSeverity: AuditSeverityInfo},
	AuditEventSigningKeyCreated:       {AuditRequired: true, DefaultSeverity: AuditSeverityInfo},
	AuditEventSigningKeyRotated:       {AuditRequired: true, DefaultSeverity: AuditSeverityWarn},
	AuditEventSigningUnlockFailed:     {AuditRequired: true, DefaultSeverity: AuditSeverityWarn},
	AuditEventSigningLockedOut:        {AuditRequired: true, DefaultSeverity: AuditSeverityError},
	AuditEventSigningApprovalSigned:   {AuditRequired: true, DefaultSeverity: AuditSeverityInfo},
	AuditEventCentralApprovalConfig:   {AuditRequired: true, DefaultSeverity: AuditSeverityInfo},
	AuditEventSignedApprovalDenied:    {AuditRequired: true, DefaultSeverity: AuditSeverityWarn},
	AuditEventK8sPreUse:               {AuditRequired: true, DefaultSeverity: AuditSeverityInfo},
}

// SecurityAuditRecord is the strictly allowlisted, versioned Wave 0 security
// audit JSONL envelope. There is intentionally no arbitrary metadata map, and
// raw commands, secrets, tokens, or subprocess stderr are never accepted.
type SecurityAuditRecord struct {
	SchemaVersion          int    `json:"schema_version"`
	EventID                string `json:"event_id"`
	Seq                    uint64 `json:"seq"`
	Timestamp              string `json:"timestamp"`
	Event                  string `json:"event"`
	Severity               string `json:"severity"`
	Outcome                string `json:"outcome"`
	SecurityRelevant       bool   `json:"security_relevant"`
	AuditRequired          bool   `json:"audit_required"`
	Channel                string `json:"channel"`
	OSUser                 string `json:"os_user"`
	ClientLabel            string `json:"client_label,omitempty"`
	ClientLabelUnverified  bool   `json:"client_label_unverified,omitempty"`
	TargetRef              string `json:"target_ref,omitempty"`
	ReasonCode             string `json:"reason_code,omitempty"`
	ForceDrift             bool   `json:"force_drift,omitempty"`
	ContentHashPrefix      string `json:"content_hash_prefix,omitempty"`
	ProposalHash           string `json:"proposal_hash,omitempty"`
	ApproverKeyFingerprint string `json:"approver_key_fingerprint,omitempty"`
	ApprovalExpiresAt      string `json:"approval_expires_at,omitempty"`
	IntentSeq              uint64 `json:"intent_seq,omitempty"`
	IntentHash             string `json:"intent_hash,omitempty"`
	ContextStatus          string `json:"context_status,omitempty"`
	RotatedTo              string `json:"rotated_to,omitempty"`
	PreviousBytes          int64  `json:"previous_bytes,omitempty"`
	PrevHash               string `json:"prev_hash"`
	EntryHash              string `json:"entry_hash"`
}

// SecurityAuditInput supplies allowlisted fields for one security audit event.
// Verified fields (OSUser, AuditRequired, EventID, Seq, PrevHash, EntryHash,
// Timestamp) are populated exclusively by the logger.
type SecurityAuditInput struct {
	Event                  string
	Severity               string // optional override within controlled enum
	Outcome                string
	Channel                string // verified transport channel
	ClientLabel            string // optional self-asserted MCP client name (always flagged unverified)
	TargetRef              string // opaque non-secret identifier (e.g. proposal:<id>, host:<alias>, tool:<name>)
	ReasonCode             string // fixed snake_case reason code
	ForceDrift             bool
	ContentHashPrefix      string // non-secret proposal content hash prefix (12 hex chars max)
	ProposalHash           string // full 64-char SHA-256 proposal content hash for intent/completion binding
	ApproverKeyFingerprint string // optional canonical SHA256:<b64> signing key fingerprint (never private key or PIN)
	ApprovalExpiresAt      string // optional UTC RFC3339 signed approval expiry timestamp
	IntentSeq              uint64 // sequence number of correlated proposal.action_intent record
	IntentHash             string // entry_hash of correlated proposal.action_intent record
	OptionalInvalid        bool   // true when caller rejected malformed optional context
}

// SecurityAuditHealthSnapshot exposes independent, non-recursive counters for
// audit sink failures, drops, and schema errors (Dread Ledger Wave 0).
type SecurityAuditHealthSnapshot struct {
	Written       uint64
	WriteErrors   uint64
	Dropped       uint64
	SchemaErrors  uint64
	LastErrorCode string
}

// SecurityAuditLogger writes hash-chained, allowlisted security audit records
// to a private local JSONL file with bounded locking and independent health
// counters.
type SecurityAuditLogger struct {
	pathOverride string
	maxFileBytes int64
	nowFn        func() time.Time
	osUserFn     func() string

	mu            sync.Mutex
	written       atomic.Uint64
	writeErrors   atomic.Uint64
	dropped       atomic.Uint64
	schemaErrors  atomic.Uint64
	lastErrorCode atomic.Value // string
}

var (
	defaultAuditLoggerMu sync.RWMutex
	defaultAuditLogger   = NewSecurityAuditLogger("")
)

// NewSecurityAuditLogger constructs a Wave 0 security audit logger targeting
// pathOverride (or ResolveSecurityAuditPath() dynamically when empty).
func NewSecurityAuditLogger(pathOverride string) *SecurityAuditLogger {
	return &SecurityAuditLogger{
		pathOverride: strings.TrimSpace(pathOverride),
		maxFileBytes: maxSecurityAuditBytes,
		nowFn:        func() time.Time { return time.Now().UTC() },
		osUserFn:     currentAuditOSUser,
	}
}

// DefaultSecurityAuditLogger returns the process-wide Wave 0 security audit logger.
func DefaultSecurityAuditLogger() *SecurityAuditLogger {
	defaultAuditLoggerMu.RLock()
	l := defaultAuditLogger
	defaultAuditLoggerMu.RUnlock()
	return l
}

// SetDefaultSecurityAuditLogger replaces the default logger (primarily for
// isolated tests) and returns the previous logger.
func SetDefaultSecurityAuditLogger(l *SecurityAuditLogger) *SecurityAuditLogger {
	defaultAuditLoggerMu.Lock()
	prev := defaultAuditLogger
	if l == nil {
		l = NewSecurityAuditLogger("")
	}
	defaultAuditLogger = l
	defaultAuditLoggerMu.Unlock()
	return prev
}

// ResolveSecurityAuditPath resolves ${XDG_CONFIG_HOME:-~/.config}/crolendar/security_audit.jsonl.
func ResolveSecurityAuditPath(override string) (string, error) {
	if clean := strings.TrimSpace(override); clean != "" {
		return filepath.Clean(clean), nil
	}
	cfgPath, err := ResolveConfigPath("")
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(cfgPath), securityAuditFilename), nil
}

// EmitSecurityAudit records a Wave 0 event via the default logger and returns
// any persistence error so callers never silently discard audit failures (M-2).
func EmitSecurityAudit(in SecurityAuditInput) error {
	return DefaultSecurityAuditLogger().Emit(in)
}

// Health returns a point-in-time snapshot of non-recursive audit sink counters.
func (l *SecurityAuditLogger) Health() SecurityAuditHealthSnapshot {
	if l == nil {
		return SecurityAuditHealthSnapshot{}
	}
	code, _ := l.lastErrorCode.Load().(string)
	return SecurityAuditHealthSnapshot{
		Written:       l.written.Load(),
		WriteErrors:   l.writeErrors.Load(),
		Dropped:       l.dropped.Load(),
		SchemaErrors:  l.schemaErrors.Load(),
		LastErrorCode: code,
	}
}

func (l *SecurityAuditLogger) recordErr(code string, schemaErr bool) {
	if schemaErr {
		l.schemaErrors.Add(1)
	} else {
		l.writeErrors.Add(1)
	}
	l.dropped.Add(1)
	l.lastErrorCode.Store(code)
}

// Path returns the resolved security_audit.jsonl path targeted by this logger.
func (l *SecurityAuditLogger) Path() (string, error) {
	if l == nil {
		return "", errors.New("security audit logger is nil")
	}
	return ResolveSecurityAuditPath(l.pathOverride)
}

// Emit validates, sanitizes, chains, and durably appends one Wave 0 security
// audit event. Returns a safe bounded error if persistence failed, while
// updating non-recursive health counters.
func (l *SecurityAuditLogger) Emit(in SecurityAuditInput) error {
	_, err := l.EmitWithResult(in)
	return err
}

// EmitWithResult validates, sanitizes, chains, and durably appends one Wave 0
// security audit event and returns the persisted record (including assigned Seq
// and EntryHash) for intent-to-completion correlation.
func (l *SecurityAuditLogger) EmitWithResult(in SecurityAuditInput) (SecurityAuditRecord, error) {
	if l == nil {
		return SecurityAuditRecord{}, errors.New("security audit logger is nil")
	}
	path, err := ResolveSecurityAuditPath(l.pathOverride)
	if err != nil {
		l.recordErr("path_resolve_failed", false)
		return SecurityAuditRecord{}, fmt.Errorf("resolve security audit path: %w", err)
	}

	rec, err := l.prepareRecord(in)
	if err != nil {
		l.recordErr("schema_invalid", true)
		return SecurityAuditRecord{}, err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	maxBytes := l.maxFileBytes
	if maxBytes <= 0 {
		maxBytes = maxSecurityAuditBytes
	}
	persisted, err := l.appendChained(path, rec, maxBytes)
	if err != nil {
		l.recordErr(classifyAuditSinkError(err), false)
		return SecurityAuditRecord{}, err
	}
	l.written.Add(1)
	return persisted, nil
}

func (l *SecurityAuditLogger) prepareRecord(in SecurityAuditInput) (SecurityAuditRecord, error) {
	policy, ok := securityAuditCatalog[in.Event]
	if !ok {
		return SecurityAuditRecord{}, fmt.Errorf("unknown security audit event %q", SanitizeText(in.Event))
	}
	outcome := normalizeAuditOutcome(in.Outcome)
	if outcome == "" {
		return SecurityAuditRecord{}, fmt.Errorf("invalid security audit outcome %q", SanitizeText(in.Outcome))
	}
	channel := normalizeAuditChannel(in.Channel)
	if channel == "" {
		return SecurityAuditRecord{}, fmt.Errorf("invalid security audit channel %q", SanitizeText(in.Channel))
	}
	severity := normalizeAuditSeverity(in.Severity)
	if severity == "" {
		severity = policy.DefaultSeverity
	}

	now := time.Now().UTC()
	if l.nowFn != nil {
		now = l.nowFn().UTC()
	}
	osUser := "unknown"
	if l.osUserFn != nil {
		if u := sanitizeAuditToken(l.osUserFn(), 64); u != "" {
			osUser = u
		}
	}

	contextStatus := ""
	if in.OptionalInvalid {
		contextStatus = AuditContextInvalid
	}

	clientLabel := sanitizeAuditField(in.ClientLabel, 128)
	if clientLabel != "" && looksLikeSecretValue(clientLabel) {
		clientLabel = ""
		contextStatus = AuditContextInvalid
	}

	targetRef := sanitizeAuditField(in.TargetRef, 160)
	if targetRef != "" && looksLikeSecretValue(targetRef) {
		targetRef = ""
		contextStatus = AuditContextInvalid
	}

	reasonCode := sanitizeReasonCode(in.ReasonCode)
	if strings.TrimSpace(in.ReasonCode) != "" && reasonCode == "" {
		contextStatus = AuditContextInvalid
	}

	hashPrefix := sanitizeHexPrefix(in.ContentHashPrefix, 12)
	if strings.TrimSpace(in.ContentHashPrefix) != "" && hashPrefix == "" {
		contextStatus = AuditContextInvalid
	}

	proposalHash := strings.ToLower(strings.TrimSpace(in.ProposalHash))
	if proposalHash != "" && !isValidSHA256Hex(proposalHash) {
		return SecurityAuditRecord{}, errors.New("invalid proposal_hash format (expected 64-char SHA-256 hex)")
	}
	intentHash := strings.ToLower(strings.TrimSpace(in.IntentHash))
	if (in.IntentSeq != 0) != (intentHash != "") {
		return SecurityAuditRecord{}, errors.New("intent_seq and intent_hash must be provided together")
	}
	if intentHash != "" && !isValidSHA256Hex(intentHash) {
		return SecurityAuditRecord{}, errors.New("invalid intent_hash format (expected 64-char SHA-256 hex)")
	}
	approverKeyFP := strings.TrimSpace(in.ApproverKeyFingerprint)
	if approverKeyFP != "" && !IsValidKeyFingerprint(approverKeyFP) {
		approverKeyFP = ""
		contextStatus = AuditContextInvalid
	}
	approvalExpiresAt := strings.TrimSpace(in.ApprovalExpiresAt)
	if approvalExpiresAt != "" {
		if _, err := parseStrictUTCApprovalTime(approvalExpiresAt); err != nil {
			approvalExpiresAt = ""
			contextStatus = AuditContextInvalid
		}
	}

	rec := SecurityAuditRecord{
		SchemaVersion:          SecurityAuditSchemaVersion,
		EventID:                newSecurityAuditEventID(),
		Timestamp:              now.Format(time.RFC3339Nano),
		Event:                  in.Event,
		Severity:               severity,
		Outcome:                outcome,
		SecurityRelevant:       true,
		AuditRequired:          policy.AuditRequired,
		Channel:                channel,
		OSUser:                 osUser,
		ClientLabel:            clientLabel,
		ClientLabelUnverified:  clientLabel != "",
		TargetRef:              targetRef,
		ReasonCode:             reasonCode,
		ForceDrift:             in.ForceDrift,
		ContentHashPrefix:      hashPrefix,
		ProposalHash:           proposalHash,
		ApproverKeyFingerprint: approverKeyFP,
		ApprovalExpiresAt:      approvalExpiresAt,
		IntentSeq:              in.IntentSeq,
		IntentHash:             intentHash,
		ContextStatus:          contextStatus,
	}
	return rec, nil
}

func finalizeSecurityAuditLine(rec SecurityAuditRecord, seq uint64, prevHash string) (SecurityAuditRecord, []byte, error) {
	if seq == 0 || seq >= maxSecurityAuditSeq {
		return SecurityAuditRecord{}, nil, fmt.Errorf("security audit sequence %d exceeds valid range [1, %d); archive and rotate manually", seq, maxSecurityAuditSeq)
	}
	rec.Seq = seq
	rec.PrevHash = prevHash
	rec.EntryHash = ""

	raw, err := encodeAndHashRecord(&rec)
	if err != nil {
		return SecurityAuditRecord{}, nil, err
	}
	if len(raw) <= maxSecurityAuditLineBytes {
		return rec, raw, nil
	}

	// Wave 0 contract: never truncate serialized JSON bytes or drop required
	// envelope fields. Omit optional context cleanly and set context_status.
	rec.ClientLabel = ""
	rec.ClientLabelUnverified = false
	rec.TargetRef = ""
	rec.ReasonCode = ""
	rec.ContentHashPrefix = ""
	rec.ContextStatus = AuditContextOmitted
	rec.EntryHash = ""

	raw, err = encodeAndHashRecord(&rec)
	if err != nil {
		return SecurityAuditRecord{}, nil, err
	}
	if len(raw) > maxSecurityAuditLineBytes {
		return SecurityAuditRecord{}, nil, errors.New("minimal security audit envelope exceeds line byte cap")
	}
	return rec, raw, nil
}

func encodeAndHashRecord(rec *SecurityAuditRecord) ([]byte, error) {
	rec.EntryHash = ""
	unsigned, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("encode security audit record: %w", err)
	}
	sum := sha256.Sum256(unsigned)
	rec.EntryHash = hex.EncodeToString(sum[:])
	signed, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("encode hashed security audit record: %w", err)
	}
	return append(signed, '\n'), nil
}

func buildSecurityAuditRotationTombstone(backupName string, prevBytes int64, seq uint64, prevHash string, now time.Time, osUser string) (SecurityAuditRecord, []byte, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if osUser == "" {
		osUser = "unknown"
	}
	tomb := SecurityAuditRecord{
		SchemaVersion:    SecurityAuditSchemaVersion,
		EventID:          newSecurityAuditEventID(),
		Timestamp:        now.Format(time.RFC3339Nano),
		Event:            AuditEventLogRotated,
		Severity:         AuditSeverityInfo,
		Outcome:          AuditOutcomeSuccess,
		SecurityRelevant: true,
		AuditRequired:    true,
		Channel:          AuditChannelSystem,
		OSUser:           osUser,
		RotatedTo:        sanitizeAuditField(backupName, 128),
		PreviousBytes:    prevBytes,
	}
	return finalizeSecurityAuditLine(tomb, seq, prevHash)
}

func buildSecurityAuditTailRecovery(seq uint64, prevHash string, now time.Time, osUser string) (SecurityAuditRecord, []byte, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if osUser == "" {
		osUser = "unknown"
	}
	rec := SecurityAuditRecord{
		SchemaVersion:    SecurityAuditSchemaVersion,
		EventID:          newSecurityAuditEventID(),
		Timestamp:        now.Format(time.RFC3339Nano),
		Event:            AuditEventTailRecovered,
		Severity:         AuditSeverityWarn,
		Outcome:          AuditOutcomeSuccess,
		SecurityRelevant: true,
		AuditRequired:    true,
		Channel:          AuditChannelSystem,
		OSUser:           osUser,
		ReasonCode:       "torn_tail_truncated",
	}
	return finalizeSecurityAuditLine(rec, seq, prevHash)
}

type securityAuditTailState struct {
	lastSeq             uint64
	lastHash            string
	hasRecords          bool
	needsLeadingNewline bool
	torn                bool
	truncateToSize      int64
}

func validateTailAuditRecord(line []byte) (SecurityAuditRecord, error) {
	var rec SecurityAuditRecord
	if err := decodeStrictSecurityAuditRecord(line, &rec); err != nil {
		return SecurityAuditRecord{}, fmt.Errorf("existing security audit tail is corrupt: %w", err)
	}
	if err := validateSecurityAuditRecordSemantics(rec); err != nil {
		return SecurityAuditRecord{}, fmt.Errorf("existing security audit tail is corrupt: %w", err)
	}
	wantHash, err := computeExpectedEntryHash(rec)
	if err != nil {
		return SecurityAuditRecord{}, fmt.Errorf("existing security audit tail is corrupt: %w", err)
	}
	if rec.EntryHash != wantHash {
		return SecurityAuditRecord{}, errors.New("existing security audit tail is corrupt: entry_hash mismatch")
	}
	return rec, nil
}

func findLastNonEmptyLine(buf []byte) []byte {
	lines := bytes.Split(buf, []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) > 0 {
			return line
		}
	}
	return nil
}

// inspectSecurityAuditTail validates the tail of an audit file before chaining
// onto it (M-3):
//   - Complete newline-terminated lines must decode strictly, satisfy semantics
//     (including seq < maxSecurityAuditSeq), and match recomputed entry_hash.
//   - A valid final line missing its trailing newline sets needsLeadingNewline.
//   - A syntactically incomplete trailing line (torn partial write after a crash)
//     sets torn=true with truncateToSize pointing to the last intact newline,
//     after verifying the preceding complete record.
//   - Complete-but-forged JSON records (e.g. seq=2^64-1 or tampered entry_hash,
//     with or without trailing newline) are refused loudly as corrupt.
func inspectSecurityAuditTail(tail []byte, fileSize int64) (securityAuditTailState, error) {
	if fileSize == 0 || len(tail) == 0 {
		return securityAuditTailState{lastHash: SecurityAuditGenesisPrevHash}, nil
	}
	baseOffset := fileSize - int64(len(tail))
	if len(bytes.TrimSpace(tail)) == 0 {
		if baseOffset == 0 {
			return securityAuditTailState{lastHash: SecurityAuditGenesisPrevHash}, nil
		}
		return securityAuditTailState{}, errors.New("existing security audit tail is corrupt: blank tail window")
	}

	if tail[len(tail)-1] == '\n' {
		lastLine := findLastNonEmptyLine(tail)
		if len(lastLine) == 0 {
			return securityAuditTailState{lastHash: SecurityAuditGenesisPrevHash}, nil
		}
		rec, err := validateTailAuditRecord(lastLine)
		if err != nil {
			return securityAuditTailState{}, err
		}
		return securityAuditTailState{
			lastSeq:    rec.Seq,
			lastHash:   rec.EntryHash,
			hasRecords: true,
		}, nil
	}

	// File does not end with a newline.
	lastNL := bytes.LastIndexByte(tail, '\n')
	var finalSeg []byte
	if lastNL >= 0 {
		finalSeg = tail[lastNL+1:]
	} else {
		finalSeg = tail
	}
	finalTrim := bytes.TrimSpace(finalSeg)

	if len(finalTrim) == 0 {
		// Trailing horizontal whitespace after the last newline.
		prevLine := findLastNonEmptyLine(tail[:lastNL])
		if len(prevLine) == 0 {
			if baseOffset == 0 {
				return securityAuditTailState{lastHash: SecurityAuditGenesisPrevHash}, nil
			}
			return securityAuditTailState{}, errors.New("existing security audit tail is corrupt: missing preceding record")
		}
		rec, err := validateTailAuditRecord(prevLine)
		if err != nil {
			return securityAuditTailState{}, err
		}
		return securityAuditTailState{
			lastSeq:             rec.Seq,
			lastHash:            rec.EntryHash,
			hasRecords:          true,
			needsLeadingNewline: true,
		}, nil
	}

	// If the trailing non-newline-terminated line is a valid complete record,
	// normalize by prepending a newline before the next append.
	if rec, err := validateTailAuditRecord(finalTrim); err == nil {
		return securityAuditTailState{
			lastSeq:             rec.Seq,
			lastHash:            rec.EntryHash,
			hasRecords:          true,
			needsLeadingNewline: true,
		}, nil
	} else if json.Valid(finalTrim) {
		// Syntactically complete JSON that failed semantics or hash checks is a
		// forged/tampered record, never a torn write.
		return securityAuditTailState{}, err
	}

	// Syntactically incomplete trailing segment: treat as torn partial write
	// only if it fits within one audit line cap.
	if len(finalSeg) > maxSecurityAuditLineBytes || (lastNL == -1 && baseOffset > 0) {
		return securityAuditTailState{}, errors.New("existing security audit tail is corrupt: oversized unterminated line")
	}
	if lastNL == -1 {
		return securityAuditTailState{
			lastHash:       SecurityAuditGenesisPrevHash,
			torn:           true,
			truncateToSize: 0,
		}, nil
	}
	prevLine := findLastNonEmptyLine(tail[:lastNL])
	if len(prevLine) == 0 {
		if baseOffset == 0 {
			return securityAuditTailState{
				lastHash:       SecurityAuditGenesisPrevHash,
				torn:           true,
				truncateToSize: 0,
			}, nil
		}
		return securityAuditTailState{}, errors.New("existing security audit tail is corrupt: missing intact record before torn tail")
	}
	prevRec, err := validateTailAuditRecord(prevLine)
	if err != nil {
		return securityAuditTailState{}, err
	}
	return securityAuditTailState{
		lastSeq:        prevRec.Seq,
		lastHash:       prevRec.EntryHash,
		hasRecords:     true,
		torn:           true,
		truncateToSize: baseOffset + int64(lastNL) + 1,
	}, nil
}

// SecurityAuditVerifyResult summarizes a read-only hash-chain verification run.
type SecurityAuditVerifyResult struct {
	FilesChecked     int
	EventsVerified   int
	FirstSeq         uint64
	LastSeq          uint64
	LastHash         string
	TruncatedHistory bool // true when earliest retained record starts at an audit.log_rotated tombstone after an older .1 was overwritten
	OrphanIntents    int  // number of proposal.action_intent records in the verified window with no correlated completion record
}

// VerifySecurityAuditLog strictly parses and verifies the SHA-256 hash chain
// across the rotated .1 archive (if present) and the active security_audit.jsonl.
// Rejects unknown schema versions, unknown fields, duplicate JSON keys, invalid
// types, broken sequence numbers, and any prev_hash/entry_hash mismatch.
func VerifySecurityAuditLog(pathOverride string) (SecurityAuditVerifyResult, error) {
	path, err := ResolveSecurityAuditPath(pathOverride)
	if err != nil {
		return SecurityAuditVerifyResult{}, err
	}

	var files []string
	backupPath := path + ".1"
	if info, err := os.Lstat(backupPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return SecurityAuditVerifyResult{}, fmt.Errorf("refusing symlink or non-regular audit backup %s", filepath.Base(backupPath))
		}
		files = append(files, backupPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return SecurityAuditVerifyResult{}, fmt.Errorf("stat audit backup: %w", err)
	}

	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return SecurityAuditVerifyResult{}, fmt.Errorf("refusing symlink or non-regular audit log %s", filepath.Base(path))
		}
		files = append(files, path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return SecurityAuditVerifyResult{}, fmt.Errorf("stat audit log: %w", err)
	}

	if len(files) == 0 {
		return SecurityAuditVerifyResult{}, nil
	}

	type verifiedIntent struct {
		entryHash string
		action    string
		targetRef string
	}
	var res SecurityAuditVerifyResult
	expectedSeq := uint64(1)
	expectedPrev := SecurityAuditGenesisPrevHash
	seenAny := false
	intents := make(map[uint64]verifiedIntent)
	completedIntents := make(map[uint64]bool)

	for _, fpath := range files {
		data, err := readBoundedRegularFile(fpath, maxSecurityAuditBytes*2)
		if err != nil {
			return res, fmt.Errorf("read %s: %w", filepath.Base(fpath), err)
		}
		res.FilesChecked++
		rawLines := bytes.Split(data, []byte("\n"))
		for idx, rawLine := range rawLines {
			lineNo := idx + 1
			line := bytes.TrimSpace(rawLine)
			if len(line) == 0 {
				continue
			}
			var rec SecurityAuditRecord
			if err := decodeStrictSecurityAuditRecord(line, &rec); err != nil {
				return res, fmt.Errorf("%s:%d: %w", filepath.Base(fpath), lineNo, err)
			}
			if err := validateSecurityAuditRecordSemantics(rec); err != nil {
				return res, fmt.Errorf("%s:%d: %w", filepath.Base(fpath), lineNo, err)
			}

			// Verify entry_hash integrity before checking chain links.
			wantHash, err := computeExpectedEntryHash(rec)
			if err != nil {
				return res, fmt.Errorf("%s:%d: %w", filepath.Base(fpath), lineNo, err)
			}
			if rec.EntryHash != wantHash {
				return res, fmt.Errorf("%s:%d: entry_hash mismatch (record modified)", filepath.Base(fpath), lineNo)
			}

			if !seenAny {
				seenAny = true
				res.FirstSeq = rec.Seq
				if rec.Seq == 1 {
					if rec.PrevHash != SecurityAuditGenesisPrevHash {
						return res, fmt.Errorf("%s:%d: seq 1 must have prev_hash %q, got %q", filepath.Base(fpath), lineNo, SecurityAuditGenesisPrevHash, rec.PrevHash)
					}
				} else if rec.Event == AuditEventLogRotated && isValidSHA256Hex(rec.PrevHash) {
					// Earlier .1 archive was already rotated away; chain resumes cleanly from this tombstone.
					res.TruncatedHistory = true
				} else {
					return res, fmt.Errorf("%s:%d: chain starts at seq %d without genesis or rotation tombstone", filepath.Base(fpath), lineNo, rec.Seq)
				}
				expectedSeq = rec.Seq + 1
				expectedPrev = rec.EntryHash
			} else {
				if rec.Seq != expectedSeq {
					return res, fmt.Errorf("%s:%d: sequence break (expected seq %d, got %d)", filepath.Base(fpath), lineNo, expectedSeq, rec.Seq)
				}
				if rec.PrevHash != expectedPrev {
					return res, fmt.Errorf("%s:%d: prev_hash chain break at seq %d", filepath.Base(fpath), lineNo, rec.Seq)
				}
				expectedSeq = rec.Seq + 1
				expectedPrev = rec.EntryHash
			}
			if rec.Event == AuditEventProposalActionIntent {
				intents[rec.Seq] = verifiedIntent{
					entryHash: rec.EntryHash,
					action:    rec.ReasonCode,
					targetRef: rec.TargetRef,
				}
			}
			if isIntentCompletionEvent(rec.Event) && rec.IntentSeq == 0 {
				return res, fmt.Errorf("%s:%d: completion event %q missing required intent_seq/intent_hash", filepath.Base(fpath), lineNo, rec.Event)
			}
			if rec.IntentSeq > 0 {
				if completedIntents[rec.IntentSeq] {
					return res, fmt.Errorf("%s:%d: duplicate completion referencing intent_seq=%d", filepath.Base(fpath), lineNo, rec.IntentSeq)
				}
				if rec.IntentSeq >= res.FirstSeq {
					wantIntent, ok := intents[rec.IntentSeq]
					if !ok || wantIntent.entryHash != rec.IntentHash {
						return res, fmt.Errorf("%s:%d: intent reference mismatch for intent_seq=%d", filepath.Base(fpath), lineNo, rec.IntentSeq)
					}
					if wantIntent.targetRef != "" && rec.TargetRef != wantIntent.targetRef {
						return res, fmt.Errorf("%s:%d: completion target_ref %q does not match intent target_ref %q", filepath.Base(fpath), lineNo, rec.TargetRef, wantIntent.targetRef)
					}
					if !isExpectedCompletionForIntentAction(wantIntent.action, rec.Event) {
						return res, fmt.Errorf("%s:%d: event %q is not a valid completion for intent action %q", filepath.Base(fpath), lineNo, rec.Event, wantIntent.action)
					}
				}
				completedIntents[rec.IntentSeq] = true
			}
			res.EventsVerified++
			res.LastSeq = rec.Seq
			res.LastHash = rec.EntryHash
		}
	}
	for seq := range intents {
		if !completedIntents[seq] {
			res.OrphanIntents++
		}
	}
	return res, nil
}

func isIntentCompletionEvent(event string) bool {
	switch event {
	case AuditEventProposalApproved,
		AuditEventProposalExported,
		AuditEventProposalExportFailed,
		AuditEventProposalExportRemoved,
		AuditEventProposalK8sOutputSet,
		AuditEventProposalRejected,
		AuditEventProposalWithdrawn:
		return true
	default:
		return false
	}
}

func isExpectedCompletionForIntentAction(action, event string) bool {
	if event == AuditEventProposalIntegrityDenied {
		return true
	}
	switch action {
	case "approve":
		return event == AuditEventProposalApproved
	case "export":
		return event == AuditEventProposalExported || event == AuditEventProposalExportFailed
	case "remove_export":
		return event == AuditEventProposalExportRemoved
	case "set_k8s_output":
		return event == AuditEventProposalK8sOutputSet
	case "reject":
		return event == AuditEventProposalRejected
	case "withdraw":
		return event == AuditEventProposalWithdrawn
	default:
		return false
	}
}

func decodeStrictSecurityAuditRecord(line []byte, out *SecurityAuditRecord) error {
	if len(line) > maxSecurityAuditLineBytes {
		return fmt.Errorf("record exceeds %d-byte cap", maxSecurityAuditLineBytes)
	}
	if err := rejectDuplicateJSONKeys(line, 8); err != nil {
		return fmt.Errorf("invalid audit JSON: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("strict audit decode failed: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing tokens in audit JSONL line")
	}
	return nil
}

func validateSecurityAuditRecordSemantics(rec SecurityAuditRecord) error {
	if rec.SchemaVersion != SecurityAuditSchemaVersion {
		return fmt.Errorf("unsupported schema_version %d (expected %d)", rec.SchemaVersion, SecurityAuditSchemaVersion)
	}
	if !strings.HasPrefix(rec.EventID, "sec-") || len(rec.EventID) < 12 {
		return errors.New("invalid event_id")
	}
	if rec.Seq == 0 || rec.Seq >= maxSecurityAuditSeq {
		return fmt.Errorf("seq %d out of valid range [1, %d)", rec.Seq, maxSecurityAuditSeq)
	}
	if _, err := time.Parse(time.RFC3339Nano, rec.Timestamp); err != nil {
		return errors.New("invalid UTC RFC3339 timestamp")
	}
	policy, ok := securityAuditCatalog[rec.Event]
	if !ok {
		return fmt.Errorf("unknown event %q", SanitizeText(rec.Event))
	}
	if normalizeAuditSeverity(rec.Severity) == "" {
		return fmt.Errorf("invalid severity %q", SanitizeText(rec.Severity))
	}
	if normalizeAuditOutcome(rec.Outcome) == "" {
		return fmt.Errorf("invalid outcome %q", SanitizeText(rec.Outcome))
	}
	if !rec.SecurityRelevant {
		return errors.New("security_relevant must be true")
	}
	if rec.AuditRequired != policy.AuditRequired {
		return errors.New("audit_required does not match event catalog policy")
	}
	if normalizeAuditChannel(rec.Channel) == "" {
		return fmt.Errorf("invalid channel %q", SanitizeText(rec.Channel))
	}
	if strings.TrimSpace(rec.OSUser) == "" {
		return errors.New("os_user must not be empty")
	}
	if rec.ClientLabel != "" && !rec.ClientLabelUnverified {
		return errors.New("client_label must set client_label_unverified=true")
	}
	if rec.ClientLabel == "" && rec.ClientLabelUnverified {
		return errors.New("client_label_unverified set without client_label")
	}
	if rec.ContextStatus != "" && rec.ContextStatus != AuditContextOmitted && rec.ContextStatus != AuditContextInvalid {
		return fmt.Errorf("invalid context_status %q", SanitizeText(rec.ContextStatus))
	}
	if rec.ProposalHash != "" && !isValidSHA256Hex(rec.ProposalHash) {
		return errors.New("invalid proposal_hash format")
	}
	if rec.ApproverKeyFingerprint != "" && !IsValidKeyFingerprint(rec.ApproverKeyFingerprint) {
		return errors.New("invalid approver_key_fingerprint format")
	}
	if rec.ApprovalExpiresAt != "" {
		if _, err := parseStrictUTCApprovalTime(rec.ApprovalExpiresAt); err != nil {
			return errors.New("invalid approval_expires_at format")
		}
	}
	if (rec.IntentSeq != 0) != (rec.IntentHash != "") {
		return errors.New("intent_seq and intent_hash must both be set or both omitted")
	}
	if rec.IntentSeq != 0 {
		if rec.IntentSeq >= rec.Seq {
			return fmt.Errorf("intent_seq %d must precede record seq %d", rec.IntentSeq, rec.Seq)
		}
		if !isValidSHA256Hex(rec.IntentHash) {
			return errors.New("invalid intent_hash format")
		}
	}
	if rec.Event == AuditEventProposalActionIntent {
		if rec.Outcome != AuditOutcomeAttempted {
			return fmt.Errorf("proposal.action_intent must have outcome %q, got %q", AuditOutcomeAttempted, SanitizeText(rec.Outcome))
		}
		if rec.ReasonCode == "" || !strings.HasPrefix(rec.TargetRef, "proposal:") || !isValidSHA256Hex(rec.ProposalHash) {
			return errors.New("proposal.action_intent must bind action reason_code, proposal target_ref, and proposal_hash")
		}
	}
	if rec.PrevHash != SecurityAuditGenesisPrevHash && !isValidSHA256Hex(rec.PrevHash) {
		return errors.New("invalid prev_hash format")
	}
	if !isValidSHA256Hex(rec.EntryHash) {
		return errors.New("invalid entry_hash format")
	}
	return nil
}

func computeExpectedEntryHash(rec SecurityAuditRecord) (string, error) {
	copyRec := rec
	copyRec.EntryHash = ""
	unsigned, err := json.Marshal(&copyRec)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(unsigned)
	return hex.EncodeToString(sum[:]), nil
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	f, err := openAuditFileReadOnlyNonBlock(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("audit file exceeds %d-byte verification limit", maxBytes)
	}
	return data, nil
}

func newSecurityAuditEventID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		sum := sha256.Sum256([]byte(strconv.FormatInt(time.Now().UnixNano(), 10)))
		return "sec-" + hex.EncodeToString(sum[:12])
	}
	return "sec-" + hex.EncodeToString(b[:])
}

func currentAuditOSUser() string {
	if u, err := user.Current(); err == nil && strings.TrimSpace(u.Username) != "" {
		return sanitizeAuditToken(u.Username, 64)
	}
	return fmt.Sprintf("uid:%d", os.Geteuid())
}

func normalizeAuditSeverity(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case AuditSeverityInfo:
		return AuditSeverityInfo
	case AuditSeverityWarn:
		return AuditSeverityWarn
	case AuditSeverityError:
		return AuditSeverityError
	default:
		return ""
	}
}

func normalizeAuditOutcome(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case AuditOutcomeAttempted:
		return AuditOutcomeAttempted
	case AuditOutcomeSuccess:
		return AuditOutcomeSuccess
	case AuditOutcomeDenied:
		return AuditOutcomeDenied
	case AuditOutcomeFailure:
		return AuditOutcomeFailure
	case AuditOutcomeRolledBack:
		return AuditOutcomeRolledBack
	case AuditOutcomeUnknown:
		return AuditOutcomeUnknown
	default:
		return ""
	}
}

func normalizeAuditChannel(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case AuditChannelCLI:
		return AuditChannelCLI
	case AuditChannelTUI:
		return AuditChannelTUI
	case AuditChannelMCP:
		return AuditChannelMCP
	case AuditChannelCore:
		return AuditChannelCore
	case AuditChannelInbox:
		return AuditChannelInbox
	case AuditChannelSystem:
		return AuditChannelSystem
	default:
		return ""
	}
}

func sanitizeAuditField(s string, maxBytes int) string {
	clean := strings.TrimSpace(SanitizeText(s))
	if clean == "" {
		return ""
	}
	return TruncateUTF8Bytes(clean, maxBytes)
}

func sanitizeAuditToken(s string, maxBytes int) string {
	clean := sanitizeAuditField(s, maxBytes)
	if clean == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range clean {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' || r == ':' {
			b.WriteRune(r)
		}
	}
	return TruncateUTF8Bytes(b.String(), maxBytes)
}

func sanitizeReasonCode(raw string) string {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if clean == "" || len(clean) > 64 {
		return ""
	}
	for _, r := range clean {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
			return ""
		}
	}
	return clean
}

func sanitizeHexPrefix(raw string, maxChars int) string {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if clean == "" {
		return ""
	}
	if len(clean) > maxChars {
		clean = clean[:maxChars]
	}
	for _, r := range clean {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return ""
		}
	}
	return clean
}

// looksLikeSecretValue provides defense-in-depth rejection on top of the strict
// field allowlist so canary credentials (bearer tokens, well-known token
// prefixes, URL userinfo, or key=value secrets) cannot slip into optional fields.
func looksLikeSecretValue(s string) bool {
	lower := strings.ToLower(s)
	for _, marker := range []string{
		"bearer ",
		"authorization:",
		"ghp_",
		"gho_",
		"ghs_",
		"github_pat_",
		"glpat-",
		"sk-",
		"xoxb-",
		"xoxp-",
		"akia",
		"-----begin ",
		"password=",
		"passwd=",
		"secret=",
		"token=",
		"api_key=",
		"apikey=",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	if strings.Contains(s, "://") && strings.Contains(s, "@") {
		return true
	}
	if looksLikeSecretToken(s) {
		return true
	}
	for _, tok := range strings.Fields(s) {
		if looksLikeSecretToken(tok) {
			return true
		}
	}
	return false
}

func classifyAuditSinkError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "symlink"):
		return "symlink_refused"
	case strings.Contains(msg, "non-regular") || strings.Contains(msg, "fifo"):
		return "non_regular_refused"
	case strings.Contains(msg, "group") || strings.Contains(msg, "world") || strings.Contains(msg, "owned"):
		return "mode_or_owner_refused"
	case strings.Contains(msg, "timed out"):
		return "lock_timeout"
	case strings.Contains(msg, "corrupt"):
		return "tail_corrupt"
	default:
		return "sink_write_error"
	}
}

// AuditChannelFromActor maps an internal HumanApprover/Proposer actor string
// (e.g. "user:cli", "user:tui", "user:inbox", "crolendar-inbox", "mcp:claude")
// into a verified channel plus optional self-asserted client label (M-1).
func AuditChannelFromActor(actor string) (channel, clientLabel string) {
	a := strings.TrimSpace(actor)
	switch {
	case a == "tui" || a == "user:tui" || strings.HasPrefix(a, "tui:"):
		return AuditChannelTUI, ""
	case a == "crolendar-inbox" || a == "user:inbox" || a == "inbox" || strings.HasPrefix(a, "inbox:"):
		return AuditChannelInbox, ""
	case a == "cli" || a == "user:cli" || a == "user" || strings.HasPrefix(a, "cli:"):
		return AuditChannelCLI, ""
	case a == "mcp":
		return AuditChannelMCP, ""
	case strings.HasPrefix(a, "mcp:"):
		return AuditChannelMCP, strings.TrimSpace(strings.TrimPrefix(a, "mcp:"))
	case a == "core":
		return AuditChannelCore, ""
	default:
		return AuditChannelSystem, ""
	}
}
