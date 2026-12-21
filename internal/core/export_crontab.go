package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	crontabStartMarkerPrefix = "# >>> crolendar:"
	crontabEndMarkerPrefix   = "# <<< crolendar:"
	defaultCrontabCmdTimeout = 5 * time.Second
)

// CrontabExportIO abstracts reading and atomically installing the current user's
// crontab so tests run deterministically without mutating the host crontab (EB-5, EB-13).
type CrontabExportIO struct {
	Read    func(ctx context.Context) (raw string, exists bool, err error)
	Install func(ctx context.Context, tempFilePath string) error
}

func defaultCrontabExportIO() CrontabExportIO {
	return CrontabExportIO{
		Read: func(ctx context.Context) (string, bool, error) {
			if ctx == nil {
				ctx = context.Background()
			}
			if _, hasDeadline := ctx.Deadline(); !hasDeadline {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, defaultCrontabCmdTimeout)
				defer cancel()
			}
			cmd := exec.CommandContext(ctx, "crontab", "-l")
			cmd.Env = subprocessEnvWithCLocale()
			cmd.Stdin = nil
			cmd.WaitDelay = 2 * time.Second
			var stdout, stderr limitedBuffer
			stdout.limit = maxCrontabBytes + 1
			stderr.limit = 32 * 1024
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			if err != nil {
				low := strings.ToLower(strings.TrimSpace(stderr.buf.String()))
				if isNoCrontabStderr(low) {
					return "", false, nil
				}
				return "", false, fmt.Errorf("crontab -l failed: %s", sanitizeExportErr(stderr.buf.String(), err))
			}
			if stdout.buf.Len() > maxCrontabBytes {
				return "", true, fmt.Errorf("existing crontab exceeds %d-byte limit", maxCrontabBytes)
			}
			return stdout.buf.String(), true, nil
		},
		Install: func(ctx context.Context, tempFilePath string) error {
			if ctx == nil {
				ctx = context.Background()
			}
			if _, hasDeadline := ctx.Deadline(); !hasDeadline {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, defaultCrontabCmdTimeout)
				defer cancel()
			}
			cmd := exec.CommandContext(ctx, "crontab", tempFilePath)
			cmd.Env = subprocessEnvWithCLocale()
			cmd.Stdin = nil
			cmd.WaitDelay = 2 * time.Second
			var stderr limitedBuffer
			stderr.limit = 32 * 1024
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("crontab install failed: %s", sanitizeExportErr(stderr.buf.String(), err))
			}
			return nil
		},
	}
}

// DriftChecker performs read-only drift checks across a batch of proposals while
// caching the `crontab -l` snapshot at most once for its lifetime. Because it
// only exposes Check (never Approve/Export/Remove), callers cannot accidentally
// pass a stale crontab cache into mutating export paths (P1, L8).
type DriftChecker struct {
	opts ExportOptions
}

// NewDriftChecker creates a read-only DriftChecker backed by a once-cached
// crontab snapshot derived from opts.
func NewDriftChecker(opts ExportOptions) *DriftChecker {
	return &DriftChecker{opts: withCachedCrontabRead(opts)}
}

// Check evaluates on-disk drift for p using the checker's scoped read-only options.
func (d *DriftChecker) Check(ctx context.Context, p Proposal) (DriftState, string) {
	if d == nil {
		return CheckDrift(ctx, p, ExportOptions{})
	}
	return CheckDrift(ctx, p, d.opts)
}

// withCachedCrontabRead returns a copy of opts whose CrontabIO.Read caches the
// first `crontab -l` snapshot for the lifetime of a read-only batch drift check.
func withCachedCrontabRead(opts ExportOptions) ExportOptions {
	base := opts.CrontabIO
	if base.Read == nil {
		def := defaultCrontabExportIO()
		base.Read = def.Read
		if base.Install == nil {
			base.Install = def.Install
		}
	}
	var (
		once   sync.Once
		raw    string
		exists bool
		err    error
	)
	opts.CrontabIO = CrontabExportIO{
		Read: func(ctx context.Context) (string, bool, error) {
			if ctx != nil && ctx.Err() != nil {
				return "", false, ctx.Err()
			}
			once.Do(func() {
				raw, exists, err = base.Read(ctx)
			})
			return raw, exists, err
		},
		Install: base.Install,
	}
	return opts
}

func crontabMarkers(proposalID string) (startMarker, endMarker string) {
	return crontabStartMarkerPrefix + proposalID, crontabEndMarkerPrefix + proposalID
}

// escapeCrontabCommand escapes every '%' as '\%' so Vixie cron / cronie never
// interprets '%' as a command/stdin newline separator (EB-4).
func escapeCrontabCommand(cmd string) string {
	return strings.ReplaceAll(cmd, "%", `\%`)
}

// RenderCrontabBlock generates the exact managed crontab block and its SHA-256
// artifact hash. When restoreTZ is non-empty or explicitTZ is set, CRON_TZ= is
// scoped strictly to the managed block and restored immediately before the end marker (EB-12).
func RenderCrontabBlock(p Proposal, priorCRONTZ string, now time.Time) (block string, artifactHash string, err error) {
	if err := validateProposalID(p.ID); err != nil {
		return "", "", err
	}
	if err := validateExportCommand(p.Command, ExportTargetCrontab); err != nil {
		return "", "", err
	}
	cronExpr, explicitTZ, err := TranslateScheduleToCron(p.Job, now)
	if err != nil {
		return "", "", err
	}

	startMarker, endMarker := crontabMarkers(p.ID)
	var b strings.Builder
	b.WriteString(startMarker + "\n")
	b.WriteString(fmt.Sprintf("# Managed by Crolendar (proposal:%s)\n", p.ID))
	restoreTZ := priorCRONTZ
	if strings.EqualFold(strings.TrimSpace(restoreTZ), "local") {
		// Never emit non-portable CRON_TZ=Local as a restore line; empty CRON_TZ=
		// resets cron to machine local time cleanly.
		restoreTZ = ""
	}
	needTZReset := false
	if explicitTZ != "" {
		b.WriteString("CRON_TZ=" + explicitTZ + "\n")
		needTZReset = true
	} else if priorCRONTZ != "" {
		// Existing crontab had an active CRON_TZ above this block; reset to machine
		// local time for this block and restore restoreTZ before closing.
		b.WriteString("CRON_TZ=\n")
		needTZReset = true
	}
	b.WriteString(cronExpr + " " + escapeCrontabCommand(p.Command) + "\n")
	if needTZReset {
		b.WriteString("CRON_TZ=" + restoreTZ + "\n")
	}
	b.WriteString(endMarker + "\n")

	block = b.String()
	sum := sha256.Sum256([]byte(block))
	return block, hex.EncodeToString(sum[:]), nil
}

// spliceCrontabBlock locates an existing managed block for proposalID in raw
// crontab text, validating balanced markers and preserving all bytes outside
// the block verbatim (EB-5, EB-6, EB-8).
type crontabBlockSpan struct {
	found         bool
	startByte     int
	endByte       int
	existingBlock string
	priorCRONTZ   string
}

func findCrontabBlockSpan(raw, proposalID string) (crontabBlockSpan, error) {
	startMarker, endMarker := crontabMarkers(proposalID)
	var span crontabBlockSpan
	pos := 0
	currentTZ := ""
	inStart := false
	seenCompleted := false

	for pos < len(raw) {
		lineStart := pos
		nl := strings.IndexByte(raw[pos:], '\n')
		var lineNoNL string
		if nl >= 0 {
			lineNoNL = raw[pos : pos+nl]
			pos += nl + 1
		} else {
			lineNoNL = raw[pos:]
			pos = len(raw)
		}
		trimmed := strings.TrimRight(lineNoNL, "\r")

		if trimmed == startMarker {
			if inStart || seenCompleted {
				return crontabBlockSpan{}, fmt.Errorf("duplicate or nested crontab marker %q; refusing to modify crontab (EB-5/EB-6)", startMarker)
			}
			inStart = true
			span.found = true
			span.startByte = lineStart
			span.priorCRONTZ = currentTZ
			continue
		}
		if trimmed == endMarker {
			if !inStart {
				return crontabBlockSpan{}, fmt.Errorf("orphan crontab end marker %q without start marker; refusing to modify crontab (EB-5/EB-6)", endMarker)
			}
			inStart = false
			seenCompleted = true
			span.endByte = pos
			span.existingBlock = raw[span.startByte:span.endByte]
			continue
		}
		if !inStart {
			if k, v, ok := parseCronEnvLine(trimmed); ok && k == "CRON_TZ" {
				// Track the exact raw sanitized CRON_TZ value (including POSIX TZ strings
				// like EST5EDT) so resetting and restoring CRON_TZ never drops or stales it (EB-12).
				currentTZ = strings.TrimSpace(SanitizeText(v))
			}
		}
	}
	if inStart {
		return crontabBlockSpan{}, fmt.Errorf("unterminated crontab marker %q; refusing to modify crontab (EB-5/EB-6)", startMarker)
	}
	if !span.found {
		span.priorCRONTZ = currentTZ
	}
	return span, nil
}

// validateExistingCrontabForEdit verifies that an existing crontab parses cleanly
// without skipped/malformed lines before any modification (EB-5).
func validateExistingCrontabForEdit(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	_, warnings, skipped := parseCrontabFull(raw, "existing-crontab")
	if skipped > 0 || len(warnings) > 0 {
		detail := "malformed entries detected"
		if len(warnings) > 0 {
			detail = warnings[0]
		}
		return fmt.Errorf("existing crontab did not parse cleanly (%s); refusing to modify crontab (EB-5)", SanitizeText(detail))
	}
	return nil
}

func checkCrontabDrift(ctx context.Context, p Proposal, ioImpl CrontabExportIO) (DriftState, string) {
	if p.Export == nil {
		return DriftNone, ""
	}
	if ctx != nil && ctx.Err() != nil {
		return DriftUnknown, "drift check canceled or timed out"
	}
	if err := verifyProposalApprovedIntegrity(p); err != nil {
		return DriftDrifted, "proposal content/ID hash no longer matches approved hash"
	}
	raw, exists, err := ioImpl.Read(ctx)
	if err != nil {
		if ctx != nil && ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return DriftUnknown, "crontab drift check canceled or timed out"
		}
		return DriftDrifted, "cannot read current crontab"
	}
	if !exists {
		if p.State == ProposalExportFailed {
			return DriftNone, ""
		}
		return DriftMissing, "user crontab no longer exists"
	}
	span, err := findCrontabBlockSpan(raw, p.ID)
	if err != nil {
		return DriftDrifted, err.Error()
	}
	if !span.found {
		if p.State == ProposalExportFailed {
			return DriftNone, ""
		}
		return DriftMissing, "managed crontab block is missing"
	}
	if p.Export.ArtifactHash == "" || !isValidSHA256Hex(p.Export.ArtifactHash) {
		return DriftDrifted, "recorded crontab artifact hash is missing or invalid"
	}
	_, expectedHash, rErr := RenderCrontabBlock(p, span.priorCRONTZ, exportRefTime(p))
	if rErr != nil {
		return DriftDrifted, "cannot derive expected crontab block from proposal"
	}
	sum := sha256.Sum256([]byte(span.existingBlock))
	gotHash := hex.EncodeToString(sum[:])
	if gotHash != expectedHash || gotHash != p.Export.ArtifactHash {
		return DriftDrifted, "managed crontab block was modified by hand after export"
	}
	return DriftClean, ""
}

func exportToCrontab(ctx context.Context, p Proposal, opts ExportOptions, configDir string, now time.Time) (ExportRecord, string, error) {
	ioImpl := opts.CrontabIO
	if ioImpl.Read == nil || ioImpl.Install == nil {
		ioImpl = defaultCrontabExportIO()
	}

	raw, exists, err := ioImpl.Read(ctx)
	if err != nil {
		return ExportRecord{}, "read_crontab", err
	}
	if exists {
		if err := validateExistingCrontabForEdit(raw); err != nil {
			return ExportRecord{}, "parse_existing_crontab", err
		}
	}

	span, err := findCrontabBlockSpan(raw, p.ID)
	if err != nil {
		return ExportRecord{}, "validate_markers", err
	}

	// EB-6 / EB-9 / M2: If a block already exists for this ID, verify our
	// managed header comment and enforce drift detection regardless of whether
	// p.Export or stored state was modified.
	if span.found {
		expectedHeader := fmt.Sprintf("# Managed by Crolendar (proposal:%s)", p.ID)
		if !strings.Contains(span.existingBlock, expectedHeader) {
			return ExportRecord{}, "foreign_collision", fmt.Errorf("existing crontab block for %s lacks Crolendar managed header (EB-6)", p.ID)
		}
		if !opts.ForceDrift {
			_, expectedHash, rErr := RenderCrontabBlock(p, span.priorCRONTZ, exportRefTime(p))
			sum := sha256.Sum256([]byte(span.existingBlock))
			gotHash := hex.EncodeToString(sum[:])
			if rErr != nil || gotHash != expectedHash || (p.Export != nil && (p.Export.ArtifactHash == "" || !isValidSHA256Hex(p.Export.ArtifactHash) || gotHash != p.Export.ArtifactHash)) {
				return ExportRecord{}, "drift_detected", errors.New("managed crontab block drifted on disk; confirm drift overwrite explicitly (EB-9)")
			}
		}
	}

	block, artifactHash, err := RenderCrontabBlock(p, span.priorCRONTZ, now)
	if err != nil {
		return ExportRecord{}, "render_crontab_block", err
	}

	// Build new crontab preserving EVERY byte outside the managed block verbatim (EB-5).
	var nextBuf bytes.Buffer
	if span.found {
		nextBuf.WriteString(raw[:span.startByte])
		nextBuf.WriteString(block)
		nextBuf.WriteString(raw[span.endByte:])
	} else {
		nextBuf.WriteString(raw)
		if len(raw) > 0 && !strings.HasSuffix(raw, "\n") {
			nextBuf.WriteByte('\n')
		}
		nextBuf.WriteString(block)
	}
	nextRaw := nextBuf.String()

	// EB-5: Keep a one-time safety backup in the config directory before the first
	// modification. It is preserved as a read-only user backup (never treated as a
	// removable scheduler artifact in WrittenPaths).
	backupPath := filepath.Join(configDir, "crontab.backup")
	rec := ExportRecord{
		Target: ExportTargetCrontab,
	}
	if _, statErr := os.Stat(backupPath); errors.Is(statErr, os.ErrNotExist) {
		if bErr := writeConfigFileAtomic(backupPath, []byte(raw)); bErr != nil {
			return rec, "write_backup", fmt.Errorf("save pre-edit crontab backup: %w", bErr)
		}
	}

	// EB-5: Install atomically via a private 0600 temp file; failed install leaves original live.
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return rec, "prepare_temp", fmt.Errorf("create config dir: %w", err)
	}
	tmp, err := os.CreateTemp(configDir, ".crontab-install-*.tmp")
	if err != nil {
		return rec, "prepare_temp", fmt.Errorf("create temp crontab file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return rec, "prepare_temp", fmt.Errorf("chmod temp crontab: %w", err)
	}
	if _, err := tmp.WriteString(nextRaw); err != nil {
		_ = tmp.Close()
		return rec, "prepare_temp", fmt.Errorf("write temp crontab: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return rec, "prepare_temp", fmt.Errorf("sync temp crontab: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return rec, "prepare_temp", fmt.Errorf("close temp crontab: %w", err)
	}

	if err := ioImpl.Install(ctx, tmpPath); err != nil {
		return rec, "crontab_install", err
	}

	rec.ArtifactIDs = []string{"crontab:" + p.ID}
	rec.ArtifactHash = artifactHash
	rec.ExportedAt = now.UTC()
	return rec, "", nil
}

func removeCrontabExport(ctx context.Context, p Proposal, opts ExportOptions, configDir string) (string, error) {
	ioImpl := opts.CrontabIO
	if ioImpl.Read == nil || ioImpl.Install == nil {
		ioImpl = defaultCrontabExportIO()
	}
	raw, exists, err := ioImpl.Read(ctx)
	if err != nil {
		return "", err
	}
	if !exists {
		return "crontab already empty; nothing to remove", nil
	}
	if err := validateExistingCrontabForEdit(raw); err != nil {
		return "", err
	}
	span, err := findCrontabBlockSpan(raw, p.ID)
	if err != nil {
		return "", err
	}
	if !span.found {
		return "managed crontab block already absent", nil
	}
	expectedHeader := fmt.Sprintf("# Managed by Crolendar (proposal:%s)", p.ID)
	if !strings.Contains(span.existingBlock, expectedHeader) {
		return "", fmt.Errorf("refusing to remove foreign crontab block for %s (missing Crolendar header; EB-6)", p.ID)
	}
	// M2: Check drift on removal whenever a managed crontab block exists,
	// regardless of stored Proposal.State.
	if !opts.ForceDrift {
		_, expectedHash, rErr := RenderCrontabBlock(p, span.priorCRONTZ, exportRefTime(p))
		sum := sha256.Sum256([]byte(span.existingBlock))
		gotHash := hex.EncodeToString(sum[:])
		if rErr != nil || p.Export == nil || p.Export.ArtifactHash == "" || !isValidSHA256Hex(p.Export.ArtifactHash) || gotHash != expectedHash || gotHash != p.Export.ArtifactHash {
			return "", errors.New("managed crontab block drifted on disk; confirm drift removal explicitly (EB-9)")
		}
	}

	nextRaw := raw[:span.startByte] + raw[span.endByte:]
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return "", fmt.Errorf("create config dir: %w", err)
	}
	tmp, err := os.CreateTemp(configDir, ".crontab-remove-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create temp crontab: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if _, err := tmp.WriteString(nextRaw); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := ioImpl.Install(ctx, tmpPath); err != nil {
		return "", err
	}
	return fmt.Sprintf("removed managed crontab block crolendar:%s", p.ID), nil
}
