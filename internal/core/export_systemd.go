package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	systemdUnitPrefix         = "crolendar-"
	systemdManagedMarkerStart = "# Managed by Crolendar (proposal:"
	maxSystemdUnitBytes       = 256 * 1024
	defaultSystemdCmdTimeout  = 10 * time.Second
)

// SystemdExportRunner abstracts `systemctl --user ...` for deterministic testing
// while production uses real `systemctl` with C locale and bounded output.
type SystemdExportRunner func(ctx context.Context, args ...string) (stderr string, err error)

func defaultSystemdExportRunner(ctx context.Context, args ...string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultSystemdCmdTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, "systemctl", args...)
	cmd.Env = subprocessEnvWithCLocale()
	cmd.Stdin = nil
	cmd.WaitDelay = 2 * time.Second
	var stderr limitedBuffer
	stderr.limit = 32 * 1024
	cmd.Stderr = &stderr
	err := cmd.Run()
	return strings.TrimSpace(SanitizeText(stderr.buf.String())), err
}

// ResolveSystemdUserUnitDir returns ~/.config/systemd/user (or $XDG_CONFIG_HOME/systemd/user),
// strictly enforcing user scope — never system scope, never /etc/systemd/system (EB-13).
func ResolveSystemdUserUnitDir(override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		clean, err := validateConfigPath(override)
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(clean, "/etc/systemd/") || strings.HasPrefix(clean, "/usr/lib/systemd/") || strings.HasPrefix(clean, "/lib/systemd/") {
			return "", errors.New("system-scope systemd directories are forbidden (EB-13: user scope only)")
		}
		return clean, nil
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" && !hasUnsafePathRune(xdg) && filepath.IsAbs(xdg) {
		return filepath.Join(filepath.Clean(xdg), "systemd", "user"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot resolve user home directory for systemd user units: %w", err)
	}
	return filepath.Join(home, ".config", "systemd", "user"), nil
}

// systemdUnitNames returns the deterministic service and timer unit names for proposalID.
func systemdUnitNames(proposalID string) (serviceName, timerName string) {
	base := systemdUnitPrefix + proposalID
	return base + ".service", base + ".timer"
}

// systemdManagedMarker returns the exact identity comment embedded in Crolendar-managed units (EB-6).
func systemdManagedMarker(proposalID string) string {
	return fmt.Sprintf("%s%s)", systemdManagedMarkerStart, proposalID)
}

// escapeSystemdExecArg encodes a command string for safe inclusion inside a
// double-quoted ExecStart=/bin/sh -c "..." argument per systemd.service(5) and
// systemd.syntax(7) (EB-3):
//   - \ -> \\ (escape backslash for systemd unquoting)
//   - " -> \" (escape double quote for systemd double-quoted word)
//   - % -> %% (prevent systemd specifier expansion like %u, %h, %i)
//   - $ -> $$ (prevent systemd environment-variable substitution before /bin/sh sees it)
func escapeSystemdExecArg(cmd string) string {
	var b strings.Builder
	b.Grow(len(cmd) + 16)
	for i := 0; i < len(cmd); i++ {
		switch cmd[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '%':
			b.WriteString(`%%`)
		case '$':
			b.WriteString(`$$`)
		default:
			b.WriteByte(cmd[i])
		}
	}
	return b.String()
}

// escapeSystemdUnitValue escapes % specifiers in non-ExecStart unit header
// fields (like Description=) and rejects trailing backslashes that would trigger
// systemd line continuation into subsequent unit lines (EB-3).
func escapeSystemdUnitValue(val string) string {
	cleaned := strings.TrimRight(val, `\`)
	return strings.ReplaceAll(cleaned, "%", "%%")
}

// RenderSystemdUnits generates the exact .service and .timer unit file contents
// and their combined SHA-256 artifact hash without writing to disk.
func RenderSystemdUnits(p Proposal, now time.Time) (serviceName, serviceContent, timerName, timerContent, artifactHash string, err error) {
	if err := validateProposalID(p.ID); err != nil {
		return "", "", "", "", "", err
	}
	if err := validateExportCommand(p.Command, ExportTargetSystemd); err != nil {
		return "", "", "", "", "", err
	}
	if err := rejectControlOrNewline("job title", p.Job.Title); err != nil {
		return "", "", "", "", "", err
	}
	if strings.HasSuffix(strings.TrimSpace(p.Job.Title), `\`) {
		return "", "", "", "", "", errors.New("job title must not end with backslash (prevents systemd line continuation; EB-3)")
	}
	onCalendars, err := TranslateScheduleToSystemd(p.Job, now)
	if err != nil {
		return "", "", "", "", "", err
	}

	serviceName, timerName = systemdUnitNames(p.ID)
	marker := systemdManagedMarker(p.ID)
	desc := strings.TrimSpace(p.Job.Title)
	if desc == "" {
		desc = "Crolendar job " + p.ID
	}

	var svc strings.Builder
	svc.WriteString(marker + "\n")
	svc.WriteString("# Cron semantics: job command executes via /bin/sh -c\n")
	svc.WriteString("[Unit]\n")
	svc.WriteString("Description=Crolendar: " + escapeSystemdUnitValue(desc) + "\n\n")
	svc.WriteString("[Service]\n")
	svc.WriteString("Type=oneshot\n")
	svc.WriteString("ExecStart=/bin/sh -c \"" + escapeSystemdExecArg(p.Command) + "\"\n")

	var tmr strings.Builder
	tmr.WriteString(marker + "\n")
	tmr.WriteString("# First run is the next scheduled occurrence (Persistent=false; never run on enable)\n")
	tmr.WriteString("[Unit]\n")
	tmr.WriteString("Description=Crolendar timer: " + escapeSystemdUnitValue(desc) + "\n\n")
	tmr.WriteString("[Timer]\n")
	for _, expr := range onCalendars {
		tmr.WriteString("OnCalendar=" + expr + "\n")
	}
	tmr.WriteString("Persistent=false\n")
	tmr.WriteString("Unit=" + serviceName + "\n\n")
	tmr.WriteString("[Install]\n")
	tmr.WriteString("WantedBy=timers.target\n")

	serviceContent = svc.String()
	timerContent = tmr.String()
	artifactHash = hashSystemdArtifacts(serviceName, serviceContent, timerName, timerContent)
	return serviceName, serviceContent, timerName, timerContent, artifactHash, nil
}

func hashSystemdArtifacts(serviceName, serviceContent, timerName, timerContent string) string {
	h := sha256.New()
	h.Write([]byte("service:" + serviceName + "\n"))
	h.Write([]byte(serviceContent))
	h.Write([]byte("\x00timer:" + timerName + "\n"))
	h.Write([]byte(timerContent))
	return hex.EncodeToString(h.Sum(nil))
}

func readSystemdUnitChecked(path, expectedMarker string) (content string, exists bool, isManaged bool, err error) {
	f, _, openErr := openConfigFileReadOnlyWithLimit(path, maxSystemdUnitBytes)
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return "", false, false, nil
		}
		return "", false, false, openErr
	}
	defer f.Close()
	data, readErr := io.ReadAll(io.LimitReader(f, maxSystemdUnitBytes+1))
	if readErr != nil {
		return "", true, false, readErr
	}
	if len(data) > maxSystemdUnitBytes {
		return "", true, false, fmt.Errorf("unit file %s exceeds size limit", filepath.Base(path))
	}
	text := string(data)
	firstLine := text
	if idx := strings.IndexByte(text, '\n'); idx >= 0 {
		firstLine = text[:idx]
	}
	managed := strings.TrimSpace(firstLine) == expectedMarker
	return text, true, managed, nil
}

// removeFileInDirNoFollow removes the target file anchored strictly within its
// parent directory via os.OpenRoot so symlink swaps along the parent path
// cannot redirect removal outside the verified directory.
func removeFileInDirNoFollow(path string) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	root, err := os.OpenRoot(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer root.Close()
	if rmErr := root.Remove(base); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		return rmErr
	}
	return nil
}

func checkSystemdDrift(ctx context.Context, p Proposal, unitDir string) (DriftState, string) {
	if p.Export == nil {
		return DriftNone, ""
	}
	if ctx != nil && ctx.Err() != nil {
		return DriftUnknown, "drift check canceled or timed out"
	}
	if err := verifyProposalApprovedIntegrity(p); err != nil {
		return DriftDrifted, "proposal content/ID hash no longer matches approved hash"
	}
	serviceName, timerName := systemdUnitNames(p.ID)
	marker := systemdManagedMarker(p.ID)
	svcPath := filepath.Join(unitDir, serviceName)
	tmrPath := filepath.Join(unitDir, timerName)

	if ctx != nil && ctx.Err() != nil {
		return DriftUnknown, "drift check canceled or timed out"
	}
	svcText, svcExists, svcManaged, svcErr := readSystemdUnitChecked(svcPath, marker)
	if ctx != nil && ctx.Err() != nil {
		return DriftUnknown, "drift check canceled or timed out"
	}
	tmrText, tmrExists, tmrManaged, tmrErr := readSystemdUnitChecked(tmrPath, marker)
	if svcErr != nil || tmrErr != nil {
		return DriftDrifted, "cannot read on-disk systemd unit files cleanly"
	}
	if !svcExists && !tmrExists {
		if p.State == ProposalExportFailed {
			return DriftNone, ""
		}
		return DriftMissing, "exported systemd unit files are missing from disk"
	}
	if (svcExists && !svcManaged) || (tmrExists && !tmrManaged) {
		return DriftDrifted, "systemd unit file no longer carries Crolendar managed marker"
	}
	_, expectedSvc, _, expectedTmr, expectedHash, rErr := RenderSystemdUnits(p, exportRefTime(p))
	if rErr != nil {
		return DriftDrifted, "cannot derive expected systemd unit artifacts from proposal"
	}
	if !svcExists || !tmrExists {
		// Partial single-file write during export_failed (SEC-52): allow clean
		// recovery/removal when the lone written unit still matches the derived
		// artifact verbatim, but flag drift if it was hand-edited on disk.
		if p.State == ProposalExportFailed {
			if (svcExists && svcText != expectedSvc) || (tmrExists && tmrText != expectedTmr) {
				return DriftDrifted, "partial systemd unit file was modified on disk after export"
			}
			return DriftNone, ""
		}
		return DriftDrifted, "one of the exported systemd unit files is missing"
	}
	if p.Export.ArtifactHash == "" || !isValidSHA256Hex(p.Export.ArtifactHash) {
		return DriftDrifted, "recorded systemd artifact hash is missing or invalid"
	}
	gotHash := hashSystemdArtifacts(serviceName, svcText, timerName, tmrText)
	if gotHash != expectedHash || gotHash != p.Export.ArtifactHash {
		return DriftDrifted, "systemd unit files were modified on disk after export"
	}
	return DriftClean, ""
}

func exportToSystemd(ctx context.Context, p Proposal, opts ExportOptions, now time.Time) (ExportRecord, string, error) {
	unitDir, err := ResolveSystemdUserUnitDir(opts.SystemdUnitDir)
	if err != nil {
		return ExportRecord{}, "resolve_unit_dir", err
	}
	serviceName, serviceContent, timerName, timerContent, artifactHash, err := RenderSystemdUnits(p, now)
	if err != nil {
		return ExportRecord{}, "render_units", err
	}

	svcPath := filepath.Join(unitDir, serviceName)
	tmrPath := filepath.Join(unitDir, timerName)
	marker := systemdManagedMarker(p.ID)

	// EB-6: Refuse overwriting any foreign unit file without Crolendar's marker.
	svcText, svcExists := "", false
	tmrText, tmrExists := "", false
	for idx, checkPath := range []string{svcPath, tmrPath} {
		text, exists, managed, readErr := readSystemdUnitChecked(checkPath, marker)
		if readErr != nil {
			return ExportRecord{}, "check_existing_unit", fmt.Errorf("cannot inspect %s: %w", filepath.Base(checkPath), readErr)
		}
		if exists && !managed {
			return ExportRecord{}, "foreign_collision", fmt.Errorf("refusing to overwrite foreign systemd unit %s (missing Crolendar marker; EB-6)", filepath.Base(checkPath))
		}
		if idx == 0 {
			svcText, svcExists = text, exists
		} else {
			tmrText, tmrExists = text, exists
		}
	}

	// EB-9 / M2: Refuse overwriting drifted Crolendar units unless explicitly confirmed.
	// Gate on Export record OR existing managed unit files on disk (never stored state alone).
	if p.Export != nil || svcExists || tmrExists {
		var drift DriftState
		var reason string
		if p.Export != nil {
			drift, reason = checkSystemdDrift(ctx, p, unitDir)
		} else if (svcExists && svcText != serviceContent) || (tmrExists && tmrText != timerContent) {
			drift = DriftDrifted
			reason = "existing Crolendar systemd unit files were modified on disk"
		}
		if drift == DriftDrifted && !opts.ForceDrift {
			return ExportRecord{}, "drift_detected", fmt.Errorf("exported systemd units drifted (%s); confirm drift overwrite explicitly (EB-9)", reason)
		}
		if drift == DriftUnknown {
			return ExportRecord{}, "drift_check_canceled", fmt.Errorf("cannot verify systemd unit drift (%s)", reason)
		}
	}

	rec := ExportRecord{
		Target: ExportTargetSystemd,
	}

	// Step 1: Write .service atomically (EB-7 tracks every written path).
	if err := writeConfigFileAtomic(svcPath, []byte(serviceContent)); err != nil {
		return rec, "write_service", fmt.Errorf("write %s: %w", serviceName, err)
	}
	rec.WrittenPaths = append(rec.WrittenPaths, svcPath)
	rec.ArtifactIDs = []string{serviceName}

	// Step 2: Write .timer atomically.
	if err := writeConfigFileAtomic(tmrPath, []byte(timerContent)); err != nil {
		return rec, "write_timer", fmt.Errorf("write %s: %w", timerName, err)
	}
	rec.WrittenPaths = append(rec.WrittenPaths, tmrPath)
	rec.ArtifactIDs = []string{serviceName, timerName}
	rec.ArtifactHash = artifactHash
	rec.ExportedAt = now.UTC()

	runner := opts.SystemdRunner
	if runner == nil {
		runner = defaultSystemdExportRunner
	}

	// Step 3: systemctl --user daemon-reload
	if stderr, err := runner(ctx, "--user", "daemon-reload"); err != nil {
		return rec, "daemon_reload", fmt.Errorf("systemctl --user daemon-reload failed: %s", sanitizeExportErr(stderr, err))
	}

	// Step 4: systemctl --user enable --now <timer> ONLY (never start .service; EB-10).
	if stderr, err := runner(ctx, "--user", "enable", "--now", timerName); err != nil {
		return rec, "enable_timer", fmt.Errorf("systemctl --user enable --now %s failed: %s", timerName, sanitizeExportErr(stderr, err))
	}

	return rec, "", nil
}

func removeSystemdExport(ctx context.Context, p Proposal, opts ExportOptions) (string, error) {
	unitDir, err := ResolveSystemdUserUnitDir(opts.SystemdUnitDir)
	if err != nil {
		return "", err
	}
	serviceName, timerName := systemdUnitNames(p.ID)
	marker := systemdManagedMarker(p.ID)
	svcPath := filepath.Join(unitDir, serviceName)
	tmrPath := filepath.Join(unitDir, timerName)

	// EB-6: Always verify Crolendar marker ownership on every existing file before removal.
	_, svcExists, svcManaged, readErr := readSystemdUnitChecked(svcPath, marker)
	if readErr != nil {
		return "", fmt.Errorf("cannot inspect %s before removal: %w", serviceName, readErr)
	}
	if svcExists && !svcManaged {
		return "", fmt.Errorf("refusing to remove foreign systemd unit %s (missing Crolendar marker; EB-6)", serviceName)
	}
	_, tmrExists, tmrManaged, readErr := readSystemdUnitChecked(tmrPath, marker)
	if readErr != nil {
		return "", fmt.Errorf("cannot inspect %s before removal: %w", timerName, readErr)
	}
	if tmrExists && !tmrManaged {
		return "", fmt.Errorf("refusing to remove foreign systemd unit %s (missing Crolendar marker; EB-6)", timerName)
	}

	// M2: Gate removal on drift consistently regardless of stored Proposal.State
	// whenever an Export record or on-disk managed unit exists (closes exported->approved flip).
	var drift DriftState
	var reason string
	if p.Export != nil || svcExists || tmrExists {
		drift, reason = checkSystemdDrift(ctx, p, unitDir)
		if drift == DriftDrifted && !opts.ForceDrift {
			return "", fmt.Errorf("exported systemd units drifted (%s); confirm drift removal explicitly (EB-9)", reason)
		}
		if drift == DriftUnknown {
			return "", fmt.Errorf("cannot verify systemd unit drift before removal (%s)", reason)
		}
	}

	runner := opts.SystemdRunner
	if runner == nil {
		runner = defaultSystemdExportRunner
	}

	// Disable timer first when present. For partial export_failed cleanup, the
	// timer may never have been enabled/loaded, so disable errors must not strand
	// marker-verified partial unit files on disk (EB-7).
	if tmrExists {
		if _, err := runner(ctx, "--user", "disable", "--now", timerName); err != nil && drift != DriftMissing && p.State != ProposalExportFailed {
			return "", fmt.Errorf("systemctl --user disable --now %s failed: %w", timerName, err)
		}
	}

	for _, rmPath := range []string{tmrPath, svcPath} {
		if rmErr := removeFileInDirNoFollow(rmPath); rmErr != nil {
			return "", fmt.Errorf("remove %s: %w", filepath.Base(rmPath), rmErr)
		}
	}

	if stderr, err := runner(ctx, "--user", "daemon-reload"); err != nil && p.State != ProposalExportFailed && drift != DriftMissing {
		return "", fmt.Errorf("systemctl --user daemon-reload after removal failed: %s", sanitizeExportErr(stderr, err))
	}
	if p.State == ProposalExportFailed {
		return fmt.Sprintf("cleaned up partial systemd export artifacts (%s, %s)", timerName, serviceName), nil
	}
	if drift == DriftMissing {
		return fmt.Sprintf("exported systemd units (%s, %s) were already missing; cleaned proposal record", timerName, serviceName), nil
	}
	return fmt.Sprintf("disabled %s and removed %s, %s", timerName, timerName, serviceName), nil
}

// sanitizeExportErr classifies operational subprocess errors without persisting
// arbitrary raw stderr lines into proposals.json or MCP responses, so inline
// crontab commands/tokens or unit contents echoed by failing tools never leak
// into FailureError (Dread F-03 / EB-17).
func sanitizeExportErr(stderr string, err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timed out"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	if errors.Is(err, exec.ErrNotFound) {
		return "command not found"
	}
	low := strings.ToLower(strings.TrimSpace(SanitizeText(stderr)))
	switch {
	case strings.Contains(low, "permission denied"), strings.Contains(low, "access denied"), strings.Contains(low, "operation not permitted"):
		return "permission denied"
	case strings.Contains(low, "failed to connect to bus"), strings.Contains(low, "no medium found"), strings.Contains(low, "not been booted with systemd"):
		return "systemd user bus unavailable"
	case strings.Contains(low, "errors in crontab"), strings.Contains(low, "bad minute"), strings.Contains(low, "bad hour"), strings.Contains(low, "bad day"), strings.Contains(low, "bad command"), strings.Contains(low, "syntax error"):
		return "crontab syntax rejected (stderr redacted)"
	case strings.Contains(low, "no space left"):
		return "no space left on device"
	case strings.Contains(low, "read-only file system"):
		return "read-only filesystem"
	case strings.Contains(low, "unit file"), strings.Contains(low, "invalid argument"), strings.Contains(low, "failed to enable"), strings.Contains(low, "failed to parse"):
		return "unit or argument rejected (stderr redacted)"
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return fmt.Sprintf("exit status %d (stderr redacted)", exitErr.ExitCode())
	}
	if low != "" {
		return "command failed (stderr redacted)"
	}
	if errors.Is(err, os.ErrPermission) {
		return "permission denied"
	}
	if errors.Is(err, os.ErrNotExist) {
		return "file or command not found"
	}
	if err != nil {
		// Never fall through to raw err.Error() on empty stderr; subprocess/exec
		// error wrappers can echo sensitive arguments or command text.
		return "command failed (error redacted)"
	}
	return "unknown error"
}
