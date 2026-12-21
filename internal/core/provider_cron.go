package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	maxCrontabBytes    = 1 << 20 // 1 MiB read limit
	maxCrontabJobs     = 2000    // per-file entry cap to protect UI responsiveness
	maxCrontabWarnings = 20      // cap stored warning strings per load
	cronProviderSource = "cron"
)

var cronPalette = []string{
	"#0052D4",
	"#10B981",
	"#7D56F4",
	"#F59E0B",
	"#06B6D4",
	"#EC4899",
}

type cronRunnerFunc func(ctx context.Context) (stdout string, unavailable bool, err error)

// CronProvider reads local user cron jobs (via `crontab -l` or an explicit file path)
// in read-only mode and converts them into declarative, JSON-serializable JobSpecs.
// In auto-discovery mode (FilePath == ""), missing `crontab` reports Unavailable=true
// on initial discovery; if `crontab` previously succeeded and later disappears, it
// fails loudly rather than silently dropping cron coverage.
type CronProvider struct {
	FilePath string
	runCmd   cronRunnerFunc

	mu            sync.Mutex
	everSucceeded bool
}

// NewCronProvider creates a read-only CronProvider. When filePath is empty, it reads
// the current user's crontab via `crontab -l`.
func NewCronProvider(filePath string) *CronProvider {
	return &CronProvider{FilePath: filePath}
}

func (p *CronProvider) Name() string {
	return cronProviderSource
}

// CarryOverStateFrom preserves session-scoped availability tracking (everSucceeded)
// across AppState.RebuildProviders when the crontab source configuration matches.
func (p *CronProvider) CarryOverStateFrom(prev *CronProvider) {
	if p == nil || prev == nil || p.FilePath != prev.FilePath {
		return
	}
	prev.mu.Lock()
	prevOK := prev.everSucceeded
	prev.mu.Unlock()
	if !prevOK {
		return
	}
	p.mu.Lock()
	p.everSucceeded = true
	p.mu.Unlock()
}

func (p *CronProvider) ListJobs(ctx context.Context) (ProviderResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if p == nil {
		return ProviderResult{}, errors.New("cron provider is nil")
	}
	var raw string
	var unavail bool
	var err error
	sourceRef := "crontab -l"
	if p.FilePath != "" {
		sourceRef = p.FilePath
		raw, err = readCrontabFile(ctx, p.FilePath)
	} else {
		p.mu.Lock()
		prevEverSucceeded := p.everSucceeded
		runner := p.runCmd
		p.mu.Unlock()
		if runner == nil {
			runner = readSystemCrontab
		}
		raw, unavail, err = runner(ctx)
		if err == nil && unavail {
			if prevEverSucceeded {
				return ProviderResult{}, errors.New("crontab command not found (previously available)")
			}
			return ProviderResult{Unavailable: true}, nil
		}
		if err == nil {
			p.mu.Lock()
			p.everSucceeded = true
			p.mu.Unlock()
		}
	}
	if err != nil {
		return ProviderResult{}, err
	}
	items, warnings, skipped := parseCrontabFull(raw, sourceRef)
	return ProviderResult{
		Jobs:         items,
		Warnings:     warnings,
		SkippedCount: skipped,
	}, nil
}

func readCrontabFile(ctx context.Context, path string) (string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("crontab read cancelled: %w", err)
		}
	}
	if strings.ContainsAny(path, "\x00\r\n") {
		return "", errors.New("invalid crontab file path")
	}
	f, err := openRegularFileReadOnly(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxCrontabBytes+1))
	if err != nil {
		return "", fmt.Errorf("read crontab file: %w", err)
	}
	if len(data) > maxCrontabBytes {
		return "", errors.New("crontab file exceeds 1 MiB limit")
	}
	return string(data), nil
}

func readSystemCrontab(ctx context.Context) (string, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, "crontab", "-l")
	cmd.Env = subprocessEnvWithCLocale()
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr limitedBuffer
	stdout.limit = maxCrontabBytes + 1
	stderr.limit = 64 * 1024
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		if ctx.Err() != nil {
			return "", false, fmt.Errorf("crontab timed out: %w", ctx.Err())
		}
		if errors.Is(err, exec.ErrNotFound) {
			// Match SystemdProvider auto-mode: when crontab is not installed on a
			// systemd-only host (and no explicit --crontab file was requested),
			// cleanly skip as unavailable instead of raising a permanent error.
			return "", true, nil
		}
		errMsg := strings.ToLower(strings.TrimSpace(stderr.String()))
		if isNoCrontabStderr(errMsg) {
			return "", false, nil
		}
		if errMsg != "" {
			return "", false, fmt.Errorf("crontab -l failed: %s", sanitizeText(errMsg))
		}
		return "", false, fmt.Errorf("crontab -l failed: %w", err)
	}
	if stdout.Len() > maxCrontabBytes {
		return "", false, errors.New("crontab output exceeds 1 MiB limit")
	}
	return stdout.String(), false, nil
}

// isNoCrontabStderr matches standard "empty/no user crontab" stderr output from
// Vixie/cronie/BSD ("no crontab for <user>") and BusyBox/Alpine
// ("crontab: can't open '<user>': no such file or directory" with a bare
// username and no path separator), while preserving unrelated missing-file,
// permission, suid, and execution errors as real failures.
func isNoCrontabStderr(lowerStderr string) bool {
	if strings.Contains(lowerStderr, "no crontab for") {
		return true
	}
	const prefix = "crontab: can't open '"
	const suffix = "': no such file or directory"
	idx := strings.Index(lowerStderr, prefix)
	if idx >= 0 {
		rest := lowerStderr[idx+len(prefix):]
		if end := strings.Index(rest, suffix); end > 0 {
			name := rest[:end]
			if !strings.ContainsAny(name, "/\\ \t\r\n") {
				return true
			}
		}
	}
	return false
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len() < b.limit {
		rem := b.limit - b.buf.Len()
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) Len() int       { return b.buf.Len() }
func (b *limitedBuffer) String() string { return b.buf.String() }

// ParseCrontab parses POSIX/Vixie user-crontab text into declarative JobSpecs.
// Malformed lines are skipped safely without aborting valid entries.
func ParseCrontab(content string) []JobSpec {
	items, _, _ := parseCrontabFull(content, "")
	return items
}

// ParseCrontabWithWarnings parses POSIX/Vixie user-crontab text into JobSpecs and
// returns non-fatal warnings for skipped malformed lines, invalid CRON_TZ directives,
// or entry-cap truncation.
func ParseCrontabWithWarnings(content string) ([]JobSpec, []string) {
	items, warnings, _ := parseCrontabFull(content, "")
	return items, warnings
}

func parseCrontabFull(content, sourceRef string) ([]JobSpec, []string, int) {
	var jobs []JobSpec
	var warnings []string
	suppressedWarnings := 0
	skippedCount := 0
	addWarning := func(msg string) {
		if len(warnings) < maxCrontabWarnings {
			warnings = append(warnings, msg)
		} else {
			suppressedWarnings++
		}
	}
	var currentTZ string
	seenIDs := make(map[string]int)

	lines := strings.Split(content, "\n")
	for idx, rawLine := range lines {
		lineNo := idx + 1
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if key, val, ok := parseCronEnvLine(line); ok {
			// Only CRON_TZ changes cron schedule interpretation; TZ sets the
			// child command runtime environment and does not shift the schedule.
			if key == "CRON_TZ" {
				tz := sanitizeText(val)
				if tz == "" {
					currentTZ = ""
				} else if _, err := loadCachedLocation(tz); err == nil {
					currentTZ = tz
				} else {
					currentTZ = ""
					addWarning(fmt.Sprintf("line %d: invalid CRON_TZ %q (using local)", lineNo, tz))
				}
			}
			continue
		}

		schedLabel, sched, isReboot, command, ok := parseCronJobLine(line, currentTZ)
		if !ok {
			skippedCount++
			addWarning(fmt.Sprintf("line %d: skipped malformed cron entry", lineNo))
			continue
		}

		cleanCmd := sanitizeText(splitCronCommand(command))
		if cleanCmd == "" {
			skippedCount++
			addWarning(fmt.Sprintf("line %d: skipped empty command", lineNo))
			continue
		}

		if len(jobs) >= maxCrontabJobs {
			skippedCount++
			addWarning(fmt.Sprintf("truncated at %d cron jobs", maxCrontabJobs))
			break
		}

		baseID, colorHex := cronJobIdentity(schedLabel, cleanCmd, currentTZ)
		id := baseID
		if count, exists := seenIDs[baseID]; exists {
			seenIDs[baseID] = count + 1
			id = fmt.Sprintf("%s#%d", baseID, count+1)
		} else {
			seenIDs[baseID] = 1
		}

		if isReboot {
			sched = NewNoneSchedule()
		}

		// Accepted NT-1 / THR-02 design choice: Vixie crontab lines have no separate
		// label field, so JobSpec.Title carries the sanitized command line (<=1024B)
		// for TUI and local-trust MCP inspection (documented in docs/SECURITY.md).
		boundedTitle := truncateUTF8Bytes(cleanCmd, maxJobSpecTitleBytes)
		boundedRef := truncateUTF8Bytes(sanitizeText(sourceRef), maxJobSpecRawSourceRefBytes)
		boundedSchedLabel := truncateUTF8Bytes(schedLabel, maxJobSpecScheduleLabelBytes)
		boundedRawSched := truncateUTF8Bytes(schedLabel, maxJobSpecRawScheduleBytes)

		item := JobSpec{
			SchemaVersion: CurrentJobSpecSchemaVersion,
			ID:            id,
			Title:         boundedTitle,
			Source:        cronProviderSource,
			RawSchedule:   boundedRawSched,
			RawSourceRef:  boundedRef,
			TimeZone:      currentTZ,
			ScheduleLabel: boundedSchedLabel,
			Color:         colorHex,
			Schedule:      sched,
		}
		jobs = append(jobs, item)
	}
	if suppressedWarnings > 0 {
		warnings = append(warnings, formatSuppressedWarnings(suppressedWarnings))
	}
	return jobs, warnings, skippedCount
}

// splitCronCommand returns the executed command portion before the first unescaped
// Vixie cron '%' stdin separator, unescaping '\%' sequences to literal '%'.
func splitCronCommand(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+1 < len(raw) && raw[i+1] == '%' {
			b.WriteByte('%')
			i++
			continue
		}
		if raw[i] == '%' {
			break
		}
		b.WriteByte(raw[i])
	}
	return strings.TrimSpace(b.String())
}

func parseCronEnvLine(line string) (key, val string, ok bool) {
	eq := strings.IndexByte(line, '=')
	if eq <= 0 {
		return "", "", false
	}
	k := strings.TrimSpace(line[:eq])
	if k == "" || !isValidEnvName(k) {
		return "", "", false
	}
	v := strings.TrimSpace(line[eq+1:])
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
	}
	return k, v, true
}

func isValidEnvName(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func parseCronJobLine(line, tz string) (schedLabel string, sched Schedule, isReboot bool, command string, ok bool) {
	if strings.HasPrefix(line, "@") {
		macro, rest, found := splitFirstField(line)
		if !found {
			return "", Schedule{}, false, "", false
		}
		macroLower := strings.ToLower(macro)
		if macroLower == "@reboot" {
			return "@reboot", NewNoneSchedule(), true, rest, true
		}
		if _, validMacro := cronMacros[macroLower]; !validMacro {
			return "", Schedule{}, false, "", false
		}
		parsed, err := NewCronSchedule(macroLower, tz)
		if err != nil {
			return "", Schedule{}, false, "", false
		}
		return macroLower, parsed, false, rest, true
	}

	fields, rest, found := splitCronFields(line, 5)
	if !found {
		return "", Schedule{}, false, "", false
	}
	expr := strings.Join(fields, " ")
	parsed, err := NewCronSchedule(expr, tz)
	if err != nil {
		return "", Schedule{}, false, "", false
	}
	return expr, parsed, false, rest, true
}

func splitFirstField(line string) (field, rest string, ok bool) {
	fields, rem, found := splitCronFields(line, 1)
	if !found {
		return "", "", false
	}
	return fields[0], rem, true
}

func splitCronFields(line string, n int) (fields []string, rest string, ok bool) {
	fields = make([]string, 0, n)
	i := 0
	for len(fields) < n {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= len(line) {
			return nil, "", false
		}
		start := i
		for i < len(line) && line[i] != ' ' && line[i] != '\t' {
			i++
		}
		fields = append(fields, line[start:i])
	}
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) {
		return nil, "", false
	}
	return fields, line[i:], true
}

func cronJobIdentity(schedule, command, tz string) (id string, colorHex string) {
	sum := sha256.Sum256([]byte(schedule + "\x00" + command + "\x00" + tz))
	id = "cron-" + hex.EncodeToString(sum[:8])
	colorHex = cronPalette[int(sum[8])%len(cronPalette)]
	return id, colorHex
}
