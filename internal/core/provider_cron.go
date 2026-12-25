package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxCrontabBytes    = 1 << 20 // 1 MiB read limit
	maxCrontabJobs     = 2000    // per-load entry cap to protect UI responsiveness
	maxCrontabWarnings = 20      // cap stored warning strings per load
	maxCronDirEntries  = 500     // cap-before-work on /etc/cron.d and /var/cron/tabs entries
	cronReadDirBatch   = 128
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

	// FreeBSD system/spool crontab discovery overrides (zero values use real
	// OS defaults when runtime.GOOS == "freebsd" and FilePath == "").
	freebsdAuto    *bool
	sysCrontabPath string
	sysCronDirs    []string
	userTabsDir    string
	currentUserFn  func() string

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

func (p *CronProvider) isFreeBSDAutoMode() bool {
	if p.FilePath != "" {
		return false
	}
	if p.freebsdAuto != nil {
		return *p.freebsdAuto
	}
	return runtime.GOOS == "freebsd"
}

func (p *CronProvider) ListJobs(ctx context.Context) (ProviderResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if p == nil {
		return ProviderResult{}, errors.New("cron provider is nil")
	}
	if p.FilePath != "" {
		raw, err := readCrontabFile(ctx, p.FilePath)
		if err != nil {
			return ProviderResult{}, err
		}
		items, warnings, skipped := parseCrontabFullWithOptions(raw, p.FilePath, cronParseOptions{
			systemFormat: isSystemCrontabPath(p.FilePath),
		})
		return ProviderResult{
			Jobs:         items,
			Warnings:     warnings,
			SkippedCount: skipped,
		}, nil
	}

	if p.isFreeBSDAutoMode() {
		return p.listFreeBSDAutoJobs(ctx)
	}

	p.mu.Lock()
	prevEverSucceeded := p.everSucceeded
	runner := p.runCmd
	p.mu.Unlock()
	if runner == nil {
		runner = readSystemCrontab
	}
	raw, unavail, err := runner(ctx)
	if err == nil && unavail {
		if prevEverSucceeded {
			return ProviderResult{}, errors.New("crontab command not found (previously available)")
		}
		return ProviderResult{Unavailable: true}, nil
	}
	if err != nil {
		return ProviderResult{}, err
	}
	p.mu.Lock()
	p.everSucceeded = true
	p.mu.Unlock()

	items, warnings, skipped := parseCrontabFull(raw, "crontab -l")
	return ProviderResult{
		Jobs:         items,
		Warnings:     warnings,
		SkippedCount: skipped,
	}, nil
}

func (p *CronProvider) listFreeBSDAutoJobs(ctx context.Context) (ProviderResult, error) {
	p.mu.Lock()
	prevEverSucceeded := p.everSucceeded
	runner := p.runCmd
	sysCrontabPath := p.sysCrontabPath
	sysCronDirs := cloneStrings(p.sysCronDirs)
	userTabsDir := p.userTabsDir
	currentUserFn := p.currentUserFn
	p.mu.Unlock()

	if runner == nil {
		runner = readSystemCrontab
	}
	if sysCrontabPath == "" {
		sysCrontabPath = "/etc/crontab"
	}
	if len(sysCronDirs) == 0 {
		sysCronDirs = []string{"/etc/cron.d", "/usr/local/etc/cron.d"}
	}
	if userTabsDir == "" {
		userTabsDir = "/var/cron/tabs"
	}
	curUser := ""
	if currentUserFn != nil {
		curUser = strings.TrimSpace(currentUserFn())
	} else if u, err := user.Current(); err == nil && u != nil {
		curUser = strings.TrimSpace(u.Username)
	}

	var allJobs []JobSpec
	var allWarnings []string
	suppressedWarnings := 0
	totalSkipped := 0
	seenIDs := make(map[string]int)
	addWarning := func(msg string) {
		clean := SanitizeText(msg)
		if clean == "" {
			return
		}
		if len(allWarnings) < maxCrontabWarnings {
			allWarnings = append(allWarnings, clean)
		} else {
			suppressedWarnings++
		}
	}
	cappedAll := false
	appendParsed := func(jobs []JobSpec, warns []string, skipped int) {
		totalSkipped += skipped
		for _, w := range warns {
			addWarning(w)
		}
		for _, j := range jobs {
			if len(allJobs) >= maxCrontabJobs {
				totalSkipped++
				if !cappedAll {
					cappedAll = true
					addWarning(fmt.Sprintf("truncated at %d cron jobs", maxCrontabJobs))
				}
				continue
			}
			baseID := j.ID
			if count, exists := seenIDs[baseID]; exists {
				seenIDs[baseID] = count + 1
				j.ID = fmt.Sprintf("%s#%d", baseID, count+1)
			} else {
				seenIDs[baseID] = 1
			}
			allJobs = append(allJobs, j)
		}
	}

	anySourceFound := false
	userTabSucceeded := false

	// 1. Current user's crontab via `crontab -l`.
	rawUser, unavailUser, errUser := runner(ctx)
	if errUser != nil {
		addWarning(fmt.Sprintf("user crontab: %s", formatPathStrippedError(errUser)))
	} else if !unavailUser {
		anySourceFound = true
		userTabSucceeded = true
		j, w, s := parseCrontabFullWithOptions(rawUser, "crontab -l", cronParseOptions{
			systemFormat: false,
			defaultOwner: curUser,
		})
		appendParsed(j, w, s)
	}

	// 2. System /etc/crontab (who-field required, O_NOFOLLOW).
	if rawSys, err := readCrontabFileNoFollow(ctx, sysCrontabPath, "system crontab"); err == nil {
		anySourceFound = true
		j, w, s := parseCrontabFullWithOptions(rawSys, "/etc/crontab", cronParseOptions{
			systemFormat: true,
		})
		appendParsed(j, w, s)
	} else if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, os.ErrPermission) {
		addWarning(fmt.Sprintf("/etc/crontab: %s", formatPathStrippedError(err)))
	}

	// 3. System drop-in directories (/etc/cron.d, /usr/local/etc/cron.d).
	for _, dirPath := range sysCronDirs {
		if err := ctx.Err(); err != nil {
			return ProviderResult{}, fmt.Errorf("cron load cancelled: %w", err)
		}
		foundDir, j, w, s := scanCronDirNoFollow(ctx, dirPath, cronDirScanOptions{
			systemFormat: true,
			refPrefix:    canonicalCronDirRefPrefix(dirPath),
		})
		if foundDir {
			anySourceFound = true
		}
		appendParsed(j, w, s)
	}

	// 4. User spool directory (/var/cron/tabs/*) when readable (e.g., root).
	// EACCES is normal for unprivileged users on FreeBSD (0700 root:wheel) and
	// silently skipped without error or warning.
	if userTabsDir != "" {
		foundDir, j, w, s := scanCronDirNoFollow(ctx, userTabsDir, cronDirScanOptions{
			systemFormat:   false,
			refPrefix:      "/var/cron/tabs",
			skipFilename:   func(name string) bool { return userTabSucceeded && curUser != "" && name == curUser },
			ownerFromName:  true,
			ignorePermDeny: true,
		})
		if foundDir {
			anySourceFound = true
		}
		appendParsed(j, w, s)
	}

	if !anySourceFound {
		if prevEverSucceeded {
			return ProviderResult{}, errors.New("cron sources unavailable (previously available)")
		}
		return ProviderResult{Unavailable: true}, nil
	}

	p.mu.Lock()
	p.everSucceeded = true
	p.mu.Unlock()

	if suppressedWarnings > 0 {
		allWarnings = append(allWarnings, formatSuppressedWarnings(suppressedWarnings))
	}
	return ProviderResult{
		Jobs:         allJobs,
		Warnings:     allWarnings,
		SkippedCount: totalSkipped,
	}, nil
}

func canonicalCronDirRefPrefix(dirPath string) string {
	clean := filepath.Clean(strings.TrimSpace(dirPath))
	switch clean {
	case "/etc/cron.d", "/usr/local/etc/cron.d", "/var/cron/tabs":
		return clean
	default:
		if strings.HasSuffix(clean, "/usr/local/etc/cron.d") {
			return "/usr/local/etc/cron.d"
		}
		if strings.HasSuffix(clean, "/etc/cron.d") {
			return "/etc/cron.d"
		}
		if strings.HasSuffix(clean, "/var/cron/tabs") {
			return "/var/cron/tabs"
		}
		return "/etc/cron.d"
	}
}

func isSystemCrontabPath(path string) bool {
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "/etc/crontab" {
		return true
	}
	return strings.HasPrefix(clean, "/etc/cron.d/") || strings.HasPrefix(clean, "/usr/local/etc/cron.d/")
}

func readCrontabFileNoFollow(ctx context.Context, path, label string) (string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("crontab read cancelled: %w", err)
		}
	}
	if strings.ContainsAny(path, "\x00\r\n") {
		return "", fmt.Errorf("invalid %s path", label)
	}
	f, err := openRegularFileNoFollowReadOnly(path, label)
	if err != nil {
		return "", err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxCrontabBytes+1))
	if err != nil {
		return "", fmt.Errorf("read %s: %w", label, err)
	}
	if len(data) > maxCrontabBytes {
		return "", fmt.Errorf("%s exceeds 1 MiB limit", label)
	}
	return string(data), nil
}

type cronDirScanOptions struct {
	systemFormat   bool
	refPrefix      string
	skipFilename   func(string) bool
	ownerFromName  bool
	ignorePermDeny bool
}

func safeCronFilename(name string) bool {
	if name == "" || len(name) > 128 || name[0] == '.' {
		return false
	}
	if strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, ".sample") || strings.HasSuffix(name, ".orig") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func cronSafeDisplayFilename(name string) (display string, refSafe bool) {
	clean := strings.TrimSpace(SanitizeText(name))
	if safeCronFilename(clean) && !looksLikeSecretToken(clean) {
		return clean, true
	}
	sum := sha256.Sum256([]byte(name))
	return "cron#" + hex.EncodeToString(sum[:8]), false
}

func scanCronDirNoFollow(ctx context.Context, dirPath string, opts cronDirScanOptions) (bool, []JobSpec, []string, int) {
	if strings.ContainsAny(dirPath, "\x00\r\n") {
		return false, nil, nil, 0
	}
	dirFile, err := openDirNoFollowReadOnly(dirPath, "cron directory")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || (opts.ignorePermDeny && errors.Is(err, os.ErrPermission)) {
			return false, nil, nil, 0
		}
		return false, nil, []string{fmt.Sprintf("%s: %s", opts.refPrefix, formatPathStrippedError(err))}, 0
	}
	defer dirFile.Close()

	var names []string
	var warnings []string
	skipped := 0
	truncated := false
	for {
		if err := ctx.Err(); err != nil {
			return true, nil, warnings, skipped
		}
		batch, readErr := dirFile.ReadDir(cronReadDirBatch)
		for _, ent := range batch {
			name := ent.Name()
			if name == "" || name[0] == '.' || strings.HasSuffix(name, "~") ||
				strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, ".sample") || strings.HasSuffix(name, ".orig") {
				continue
			}
			if opts.skipFilename != nil && opts.skipFilename(name) {
				continue
			}
			if len(names) >= maxCronDirEntries {
				skipped++
				if !truncated {
					truncated = true
					warnings = append(warnings, fmt.Sprintf("%s: truncated at %d directory entries", opts.refPrefix, maxCronDirEntries))
				}
				continue
			}
			names = append(names, name)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %s", opts.refPrefix, formatPathStrippedError(readErr)))
			break
		}
	}
	sort.Strings(names)

	var jobs []JobSpec
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			break
		}
		dispName, refSafe := cronSafeDisplayFilename(name)
		f, openErr := openRegularFileAtNoFollowReadOnly(dirFile, name, "crontab file")
		if openErr != nil {
			skipped++
			if !errors.Is(openErr, os.ErrPermission) || !opts.ignorePermDeny {
				warnings = append(warnings, fmt.Sprintf("%s/%s: %s", opts.refPrefix, dispName, formatPathStrippedError(openErr)))
			}
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(f, maxCrontabBytes+1))
		_ = f.Close()
		if readErr != nil {
			skipped++
			warnings = append(warnings, fmt.Sprintf("%s/%s: %s", opts.refPrefix, dispName, formatPathStrippedError(readErr)))
			continue
		}
		if len(data) > maxCrontabBytes {
			skipped++
			warnings = append(warnings, fmt.Sprintf("%s/%s: exceeds 1 MiB limit", opts.refPrefix, dispName))
			continue
		}
		sourceRef := opts.refPrefix + "/" + dispName
		if !refSafe {
			sourceRef = opts.refPrefix
		}
		defaultOwner := ""
		if opts.ownerFromName {
			if cleanWho, ok := normalizeCronWhoField(name); ok {
				defaultOwner = cleanWho
			}
		}
		fileJobs, fileWarns, fileSkipped := parseCrontabFullWithOptions(string(data), sourceRef, cronParseOptions{
			systemFormat: opts.systemFormat,
			defaultOwner: defaultOwner,
		})
		jobs = append(jobs, fileJobs...)
		for _, w := range fileWarns {
			warnings = append(warnings, fmt.Sprintf("%s/%s: %s", opts.refPrefix, dispName, w))
		}
		skipped += fileSkipped
	}
	return true, jobs, warnings, skipped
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

// ParseSystemCrontabWithWarnings parses a FreeBSD/Vixie system crontab
// (/etc/crontab, /etc/cron.d/*, /usr/local/etc/cron.d/*) where every job line
// carries a `who` field (`user[:group][/login-class]`) before optional FreeBSD
// `-n`/`-q` flags and the command.
func ParseSystemCrontabWithWarnings(content, sourceRef string) ([]JobSpec, []string) {
	items, warnings, _ := parseCrontabFullWithOptions(content, sourceRef, cronParseOptions{
		systemFormat: true,
	})
	return items, warnings
}

type cronParseOptions struct {
	systemFormat bool
	defaultOwner string
}

func parseCrontabFull(content, sourceRef string) ([]JobSpec, []string, int) {
	return parseCrontabFullWithOptions(content, sourceRef, cronParseOptions{})
}

func parseCrontabFullWithOptions(content, sourceRef string, opts cronParseOptions) ([]JobSpec, []string, int) {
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
					addWarning(fmt.Sprintf("line %d: invalid CRON_TZ (using local)", lineNo))
				}
			}
			continue
		}

		rawSched, schedLabel, sched, isNonWallClock, owner, command, ok := parseCronJobLineWithMode(line, currentTZ, opts.systemFormat)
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

		if owner == "" {
			owner = opts.defaultOwner
		}

		idKey := rawSched
		if opts.systemFormat && owner != "" {
			idKey = rawSched + "\x00" + owner
		}
		baseID, colorHex := cronJobIdentity(idKey, cleanCmd, currentTZ)
		id := baseID
		if count, exists := seenIDs[baseID]; exists {
			seenIDs[baseID] = count + 1
			id = fmt.Sprintf("%s#%d", baseID, count+1)
		} else {
			seenIDs[baseID] = 1
		}

		if isNonWallClock {
			sched = NewNoneSchedule()
		}

		// Accepted NT-1 / THR-02 design choice: Vixie crontab lines have no separate
		// label field, so JobSpec.Title carries the sanitized command line (<=1024B)
		// for TUI and local-trust MCP inspection (documented in docs/SECURITY.md).
		boundedTitle := truncateUTF8Bytes(cleanCmd, maxJobSpecTitleBytes)
		boundedRef := truncateUTF8Bytes(sanitizeText(sourceRef), maxJobSpecRawSourceRefBytes)
		boundedSchedLabel := truncateUTF8Bytes(schedLabel, maxJobSpecScheduleLabelBytes)
		boundedRawSched := truncateUTF8Bytes(rawSched, maxJobSpecRawScheduleBytes)
		boundedOwner := truncateUTF8Bytes(sanitizeText(owner), maxJobSpecOwnerBytes)

		item := JobSpec{
			SchemaVersion: CurrentJobSpecSchemaVersion,
			ID:            id,
			Title:         boundedTitle,
			Source:        cronProviderSource,
			Owner:         boundedOwner,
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
	_, label, s, nonWall, _, cmd, valid := parseCronJobLineWithMode(line, tz, false)
	return label, s, nonWall, cmd, valid
}

func parseCronJobLineWithMode(line, tz string, systemFormat bool) (rawSched, schedLabel string, sched Schedule, isNonWallClock bool, owner, command string, ok bool) {
	var rest string
	if strings.HasPrefix(line, "@") {
		macro, rem, found := splitFirstField(line)
		if !found {
			return "", "", Schedule{}, false, "", "", false
		}
		rest = rem
		macroLower := strings.ToLower(macro)
		switch {
		case macroLower == "@reboot":
			rawSched = "@reboot"
			schedLabel = "@reboot"
			sched = NewNoneSchedule()
			isNonWallClock = true
		case macroLower == "@every_second":
			parsed, err := NewCronSchedule("@every_second", tz)
			if err != nil {
				return "", "", Schedule{}, false, "", "", false
			}
			rawSched = "@every_second"
			schedLabel = "@every_second"
			sched = parsed
		case func() bool { _, ok := cronMacros[macroLower]; return ok }():
			parsed, err := NewCronSchedule(macroLower, tz)
			if err != nil {
				return "", "", Schedule{}, false, "", "", false
			}
			rawSched = macroLower
			schedLabel = macroLower
			sched = parsed
		default:
			secs, isInterval := ParseFreeBSDIntervalMacro(macro)
			if !isInterval {
				return "", "", Schedule{}, false, "", "", false
			}
			rawSched = fmt.Sprintf("@%d", secs)
			schedLabel = fmt.Sprintf("@%d (after completion)", secs)
			sched = NewNoneSchedule()
			isNonWallClock = true
		}
	} else {
		fields, rem, found := splitCronFields(line, 5)
		if !found {
			return "", "", Schedule{}, false, "", "", false
		}
		rest = rem
		expr := strings.Join(fields, " ")
		parsed, err := NewCronSchedule(expr, tz)
		if err != nil {
			return "", "", Schedule{}, false, "", "", false
		}
		rawSched = expr
		schedLabel = expr
		sched = parsed
	}

	if systemFormat {
		whoTok, afterWho, found := splitFirstField(rest)
		if !found {
			return "", "", Schedule{}, false, "", "", false
		}
		cleanWho, validWho := normalizeCronWhoField(whoTok)
		if !validWho {
			return "", "", Schedule{}, false, "", "", false
		}
		owner = cleanWho
		rest = afterWho
	}

	cmdAfterFlags, flagsOK := stripFreeBSDCronCommandFlags(rest)
	if !flagsOK {
		return "", "", Schedule{}, false, "", "", false
	}
	return rawSched, schedLabel, sched, isNonWallClock, owner, cmdAfterFlags, true
}

// stripFreeBSDCronCommandFlags strips optional leading FreeBSD crontab(5)
// per-job command flags (`-n` no mail on success, `-q` suppress syslog),
// matching FreeBSD usr.sbin/cron/lib/entry.c:439-478 (at most one of each,
// separated by whitespace from the command).
func stripFreeBSDCronCommandFlags(rest string) (string, bool) {
	seenN := false
	seenQ := false
	cur := strings.TrimLeft(rest, " \t")
	for len(cur) >= 2 && cur[0] == '-' {
		flagCh := cur[1]
		if flagCh != 'n' && flagCh != 'q' {
			break
		}
		if len(cur) == 2 {
			// Flag with no following command is invalid (FreeBSD e_cmd).
			return "", false
		}
		if cur[2] != ' ' && cur[2] != '\t' {
			// Not a standalone -n/-q token (e.g. a filename or combined flag).
			break
		}
		if flagCh == 'n' {
			if seenN {
				return "", false
			}
			seenN = true
		} else {
			if seenQ {
				return "", false
			}
			seenQ = true
		}
		cur = strings.TrimLeft(cur[2:], " \t")
		if cur == "" {
			return "", false
		}
	}
	return cur, cur != ""
}

// normalizeCronWhoField validates FreeBSD/Vixie system crontab `who` fields
// of the form `user[:group][/login-class]` (matching FreeBSD entry.c:323-352).
// Any secret-shaped token is replaced with a non-reversible 64-bit hash
// ("who#<16hex>") so credentials cannot leak via Owner.
func normalizeCronWhoField(raw string) (string, bool) {
	s := strings.TrimSpace(SanitizeText(raw))
	if s == "" || len(s) > 128 || s != strings.TrimSpace(raw) {
		return "", false
	}
	userGroup := s
	if slash := strings.LastIndexByte(userGroup, '/'); slash >= 0 {
		classPart := userGroup[slash+1:]
		userGroup = userGroup[:slash]
		if !isValidCronLoginClass(classPart) {
			return "", false
		}
	}
	userPart := userGroup
	if colon := strings.LastIndexByte(userPart, ':'); colon >= 0 {
		groupPart := userPart[colon+1:]
		userPart = userPart[:colon]
		if !isValidCronPrincipalToken(groupPart) {
			return "", false
		}
	}
	if !isValidCronPrincipalToken(userPart) {
		return "", false
	}
	if looksLikeSecretToken(s) {
		sum := sha256.Sum256([]byte(s))
		return "who#" + hex.EncodeToString(sum[:8]), true
	}
	return s, true
}

func isValidCronPrincipalToken(tok string) bool {
	if tok == "" || len(tok) > 64 || tok[0] == '-' || tok == "." || tok == ".." {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == '$'
		if !ok {
			return false
		}
	}
	return true
}

func isValidCronLoginClass(tok string) bool {
	if tok == "" || len(tok) > 64 || tok[0] == '-' || tok == "." || tok == ".." {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return true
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
