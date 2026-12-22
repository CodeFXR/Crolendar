package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	anacronProviderSource         = "anacron"
	defaultAnacrontabPath         = "/etc/anacrontab"
	defaultAnacronSpoolDir        = "/var/spool/anacron"
	maxAnacrontabBytes            = 512 * 1024 // 512 KiB read limit
	maxAnacronSpoolBytes          = 64         // spool timestamp is YYYYMMDD\n
	maxAnacronJobs                = 500        // per-file entry cap (cap-before-work)
	maxAnacronWarnings            = 20         // cap stored warning strings per load
	maxAnacronPeriodDays          = 3660       // 10 years upper bound
	maxAnacronDelayMinutes        = 10080      // 7 days upper bound
	maxAnacronRandomDelay         = 1440       // 24 hours upper bound
	maxAnacronJobIDBytes          = 128
	maxAnacronSpoolFutureSkewDays = 1    // M-1: tolerate up to +1d clock skew; reject further future dates
	maxAnacronDueYear             = 9998 // M-1 defense-in-depth ceiling for JSON-marshalable time.Time
	anacronColor                  = "#D97706"
)

// AnacronProvider reads anacrontab(5) entries and optional spool timestamps
// (/var/spool/anacron/<job-id>) strictly read-only and projects each job's next
// due instant as a declarative ScheduleOnce JobSpec.
//
// In auto-discovery mode (FilePath == ""), a missing /etc/anacrontab reports
// Unavailable=true on initial discovery; if anacron previously succeeded in the
// same session and later disappears, ListJobs fails loudly instead of silently
// dropping coverage.
type AnacronProvider struct {
	FilePath string
	SpoolDir string
	autoPath string // optional test override for defaultAnacrontabPath in auto mode
	nowFn    func() time.Time

	mu            sync.Mutex
	everSucceeded bool
}

// NewAnacronProvider creates a read-only AnacronProvider. Empty filePath defaults
// to auto-discovery at /etc/anacrontab; empty spoolDir defaults to /var/spool/anacron.
func NewAnacronProvider(filePath, spoolDir string) *AnacronProvider {
	return &AnacronProvider{
		FilePath: strings.TrimSpace(filePath),
		SpoolDir: strings.TrimSpace(spoolDir),
	}
}

func (p *AnacronProvider) Name() string {
	return anacronProviderSource
}

// CarryOverStateFrom preserves session-scoped availability tracking (everSucceeded)
// across AppState.RebuildProviders when the normalized anacron configuration matches.
func (p *AnacronProvider) CarryOverStateFrom(prev *AnacronProvider) {
	if p == nil || prev == nil {
		return
	}
	normSpool := func(s string) string {
		if s == "" {
			return defaultAnacronSpoolDir
		}
		return filepath.Clean(s)
	}
	normFile := func(s string) string {
		if s == "" {
			return ""
		}
		return filepath.Clean(s)
	}
	if normFile(p.FilePath) != normFile(prev.FilePath) || normSpool(p.SpoolDir) != normSpool(prev.SpoolDir) {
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

func (p *AnacronProvider) ListJobs(ctx context.Context) (ProviderResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if p == nil {
		return ProviderResult{}, errors.New("anacron provider is nil")
	}
	if err := ctx.Err(); err != nil {
		return ProviderResult{}, fmt.Errorf("anacron load cancelled: %w", err)
	}

	autoMode := p.FilePath == ""
	path := p.FilePath
	if autoMode {
		path = p.autoPath
		if path == "" {
			path = defaultAnacrontabPath
		}
	}
	spoolDir := p.SpoolDir
	if spoolDir == "" && (autoMode || filepath.Clean(path) == defaultAnacrontabPath) {
		spoolDir = defaultAnacronSpoolDir
	}

	p.mu.Lock()
	prevEverSucceeded := p.everSucceeded
	nowFn := p.nowFn
	p.mu.Unlock()

	raw, err := readAnacrontabFile(ctx, path)
	if err != nil {
		if autoMode && errors.Is(err, os.ErrNotExist) {
			if prevEverSucceeded {
				return ProviderResult{}, errors.New("anacrontab not found (previously available)")
			}
			return ProviderResult{Unavailable: true}, nil
		}
		return ProviderResult{}, err
	}

	now := time.Now()
	if nowFn != nil {
		now = nowFn()
	}

	items, warnings, skipped, parseErr := parseAnacrontabFull(ctx, raw, path, spoolDir, now)
	if parseErr != nil {
		return ProviderResult{}, parseErr
	}

	p.mu.Lock()
	p.everSucceeded = true
	p.mu.Unlock()

	return ProviderResult{
		Jobs:         items,
		Warnings:     warnings,
		SkippedCount: skipped,
	}, nil
}

func readAnacrontabFile(ctx context.Context, path string) (string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("anacrontab read cancelled: %w", err)
		}
	}
	if strings.ContainsAny(path, "\x00\r\n") {
		return "", errors.New("invalid anacrontab file path")
	}
	f, err := openRegularFileNoFollowReadOnly(path, "anacrontab file")
	if err != nil {
		return "", err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxAnacrontabBytes+1))
	if err != nil {
		return "", fmt.Errorf("read anacrontab file: %w", err)
	}
	if len(data) > maxAnacrontabBytes {
		return "", errors.New("anacrontab file exceeds 512 KiB limit")
	}
	return string(data), nil
}

type anacronLogicalLine struct {
	lineNo int
	text   string
}

// joinAnacrontabLines handles anacrontab(5) backslash line continuations on
// non-comment lines while preserving starting physical line numbers.
func joinAnacrontabLines(content string) []anacronLogicalLine {
	rawLines := strings.Split(content, "\n")
	out := make([]anacronLogicalLine, 0, len(rawLines))
	var acc strings.Builder
	startLine := 0
	continuing := false

	for i, raw := range rawLines {
		lineNo := i + 1
		line := strings.TrimSuffix(raw, "\r")
		if !continuing {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			startLine = lineNo
			acc.Reset()
		}
		if strings.HasSuffix(line, `\`) {
			piece := strings.TrimSuffix(line, `\`)
			if acc.Len()+len(piece) <= maxAnacrontabBytes {
				acc.WriteString(piece)
			}
			continuing = true
			continue
		}
		if acc.Len()+len(line) <= maxAnacrontabBytes {
			acc.WriteString(line)
		}
		out = append(out, anacronLogicalLine{
			lineNo: startLine,
			text:   strings.TrimSpace(acc.String()),
		})
		acc.Reset()
		continuing = false
	}
	if continuing && acc.Len() > 0 {
		out = append(out, anacronLogicalLine{
			lineNo: startLine,
			text:   strings.TrimSpace(acc.String()),
		})
	}
	return out
}

type anacronSpoolStatus int

const (
	anacronSpoolMissing anacronSpoolStatus = iota
	anacronSpoolOK
	anacronSpoolUnreadable
	anacronSpoolMalformed
)

func readAnacronSpoolDate(spoolDir, jobID string, today time.Time, loc *time.Location) (time.Time, anacronSpoolStatus, string) {
	if spoolDir == "" || !isSafeAnacronJobID(jobID) {
		return time.Time{}, anacronSpoolMissing, ""
	}
	if loc == nil {
		loc = time.Local
	}
	spoolPath := filepath.Join(spoolDir, jobID)
	f, err := openRegularFileNoFollowReadOnly(spoolPath, "anacron spool file")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return time.Time{}, anacronSpoolMissing, ""
		}
		if errors.Is(err, os.ErrPermission) {
			return time.Time{}, anacronSpoolUnreadable, fmt.Sprintf("anacron spool %s: permission denied", jobID)
		}
		return time.Time{}, anacronSpoolUnreadable, fmt.Sprintf("anacron spool %s: %s", jobID, FormatSafeError(err))
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxAnacronSpoolBytes+1))
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return time.Time{}, anacronSpoolUnreadable, fmt.Sprintf("anacron spool %s: permission denied", jobID)
		}
		return time.Time{}, anacronSpoolUnreadable, fmt.Sprintf("anacron spool %s: read failed", jobID)
	}
	if len(data) > maxAnacronSpoolBytes {
		return time.Time{}, anacronSpoolMalformed, fmt.Sprintf("anacron spool %s: timestamp file exceeds %d-byte limit", jobID, maxAnacronSpoolBytes)
	}
	trimmed := strings.TrimSpace(string(data))
	if len(trimmed) != 8 {
		return time.Time{}, anacronSpoolMalformed, fmt.Sprintf("anacron spool %s: invalid timestamp format", jobID)
	}
	parsed, err := time.ParseInLocation("20060102", trimmed, loc)
	if err != nil || parsed.Format("20060102") != trimmed {
		return time.Time{}, anacronSpoolMalformed, fmt.Sprintf("anacron spool %s: invalid calendar date", jobID)
	}
	// M-1: Reject future spool dates beyond +1d clock-skew tolerance so corrupt/hostile
	// spool files (e.g. 99991231 or 20990101) cannot poison JSON marshaling or silently
	// suppress jobs for decades. Only echo the validated 8-digit date token.
	maxAllowed := today.AddDate(0, 0, maxAnacronSpoolFutureSkewDays)
	if parsed.After(maxAllowed) {
		return time.Time{}, anacronSpoolMalformed, fmt.Sprintf("anacron spool %s: rejected future timestamp %s", jobID, trimmed)
	}
	return parsed, anacronSpoolOK, ""
}

// ParseAnacrontabWithWarnings parses anacrontab(5) text into JobSpecs using now
// and an optional spoolDir (empty skips spool reads). Exposed for deterministic
// unit and fuzz testing.
func ParseAnacrontabWithWarnings(content, spoolDir string, now time.Time) ([]JobSpec, []string) {
	if now.IsZero() {
		now = time.Now()
	}
	items, warnings, _, _ := parseAnacrontabFull(context.Background(), content, "", spoolDir, now)
	return items, warnings
}

func parseAnacrontabFull(ctx context.Context, content, sourceRef, spoolDir string, now time.Time) ([]JobSpec, []string, int, error) {
	if now.IsZero() {
		now = time.Now()
	}
	loc := now.Location()
	if loc == nil {
		loc = time.Local
		now = now.In(loc)
	}
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)

	var jobs []JobSpec
	var warnings []string
	suppressedWarnings := 0
	skippedCount := 0
	addWarning := func(msg string) {
		clean := SanitizeText(msg)
		if clean == "" {
			return
		}
		if len(warnings) < maxAnacronWarnings {
			warnings = append(warnings, clean)
		} else {
			suppressedWarnings++
		}
	}

	if len(content) > maxAnacrontabBytes {
		content = truncateUTF8Bytes(content, maxAnacrontabBytes)
		addWarning(fmt.Sprintf("anacrontab input truncated at %d KiB limit", maxAnacrontabBytes/1024))
	}

	hasHoursRange := false
	startHour := 0
	endHour := 24
	randomDelay := 0
	seenIDs := make(map[string]int)
	truncatedAtCap := false

	lines := joinAnacrontabLines(content)
	for i, ll := range lines {
		if i%64 == 0 && ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, nil, 0, fmt.Errorf("anacron parse cancelled: %w", err)
			}
		}
		line := ll.text
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if key, val, ok := parseAnacronVarLine(line); ok {
			switch key {
			case "START_HOURS_RANGE":
				h1, h2, valid := parseAnacronHoursRange(val)
				if valid {
					startHour, endHour = h1, h2
					hasHoursRange = true
				} else {
					// Preserve any previously valid START_HOURS_RANGE and do not echo raw value.
					addWarning(fmt.Sprintf("line %d: invalid START_HOURS_RANGE (ignored)", ll.lineNo))
				}
			case "RANDOM_DELAY":
				v, err := strconv.Atoi(strings.TrimSpace(val))
				if err != nil || v < 0 || v > maxAnacronRandomDelay {
					// Preserve any previously valid RANDOM_DELAY and do not echo raw value.
					addWarning(fmt.Sprintf("line %d: invalid RANDOM_DELAY (ignored)", ll.lineNo))
				} else {
					randomDelay = v
				}
			}
			continue
		}

		periodToken, periodDays, isMonthly, delayMin, jobID, command, ok := parseAnacronJobLine(line)
		if !ok {
			skippedCount++
			if !truncatedAtCap {
				addWarning(fmt.Sprintf("line %d: skipped malformed anacron entry", ll.lineNo))
			}
			continue
		}

		cleanCmd := sanitizeText(command)
		if cleanCmd == "" {
			skippedCount++
			if !truncatedAtCap {
				addWarning(fmt.Sprintf("line %d: skipped empty anacron command", ll.lineNo))
			}
			continue
		}

		// K2 cap-before-work: once maxAnacronJobs are collected, never probe further
		// spool files or allocate JobSpecs, while still counting skipped entries accurately.
		if len(jobs) >= maxAnacronJobs {
			skippedCount++
			if !truncatedAtCap {
				truncatedAtCap = true
				addWarning(fmt.Sprintf("truncated at %d anacron jobs", maxAnacronJobs))
			}
			continue
		}

		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, nil, 0, fmt.Errorf("anacron load cancelled: %w", err)
			}
		}

		var lastSpoolDate time.Time
		spoolStatus := anacronSpoolMissing
		if spoolDir != "" {
			var spoolWarn string
			lastSpoolDate, spoolStatus, spoolWarn = readAnacronSpoolDate(spoolDir, jobID, today, loc)
			if spoolWarn != "" {
				addWarning(spoolWarn)
			}
		}

		due, overdue, dueDate, afterWindow := computeAnacronDue(now, today, hasHoursRange, startHour, endHour, delayMin, periodDays, isMonthly, lastSpoolDate, spoolStatus, loc)
		sched, _ := NewOnceSchedule(due)

		baseID := "anacron:" + jobID
		id := baseID
		if count, exists := seenIDs[baseID]; exists {
			seenIDs[baseID] = count + 1
			id = fmt.Sprintf("%s#%d", baseID, count+1)
		} else {
			seenIDs[baseID] = 1
		}

		schedLabel := formatAnacronScheduleLabel(periodToken, periodDays, isMonthly, delayMin, randomDelay, hasHoursRange, startHour, endHour, spoolStatus, overdue, dueDate, due, today, afterWindow)
		rawSched := fmt.Sprintf("%s %d %s", periodToken, delayMin, jobID)

		dueCopy := due
		item := JobSpec{
			SchemaVersion: CurrentJobSpecSchemaVersion,
			ID:            truncateUTF8Bytes(id, maxJobKeyBytes),
			Title:         truncateUTF8Bytes(cleanCmd, maxJobSpecTitleBytes),
			Alias:         truncateUTF8Bytes(jobID, maxJobSpecAliasBytes),
			Source:        anacronProviderSource,
			TargetUnit:    truncateUTF8Bytes(jobID, maxJobKeyBytes),
			RawSchedule:   truncateUTF8Bytes(rawSched, maxJobSpecRawScheduleBytes),
			RawSourceRef:  truncateUTF8Bytes(sanitizeText(sourceRef), maxJobSpecRawSourceRefBytes),
			ScheduleLabel: truncateUTF8Bytes(schedLabel, maxJobSpecScheduleLabelBytes),
			Color:         anacronColor,
			Schedule:      sched,
			NextRun:       &dueCopy,
		}

		if spoolStatus == anacronSpoolOK {
			spoolRun := RunRecord{
				Start:       lastSpoolDate,
				Outcome:     RunOutcomeUnknown,
				HasDuration: false,
			}
			item.LastRun = &spoolRun
			item.RecentRuns = []RunRecord{spoolRun}
		}

		jobs = append(jobs, item)
	}

	if suppressedWarnings > 0 {
		warnings = append(warnings, formatSuppressedWarnings(suppressedWarnings))
	}
	return jobs, warnings, skippedCount, nil
}

func computeAnacronDue(now, today time.Time, hasHoursRange bool, startHour, endHour, delayMin, periodDays int, isMonthly bool, lastSpoolDate time.Time, status anacronSpoolStatus, loc *time.Location) (due time.Time, overdue bool, nominalDueDate time.Time, afterWindow bool) {
	windowInstant := func(day time.Time) time.Time {
		return time.Date(day.Year(), day.Month(), day.Day(), startHour, 0, 0, 0, loc).
			Add(time.Duration(delayMin) * time.Minute)
	}
	projectTodayOrNextWindow := func() (time.Time, bool) {
		cand := windowInstant(today)
		if !cand.Before(now) {
			return cand, false
		}
		// P5-3A-F1: avoid emitting a past instant for today (which NextNOccurrences and
		// ExplainJob drop). If START_HOURS_RANGE has already closed for today, project
		// tomorrow's window start; otherwise clamp to now (due immediately in window).
		if hasHoursRange && endHour < 24 && now.Hour() >= endHour {
			return windowInstant(today.AddDate(0, 0, 1)), true
		}
		return now, false
	}

	if status != anacronSpoolOK {
		due, afterWindow = projectTodayOrNextWindow()
		due = clampAnacronDueInstant(due, now, loc)
		return due, false, today, afterWindow
	}
	if isMonthly {
		nominalDueDate = addCalendarMonthClamped(lastSpoolDate, loc)
	} else {
		nominalDueDate = lastSpoolDate.AddDate(0, 0, periodDays)
	}
	if nominalDueDate.Before(today) {
		due, afterWindow = projectTodayOrNextWindow()
		due = clampAnacronDueInstant(due, now, loc)
		return due, true, nominalDueDate, afterWindow
	}
	if nominalDueDate.Equal(today) {
		due, afterWindow = projectTodayOrNextWindow()
		due = clampAnacronDueInstant(due, now, loc)
		return due, false, nominalDueDate, afterWindow
	}
	due = clampAnacronDueInstant(windowInstant(nominalDueDate), now, loc)
	return due, false, nominalDueDate, false
}

// clampAnacronDueInstant is M-1 defense in depth: guarantees no spool date +
// period combination can ever produce a time outside Go's JSON-marshalable
// RFC3339 range ([0001..9998]), even if a future code path bypasses the spool check.
func clampAnacronDueInstant(due, fallback time.Time, loc *time.Location) time.Time {
	if due.IsZero() || due.Year() < 1 || due.Year() > maxAnacronDueYear {
		if !fallback.IsZero() && fallback.Year() >= 1 && fallback.Year() <= maxAnacronDueYear {
			return fallback
		}
		return time.Date(maxAnacronDueYear, time.December, 31, 0, 0, 0, 0, loc)
	}
	return due
}

// addCalendarMonthClamped advances d by one calendar month, clamping to the last
// valid day of the destination month (e.g. Jan 31 -> Feb 28/29 instead of Mar 3).
func addCalendarMonthClamped(d time.Time, loc *time.Location) time.Time {
	y, m, day := d.Date()
	m++
	if m > time.December {
		m = time.January
		y++
	}
	// Day 0 of month+1 is the last day of month m.
	lastDay := time.Date(y, m+1, 0, 0, 0, 0, 0, loc).Day()
	if day > lastDay {
		day = lastDay
	}
	return time.Date(y, m, day, 0, 0, 0, 0, loc)
}

func formatAnacronScheduleLabel(periodToken string, periodDays int, isMonthly bool, delayMin, randomDelay int, hasHoursRange bool, startHour, endHour int, status anacronSpoolStatus, overdue bool, nominalDueDate, due, today time.Time, afterWindow bool) string {
	var periodPart string
	switch {
	case isMonthly:
		periodPart = "@monthly"
	case periodToken == "@daily":
		periodPart = "every 1d (@daily)"
	case periodToken == "@weekly":
		periodPart = "every 7d (@weekly)"
	default:
		periodPart = fmt.Sprintf("every %dd", periodDays)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "anacron · %s, +%dm delay", periodPart, delayMin)
	if randomDelay > 0 {
		fmt.Fprintf(&b, ", +0-%dm rand", randomDelay)
	}

	dueDaySameAsToday := due.Year() == today.Year() && due.Month() == today.Month() && due.Day() == today.Day()
	projectedNote := func() string {
		if afterWindow {
			return fmt.Sprintf("after window; projected %s", due.Format("2006-01-02"))
		}
		if dueDaySameAsToday {
			return "projected today"
		}
		return fmt.Sprintf("projected %s", due.Format("2006-01-02"))
	}

	var notes []string
	if hasHoursRange {
		notes = append(notes, fmt.Sprintf("window %02d-%02d", startHour, endHour))
	}
	switch {
	case overdue:
		if afterWindow {
			notes = append(notes, fmt.Sprintf("overdue since %s; next window %s", nominalDueDate.Format("2006-01-02"), due.Format("2006-01-02")))
		} else {
			notes = append(notes, fmt.Sprintf("overdue since %s", nominalDueDate.Format("2006-01-02")))
		}
	case status == anacronSpoolMissing:
		notes = append(notes, "no spool; "+projectedNote())
	case status == anacronSpoolUnreadable:
		notes = append(notes, "spool unreadable; "+projectedNote())
	case status == anacronSpoolMalformed:
		notes = append(notes, "invalid spool; "+projectedNote())
	case afterWindow:
		notes = append(notes, projectedNote())
	}
	if len(notes) > 0 {
		b.WriteString(" (")
		b.WriteString(strings.Join(notes, "; "))
		b.WriteByte(')')
	}
	return b.String()
}

func parseAnacronVarLine(line string) (key, val string, ok bool) {
	eq := strings.IndexByte(line, '=')
	if eq <= 0 {
		return "", "", false
	}
	key = strings.TrimSpace(line[:eq])
	if key == "" {
		return "", "", false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if i == 0 && !(c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
			return "", "", false
		}
		if !(c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return "", "", false
		}
	}
	val = strings.TrimSpace(line[eq+1:])
	if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
		val = val[1 : len(val)-1]
	}
	return key, val, true
}

func parseAnacronHoursRange(val string) (int, int, bool) {
	parts := strings.Split(strings.TrimSpace(val), "-")
	if len(parts) != 2 {
		return 0, 0, false
	}
	h1, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	h2, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	if h1 < 0 || h1 > 23 || h2 < h1 || h2 > 24 {
		return 0, 0, false
	}
	return h1, h2, true
}

func parseAnacronJobLine(line string) (periodToken string, periodDays int, isMonthly bool, delayMin int, jobID, command string, ok bool) {
	// Split first 3 whitespace-separated fields (period, delay, job-identifier) and keep rest as command.
	rest := strings.TrimSpace(line)
	var fields [3]string
	for idx := 0; idx < 3; idx++ {
		if rest == "" {
			return "", 0, false, 0, "", "", false
		}
		end := strings.IndexAny(rest, " \t")
		if end <= 0 {
			return "", 0, false, 0, "", "", false
		}
		fields[idx] = rest[:end]
		rest = strings.TrimLeft(rest[end:], " \t")
	}
	command = strings.TrimSpace(rest)
	if command == "" {
		return "", 0, false, 0, "", "", false
	}

	pTok := fields[0]
	lowPeriod := strings.ToLower(pTok)
	switch lowPeriod {
	case "@daily":
		periodToken = "@daily"
		periodDays = 1
	case "@weekly":
		periodToken = "@weekly"
		periodDays = 7
	case "@monthly":
		periodToken = "@monthly"
		isMonthly = true
	default:
		days, err := strconv.Atoi(pTok)
		if err != nil || days < 1 || days > maxAnacronPeriodDays {
			return "", 0, false, 0, "", "", false
		}
		periodToken = strconv.Itoa(days)
		periodDays = days
	}

	delay, err := strconv.Atoi(fields[1])
	if err != nil || delay < 0 || delay > maxAnacronDelayMinutes {
		return "", 0, false, 0, "", "", false
	}

	jobID = fields[2]
	if !isSafeAnacronJobID(jobID) {
		return "", 0, false, 0, "", "", false
	}

	return periodToken, periodDays, isMonthly, delay, jobID, command, true
}

// isSafeAnacronJobID validates an anacrontab job-identifier for safe single-segment
// spool filename lookup under SpoolDir (refuses '/', '\', '.', '..', whitespace,
// and control chars; allows benign '@', '.', '_', '-' including embedded '..').
func isSafeAnacronJobID(id string) bool {
	if id == "" || len(id) > maxAnacronJobIDBytes || id == "." || id == ".." {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlphaNum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '.' && c != '_' && c != '-' && c != '@' {
			return false
		}
	}
	return true
}
