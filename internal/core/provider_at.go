package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	atProviderSource = "at"
	maxAtqBytes      = 512 * 1024 // 512 KiB stdout cap
	maxAtJobs        = 1000       // per-poll entry cap (cap-before-work)
	maxAtWarnings    = 20         // cap stored warning strings per load
	maxAtJobIDDigits = 20
	atColor          = "#EC4899"
)

type atRunnerFunc func(ctx context.Context) (stdout string, unavailable bool, err error)

// AtProvider reads queued one-shot `at` jobs strictly read-only by running `atq`
// ONLY (never `at -c`, so captured shell environment variables and secrets are
// never read or exposed).
//
// When `atq` is not installed on initial discovery, ListJobs reports
// Unavailable=true; if `atq` previously succeeded in the same session and later
// disappears, ListJobs fails loudly instead of silently dropping coverage.
type AtProvider struct {
	runCmd atRunnerFunc
	locFn  func() *time.Location

	mu            sync.Mutex
	everSucceeded bool
}

// NewAtProvider creates a read-only AtProvider backed by `atq`.
func NewAtProvider() *AtProvider {
	return &AtProvider{}
}

func (p *AtProvider) Name() string {
	return atProviderSource
}

// CarryOverStateFrom preserves session-scoped availability tracking (everSucceeded)
// across AppState.RebuildProviders.
func (p *AtProvider) CarryOverStateFrom(prev *AtProvider) {
	if p == nil || prev == nil {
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

func (p *AtProvider) ListJobs(ctx context.Context) (ProviderResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if p == nil {
		return ProviderResult{}, errors.New("at provider is nil")
	}
	if err := ctx.Err(); err != nil {
		return ProviderResult{}, fmt.Errorf("at load cancelled: %w", err)
	}

	p.mu.Lock()
	prevEverSucceeded := p.everSucceeded
	runner := p.runCmd
	locFn := p.locFn
	p.mu.Unlock()

	if runner == nil {
		runner = readSystemAtq
	}

	raw, unavail, err := runner(ctx)
	if err == nil && unavail {
		if prevEverSucceeded {
			return ProviderResult{}, errors.New("atq command not found (previously available)")
		}
		return ProviderResult{Unavailable: true}, nil
	}
	if err != nil {
		return ProviderResult{}, err
	}

	loc := time.Local
	if locFn != nil {
		if custom := locFn(); custom != nil {
			loc = custom
		}
	}

	items, warnings, skipped, parseErr := parseAtqOutputFull(ctx, raw, loc)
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

// readSystemAtq runs `atq` with fixed non-interpolated argv and LC_ALL=C.
// Decision A3: Crolendar NEVER invokes `at -c` so captured shell environment
// variables/secrets from queued at jobs are never touched.
func readSystemAtq(ctx context.Context) (string, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, "atq")
	cmd.Env = subprocessEnvWithCLocale()
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr limitedBuffer
	stdout.limit = maxAtqBytes + 1
	stderr.limit = 64 * 1024
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		if ctx.Err() != nil {
			return "", false, fmt.Errorf("atq timed out: %w", ctx.Err())
		}
		if errors.Is(err, exec.ErrNotFound) {
			return "", true, nil
		}
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return "", false, fmt.Errorf("atq failed: %s", truncateUTF8Bytes(sanitizeText(errMsg), 512))
		}
		return "", false, fmt.Errorf("atq failed: %w", err)
	}
	if stdout.Len() > maxAtqBytes {
		return "", false, errors.New("atq output exceeds 512 KiB limit")
	}
	return stdout.String(), false, nil
}

// ParseAtqOutputWithWarnings parses `atq` stdout lines into one-shot JobSpecs.
// Exposed for deterministic unit and fuzz testing.
func ParseAtqOutputWithWarnings(content string, loc *time.Location) ([]JobSpec, []string) {
	if loc == nil {
		loc = time.Local
	}
	items, warnings, _, _ := parseAtqOutputFull(context.Background(), content, loc)
	return items, warnings
}

func parseAtqOutputFull(ctx context.Context, content string, loc *time.Location) ([]JobSpec, []string, int, error) {
	if loc == nil {
		loc = time.Local
	}
	var jobs []JobSpec
	var warnings []string
	suppressedWarnings := 0
	skippedCount := 0
	addWarning := func(msg string) {
		clean := SanitizeText(msg)
		if clean == "" {
			return
		}
		if len(warnings) < maxAtWarnings {
			warnings = append(warnings, clean)
		} else {
			suppressedWarnings++
		}
	}

	seenIDs := make(map[string]int)
	truncatedAtCap := false
	lines := strings.Split(content, "\n")
	for idx, rawLine := range lines {
		if idx%64 == 0 && ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, nil, 0, fmt.Errorf("atq parse cancelled: %w", err)
			}
		}
		lineNo := idx + 1
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" {
			continue
		}
		// Skip the FreeBSD `atq(1)` column header ("Date\tOwner\tQueue\tJob#")
		// emitted before job rows (FreeBSD usr.bin/at/at.c:list_jobs).
		if len(jobs) == 0 && isFreeBSDAtqHeader(line) {
			continue
		}

		// K2 cap-before-work: once maxAtJobs are collected, stop allocating JobSpecs
		// while counting remaining non-empty entries accurately in SkippedCount.
		if len(jobs) >= maxAtJobs {
			skippedCount++
			if !truncatedAtCap {
				truncatedAtCap = true
				addWarning(fmt.Sprintf("truncated at %d at jobs", maxAtJobs))
			}
			continue
		}

		jobID, runAt, queue, user, done, ok := parseAtqLine(line, loc)
		if !ok {
			skippedCount++
			addWarning(fmt.Sprintf("line %d: skipped malformed atq entry", lineNo))
			continue
		}
		if looksLikeSecretToken(user) {
			sum := sha256.Sum256([]byte(user))
			user = "owner#" + hex.EncodeToString(sum[:8])
		}

		baseID := "at:" + jobID
		id := baseID
		if count, exists := seenIDs[baseID]; exists {
			seenIDs[baseID] = count + 1
			id = fmt.Sprintf("%s#%d", baseID, count+1)
		} else {
			seenIDs[baseID] = 1
		}

		var title, schedLabel string
		var sched Schedule
		var nextRun *time.Time
		if done {
			title = fmt.Sprintf("at job #%s (done)", jobID)
			schedLabel = fmt.Sprintf("at · done %s (queue %s)", runAt.Format("2006-01-02 15:04"), queue)
			sched = NewNoneSchedule()
		} else {
			if queue == "=" {
				title = fmt.Sprintf("at job #%s (running)", jobID)
				schedLabel = fmt.Sprintf("at · running %s (queue =)", runAt.Format("2006-01-02 15:04"))
			} else {
				title = fmt.Sprintf("at job #%s (queue %s)", jobID, queue)
				schedLabel = fmt.Sprintf("at · once %s (queue %s)", runAt.Format("2006-01-02 15:04"), queue)
			}
			sched, _ = NewOnceSchedule(runAt)
			runCopy := runAt
			nextRun = &runCopy
		}

		jobs = append(jobs, JobSpec{
			SchemaVersion:     CurrentJobSpecSchemaVersion,
			ID:                truncateUTF8Bytes(id, maxJobKeyBytes),
			Title:             truncateUTF8Bytes(title, maxJobSpecTitleBytes),
			Source:            atProviderSource,
			Owner:             truncateUTF8Bytes(user, maxJobSpecOwnerBytes),
			RawSchedule:       truncateUTF8Bytes(runAt.Format("2006-01-02 15:04:05"), maxJobSpecRawScheduleBytes),
			RawSourceRef:      "atq",
			ScheduleLabel:     truncateUTF8Bytes(schedLabel, maxJobSpecScheduleLabelBytes),
			Color:             atColor,
			Schedule:          sched,
			NextRun:           nextRun,
			HistoryNotCovered: true, // Decision A3: at deletes jobs on execution and keeps no built-in run history.
		})
	}

	if suppressedWarnings > 0 {
		warnings = append(warnings, formatSuppressedWarnings(suppressedWarnings))
	}
	return jobs, warnings, skippedCount, nil
}

func isFreeBSDAtqHeader(line string) bool {
	fields := strings.Fields(line)
	return len(fields) == 4 &&
		fields[0] == "Date" &&
		fields[1] == "Owner" &&
		fields[2] == "Queue" &&
		fields[3] == "Job#"
}

// parseAtqLine parses GNU/Linux, ISO/POSIX, and FreeBSD `atq(1)` lines:
//   - GNU/Linux: "42\tTue Dec 22 09:15:00 2026 a jvm" (8 fields)
//   - ISO/POSIX: "42\t2026-12-22 09:15 a jvm" or "42\t2026-12-22 09:15:30 = root" (5 fields)
//   - FreeBSD (`usr.bin/at/at.c` strftime "%+"):
//     "Thu Dec 25 16:00:00 UTC 2026\troot\t\tc\t1" (9 fields; queue may carry "(done)")
//   - BSD ISO variant:
//     "19:00:00 2026-12-25\troot\tc\t87" or "2026-12-25 19:00:00\troot\tc\t87" (5 fields)
func parseAtqLine(line string, loc *time.Location) (jobID string, runAt time.Time, queue, user string, done, ok bool) {
	fields := strings.Fields(line)
	switch len(fields) {
	case 5:
		// Try GNU/ISO layout first: [id, YYYY-MM-DD, HH:MM(:SS), queue, user]
		if isValidAtJobID(fields[0]) && isValidAtQueue(fields[3]) {
			u := sanitizeText(fields[4])
			if isValidAtUsername(u) {
				if parsed, parsedOK := parseAtISODateTime(fields[1], fields[2], loc); parsedOK {
					return fields[0], parsed, fields[3], u, false, true
				}
			}
		}
		// Try BSD compact layout: [HH:MM(:SS), YYYY-MM-DD, Owner, QueueSpec, Job#]
		// or [YYYY-MM-DD, HH:MM(:SS), Owner, QueueSpec, Job#]
		if q, isDone, qOK := parseAtQueueSpec(fields[3]); qOK && isValidAtJobID(fields[4]) {
			u := sanitizeText(fields[2])
			if isValidAtUsername(u) {
				if parsed, parsedOK := parseAtISODateTime(fields[0], fields[1], loc); parsedOK {
					return fields[4], parsed, q, u, isDone, true
				}
				if parsed, parsedOK := parseAtISODateTime(fields[1], fields[0], loc); parsedOK {
					return fields[4], parsed, q, u, isDone, true
				}
			}
		}
		return "", time.Time{}, "", "", false, false

	case 8:
		// GNU/Linux ANSIC format: [id, Day, Mon, DD, HH:MM:SS, YYYY, queue, user]
		if !isValidAtJobID(fields[0]) || !isValidAtQueue(fields[6]) {
			return "", time.Time{}, "", "", false, false
		}
		u := sanitizeText(fields[7])
		if !isValidAtUsername(u) {
			return "", time.Time{}, "", "", false, false
		}
		day := fields[3]
		if len(day) == 1 {
			day = " " + day
		}
		ts := fmt.Sprintf("%s %s %s %s %s", fields[1], fields[2], day, fields[4], fields[5])
		parsed, err := time.ParseInLocation(time.ANSIC, ts, loc)
		if err != nil || parsed.IsZero() || parsed.Year() < 1970 || parsed.Year() > 9999 {
			return "", time.Time{}, "", "", false, false
		}
		if !strings.EqualFold(parsed.Weekday().String()[:3], fields[1]) {
			return "", time.Time{}, "", "", false, false
		}
		return fields[0], parsed, fields[6], u, false, true

	case 9:
		// FreeBSD strftime("%+") format:
		// [Day, Mon, DD, HH:MM:SS, TZ, YYYY, Owner, QueueSpec, Job#]
		q, isDone, qOK := parseAtQueueSpec(fields[7])
		if !qOK || !isValidAtJobID(fields[8]) {
			return "", time.Time{}, "", "", false, false
		}
		u := sanitizeText(fields[6])
		if u == "???" {
			u = "unknown"
		}
		if !isValidAtUsername(u) {
			return "", time.Time{}, "", "", false, false
		}
		tzTok := fields[4]
		if !isValidAtTZAbbrev(tzTok) {
			return "", time.Time{}, "", "", false, false
		}
		parseLoc := loc
		if strings.EqualFold(tzTok, "UTC") || strings.EqualFold(tzTok, "GMT") {
			parseLoc = time.UTC
		}
		day := fields[2]
		if len(day) == 1 {
			day = " " + day
		}
		ts := fmt.Sprintf("%s %s %s %s %s", fields[0], fields[1], day, fields[3], fields[5])
		parsed, err := time.ParseInLocation(time.ANSIC, ts, parseLoc)
		if err != nil || parsed.IsZero() || parsed.Year() < 1970 || parsed.Year() > 9999 {
			return "", time.Time{}, "", "", false, false
		}
		if !strings.EqualFold(parsed.Weekday().String()[:3], fields[0]) {
			return "", time.Time{}, "", "", false, false
		}
		return fields[8], parsed, q, u, isDone, true

	default:
		return "", time.Time{}, "", "", false, false
	}
}

func parseAtISODateTime(datePart, timePart string, loc *time.Location) (time.Time, bool) {
	if len(datePart) != len("2006-01-02") {
		return time.Time{}, false
	}
	var layout string
	switch len(timePart) {
	case len("15:04:05"):
		layout = "2006-01-02 15:04:05"
	case len("15:04"):
		layout = "2006-01-02 15:04"
	default:
		return time.Time{}, false
	}
	parsed, err := time.ParseInLocation(layout, datePart+" "+timePart, loc)
	if err != nil || parsed.IsZero() || parsed.Year() < 1970 || parsed.Year() > 9999 {
		return time.Time{}, false
	}
	return parsed, true
}

func parseAtQueueSpec(raw string) (queue string, done bool, ok bool) {
	if isValidAtQueue(raw) {
		return raw, false, true
	}
	if strings.HasSuffix(raw, "(done)") {
		q := strings.TrimSuffix(raw, "(done)")
		if isValidAtQueue(q) && q != "=" {
			return q, true, true
		}
	}
	return "", false, false
}

func isValidAtTZAbbrev(tok string) bool {
	if tok == "" || len(tok) > 12 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func isValidAtUsername(user string) bool {
	if user == "" || len(user) > 128 {
		return false
	}
	for i := 0; i < len(user); i++ {
		c := user[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == '@' || c == '$'
		if !ok {
			return false
		}
	}
	return true
}

func isValidAtJobID(id string) bool {
	if id == "" || len(id) > maxAtJobIDDigits {
		return false
	}
	allZero := true
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c < '0' || c > '9' {
			return false
		}
		if c != '0' {
			allZero = false
		}
	}
	return !allZero
}

func isValidAtQueue(q string) bool {
	if len(q) != 1 {
		return false
	}
	c := q[0]
	return c == '=' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
