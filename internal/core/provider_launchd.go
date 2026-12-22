package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	launchdProviderSource   = "launchd"
	maxLaunchdFiles         = 1000 // cap-before-work across all scanned dirs
	maxLaunchdJobs          = 500  // cap-before-work emitted jobs
	maxLaunchdWarnings      = 20
	maxLaunchdLabelBytes    = 256
	maxLaunchdStartInterval = 31536000 // 365 days in seconds
	launchdColor            = "#0891B2"
)

// LaunchdDir configures one directory scanned by LaunchdProvider with its
// normalized launchd scope ("user-agent", "global-agent", "global-daemon",
// "system-agent", or "system-daemon").
type LaunchdDir struct {
	Path  string
	Scope string
}

// LaunchdProvider reads macOS launchd.plist(5) files (both XML and bplist00)
// strictly read-only without executing launchctl or exposing Program,
// ProgramArguments, or EnvironmentVariables.
//
// In auto-discovery mode (len(Dirs) == 0), absence of all standard macOS
// LaunchAgents/LaunchDaemons directories reports Unavailable=true on initial
// discovery; if launchd previously succeeded in the same session and later
// disappears, ListJobs fails loudly instead of silently dropping coverage.
type LaunchdProvider struct {
	Dirs        []LaunchdDir
	defaultDirs func() []LaunchdDir // optional test seam for auto-discovery dirs
	nowFn       func() time.Time

	mu            sync.Mutex
	everSucceeded bool
}

// NewLaunchdProvider creates a read-only LaunchdProvider. Passing nil/empty
// dirPaths enables standard macOS LaunchAgents/LaunchDaemons auto-discovery.
func NewLaunchdProvider(dirPaths []string) *LaunchdProvider {
	var dirs []LaunchdDir
	for _, raw := range dirPaths {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		clean := filepath.Clean(trimmed)
		dirs = append(dirs, LaunchdDir{
			Path:  clean,
			Scope: inferLaunchdScope(clean),
		})
	}
	return &LaunchdProvider{Dirs: dirs}
}

func (p *LaunchdProvider) Name() string {
	return launchdProviderSource
}

// CarryOverStateFrom preserves session-scoped availability tracking (everSucceeded)
// across AppState.RebuildProviders when the normalized launchd directories match.
func (p *LaunchdProvider) CarryOverStateFrom(prev *LaunchdProvider) {
	if p == nil || prev == nil || len(p.Dirs) != len(prev.Dirs) {
		return
	}
	for i := range p.Dirs {
		if filepath.Clean(p.Dirs[i].Path) != filepath.Clean(prev.Dirs[i].Path) || p.Dirs[i].Scope != prev.Dirs[i].Scope {
			return
		}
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

func defaultMacOSLaunchdDirs() []LaunchdDir {
	var dirs []LaunchdDir
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		dirs = append(dirs, LaunchdDir{
			Path:  filepath.Join(home, "Library", "LaunchAgents"),
			Scope: "user-agent",
		})
	}
	dirs = append(dirs,
		LaunchdDir{Path: "/Library/LaunchAgents", Scope: "global-agent"},
		LaunchdDir{Path: "/Library/LaunchDaemons", Scope: "global-daemon"},
		LaunchdDir{Path: "/System/Library/LaunchAgents", Scope: "system-agent"},
		LaunchdDir{Path: "/System/Library/LaunchDaemons", Scope: "system-daemon"},
	)
	return dirs
}

func inferLaunchdScope(cleanPath string) string {
	slash := filepath.ToSlash(cleanPath)
	switch {
	case strings.Contains(slash, "/System/Library/LaunchDaemons"):
		return "system-daemon"
	case strings.Contains(slash, "/System/Library/LaunchAgents"):
		return "system-agent"
	case strings.HasPrefix(slash, "/Library/LaunchDaemons") || strings.HasSuffix(slash, "/Library/LaunchDaemons"):
		return "global-daemon"
	case strings.HasPrefix(slash, "/Library/LaunchAgents") || strings.HasSuffix(slash, "/Library/LaunchAgents"):
		return "global-agent"
	default:
		return "user-agent"
	}
}

func (p *LaunchdProvider) ListJobs(ctx context.Context) (ProviderResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if p == nil {
		return ProviderResult{}, errors.New("launchd provider is nil")
	}
	if err := ctx.Err(); err != nil {
		return ProviderResult{}, fmt.Errorf("launchd load cancelled: %w", err)
	}

	p.mu.Lock()
	prevEverSucceeded := p.everSucceeded
	defaultDirsFn := p.defaultDirs
	nowFn := p.nowFn
	p.mu.Unlock()

	autoMode := len(p.Dirs) == 0
	dirs := p.Dirs
	if autoMode {
		if defaultDirsFn != nil {
			dirs = defaultDirsFn()
		} else {
			dirs = defaultMacOSLaunchdDirs()
		}
	}

	now := time.Now()
	if nowFn != nil {
		now = nowFn()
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
		if len(warnings) < maxLaunchdWarnings {
			warnings = append(warnings, clean)
		} else {
			suppressedWarnings++
		}
	}

	existingDirs := 0
	filesOpened := 0
	cappedFiles := false
	cappedJobs := false
	seenIDs := make(map[string]int)

	for _, dirSpec := range dirs {
		if err := ctx.Err(); err != nil {
			return ProviderResult{}, fmt.Errorf("launchd load cancelled: %w", err)
		}
		if strings.ContainsAny(dirSpec.Path, "\x00\r\n") {
			if !autoMode {
				return ProviderResult{}, errors.New("invalid launchd directory path")
			}
			continue
		}
		entries, err := os.ReadDir(dirSpec.Path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if !autoMode {
					return ProviderResult{}, fmt.Errorf("launchd directory not found: %s", SanitizeText(dirSpec.Path))
				}
				continue
			}
			if !autoMode {
				return ProviderResult{}, fmt.Errorf("read launchd directory %s: %s", SanitizeText(dirSpec.Path), FormatSafeError(err))
			}
			addWarning(fmt.Sprintf("launchd %s: %s", dirSpec.Scope, FormatSafeError(err)))
			continue
		}
		existingDirs++

		// Deterministic sorted filename traversal.
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})

		for idx, ent := range entries {
			if idx%16 == 0 {
				if err := ctx.Err(); err != nil {
					return ProviderResult{}, fmt.Errorf("launchd load cancelled: %w", err)
				}
			}
			name := ent.Name()
			if !strings.HasSuffix(name, ".plist") || ent.IsDir() {
				continue
			}

			// K2 cap-before-work: stop opening/parsing further plist files once
			// either the file cap or job cap is reached, while counting skipped files.
			if len(jobs) >= maxLaunchdJobs {
				skippedCount++
				if !cappedJobs {
					cappedJobs = true
					addWarning(fmt.Sprintf("truncated at %d launchd jobs", maxLaunchdJobs))
				}
				continue
			}
			if filesOpened >= maxLaunchdFiles {
				skippedCount++
				if !cappedFiles {
					cappedFiles = true
					addWarning(fmt.Sprintf("truncated scan at %d launchd plist files", maxLaunchdFiles))
				}
				continue
			}
			filesOpened++

			fullPath := filepath.Join(dirSpec.Path, name)
			raw, readErr := readLaunchdPlistFile(fullPath)
			if readErr != nil {
				skippedCount++
				addWarning(fmt.Sprintf("launchd %s:%s: %s", dirSpec.Scope, SanitizeText(name), FormatSafeError(readErr)))
				continue
			}

			job, hasSchedule, itemWarns, parseErr := parseLaunchdPlist(raw, dirSpec.Scope, name, now)
			for _, w := range itemWarns {
				addWarning(w)
			}
			if parseErr != nil {
				skippedCount++
				addWarning(fmt.Sprintf("launchd %s:%s: %s", dirSpec.Scope, SanitizeText(name), FormatSafeError(parseErr)))
				continue
			}
			if !hasSchedule {
				// Pure on-demand XPC/MachServices/socket plist with no schedule/interval/KeepAlive/RunAtLoad.
				continue
			}

			baseID := job.ID
			if count, exists := seenIDs[baseID]; exists {
				seenIDs[baseID] = count + 1
				job.ID = truncateUTF8Bytes(fmt.Sprintf("%s#%d", baseID, count+1), maxJobKeyBytes)
			} else {
				seenIDs[baseID] = 1
			}
			jobs = append(jobs, job)
		}
	}

	if autoMode && existingDirs == 0 {
		if prevEverSucceeded {
			return ProviderResult{}, errors.New("launchd directories not found (previously available)")
		}
		return ProviderResult{Unavailable: true}, nil
	}

	p.mu.Lock()
	p.everSucceeded = true
	p.mu.Unlock()

	if suppressedWarnings > 0 {
		warnings = append(warnings, formatSuppressedWarnings(suppressedWarnings))
	}
	return ProviderResult{
		Jobs:         jobs,
		Warnings:     warnings,
		SkippedCount: skippedCount,
	}, nil
}

func readLaunchdPlistFile(path string) ([]byte, error) {
	f, err := openRegularFileNoFollowReadOnly(path, "launchd plist")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxPlistBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read plist: %w", err)
	}
	if len(data) > maxPlistBytes {
		return nil, fmt.Errorf("plist exceeds %d KiB limit", maxPlistBytes/1024)
	}
	return data, nil
}

// ParseLaunchdPlist parses a single XML or bplist00 launchd.plist(5) document
// into a read-only declarative JobSpec without retaining Program,
// ProgramArguments, or EnvironmentVariables. Exposed for unit and fuzz testing.
func ParseLaunchdPlist(data []byte, scope, filename string, now time.Time) (JobSpec, bool, []string, error) {
	if now.IsZero() {
		now = time.Now()
	}
	return parseLaunchdPlist(data, scope, filename, now)
}

func parseLaunchdPlist(data []byte, scope, filename string, now time.Time) (JobSpec, bool, []string, error) {
	root, err := parsePlist(data)
	if err != nil {
		return JobSpec{}, false, nil, err
	}
	if root.kind != plistDict {
		return JobSpec{}, false, nil, errors.New("plist root must be a dictionary")
	}

	labelVal, ok := root.dictVal["Label"]
	if !ok || labelVal.kind != plistString {
		return JobSpec{}, false, nil, errors.New("plist missing string Label")
	}
	label := strings.TrimSpace(SanitizeText(labelVal.strVal))
	if !isSafeLaunchdLabel(label) {
		return JobSpec{}, false, nil, errors.New("plist Label contains disallowed characters")
	}

	if !isValidLaunchdScope(scope) {
		scope = "user-agent"
	}

	var warnings []string
	disabled := false
	if disVal, exists := root.dictVal["Disabled"]; exists && disVal.kind == plistBool {
		disabled = disVal.boolVal
	}

	// 1. StartCalendarInterval (dict or array of dicts) -> ScheduleCalendar (AND semantics for DOM+DOW).
	var calExprs []string
	if sciVal, exists := root.dictVal["StartCalendarInterval"]; exists {
		var dicts []map[string]plistValue
		switch sciVal.kind {
		case plistDict:
			dicts = []map[string]plistValue{sciVal.dictVal}
		case plistArray:
			for _, elem := range sciVal.arrVal {
				if elem.kind != plistDict {
					warnings = append(warnings, fmt.Sprintf("launchd %s: skipped non-dict StartCalendarInterval element", label))
					continue
				}
				dicts = append(dicts, elem.dictVal)
			}
		default:
			warnings = append(warnings, fmt.Sprintf("launchd %s: invalid StartCalendarInterval type", label))
		}
		if len(dicts) > maxCalendarExprsPerTimer {
			warnings = append(warnings, fmt.Sprintf("launchd %s: truncated StartCalendarInterval entries at %d", label, maxCalendarExprsPerTimer))
			dicts = dicts[:maxCalendarExprsPerTimer]
		}
		for _, d := range dicts {
			expr, ok := launchdCalendarDictToOnCalendar(d)
			if !ok {
				warnings = append(warnings, fmt.Sprintf("launchd %s: skipped out-of-range StartCalendarInterval entry", label))
				continue
			}
			calExprs = append(calExprs, expr)
		}
	}

	// 2. StartInterval (positive integer seconds).
	startInterval := int64(0)
	if siVal, exists := root.dictVal["StartInterval"]; exists {
		if siVal.kind == plistInt && siVal.intVal >= 1 && siVal.intVal <= maxLaunchdStartInterval {
			startInterval = siVal.intVal
		} else {
			warnings = append(warnings, fmt.Sprintf("launchd %s: ignored out-of-range StartInterval", label))
		}
	}

	// 3. RunAtLoad and KeepAlive (boolean or dict presence only).
	runAtLoad := false
	if ralVal, exists := root.dictVal["RunAtLoad"]; exists && ralVal.kind == plistBool {
		runAtLoad = ralVal.boolVal
	}
	keepAlive := false
	if kaVal, exists := root.dictVal["KeepAlive"]; exists {
		switch kaVal.kind {
		case plistBool:
			keepAlive = kaVal.boolVal
		case plistDict:
			keepAlive = len(kaVal.dictVal) > 0
		}
	}

	// Skip pure on-demand XPC/MachServices/socket helpers with zero schedule/interval/persistence triggers.
	if len(calExprs) == 0 && startInterval == 0 && !runAtLoad && !keepAlive {
		return JobSpec{}, false, warnings, nil
	}

	sched := NewNoneSchedule()
	var nextRunPtr *time.Time
	if len(calExprs) > 0 {
		calSched, calWarns, calErr := NewCalendarSchedule(calExprs, nil)
		warnings = append(warnings, calWarns...)
		if calErr != nil {
			warnings = append(warnings, fmt.Sprintf("launchd %s: calendar compile error: %s", label, FormatSafeError(calErr)))
		} else {
			sched = calSched
			if !disabled {
				loc := now.Location()
				if loc == nil {
					loc = time.Local
				}
				if nr, ok := sched.NextOccurrence(now, loc); ok && nr.Year() >= 1 && nr.Year() <= maxAnacronDueYear {
					nrCopy := nr
					nextRunPtr = &nrCopy
				}
			}
		}
	}

	rawSched, schedLabel := formatLaunchdScheduleStrings(scope, calExprs, startInterval, keepAlive, runAtLoad, disabled)
	cleanFile := filepath.Base(SanitizeText(filename))
	rawRef := scope
	if isSafeLaunchdFilename(cleanFile) {
		rawRef = scope + ":" + cleanFile
	}

	job := JobSpec{
		SchemaVersion:     CurrentJobSpecSchemaVersion,
		ID:                truncateUTF8Bytes(scope+":"+label, maxJobKeyBytes),
		Title:             truncateUTF8Bytes(label, maxJobSpecTitleBytes),
		Source:            launchdProviderSource,
		Owner:             scope,
		RawSchedule:       truncateUTF8Bytes(rawSched, maxJobSpecRawScheduleBytes),
		RawSourceRef:      truncateUTF8Bytes(rawRef, maxJobSpecRawSourceRefBytes),
		ScheduleLabel:     truncateUTF8Bytes(schedLabel, maxJobSpecScheduleLabelBytes),
		Suspended:         disabled,
		NextRun:           nextRunPtr,
		HistoryNotCovered: true, // launchd keeps no structured per-job run history database
		Color:             launchdColor,
		Schedule:          sched,
	}
	return job, true, warnings, nil
}

var launchdWeekdayNames = [8]string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}

// launchdCalendarDictToOnCalendar converts one launchd.plist(5)
// StartCalendarInterval dict into an OnCalendar expression using strict AND
// semantics for Day + Weekday. Omitted keys become '*'.
func launchdCalendarDictToOnCalendar(d map[string]plistValue) (string, bool) {
	readOptInt := func(key string, minVal, maxVal int64) (val int64, present bool, ok bool) {
		v, exists := d[key]
		if !exists {
			return 0, false, true
		}
		if v.kind != plistInt || v.intVal < minVal || v.intVal > maxVal {
			return 0, true, false
		}
		return v.intVal, true, true
	}

	month, hasMonth, ok := readOptInt("Month", 1, 12)
	if !ok {
		return "", false
	}
	day, hasDay, ok := readOptInt("Day", 1, 31)
	if !ok {
		return "", false
	}
	weekday, hasWeekday, ok := readOptInt("Weekday", 0, 7)
	if !ok {
		return "", false
	}
	hour, hasHour, ok := readOptInt("Hour", 0, 23)
	if !ok {
		return "", false
	}
	minute, hasMinute, ok := readOptInt("Minute", 0, 59)
	if !ok {
		return "", false
	}

	mm := "*"
	if hasMonth {
		mm = fmt.Sprintf("%02d", month)
	}
	dd := "*"
	if hasDay {
		dd = fmt.Sprintf("%02d", day)
	}
	hh := "*"
	if hasHour {
		hh = fmt.Sprintf("%02d", hour)
	}
	minStr := "*"
	if hasMinute {
		minStr = fmt.Sprintf("%02d", minute)
	}

	dateTime := fmt.Sprintf("*-%s-%s %s:%s:00", mm, dd, hh, minStr)
	if hasWeekday {
		return launchdWeekdayNames[weekday] + " " + dateTime, true
	}
	return dateTime, true
}

func formatLaunchdScheduleStrings(scope string, calExprs []string, startInterval int64, keepAlive, runAtLoad, disabled bool) (rawSched, schedLabel string) {
	var rawParts []string
	rawParts = append(rawParts, calExprs...)
	if startInterval > 0 {
		rawParts = append(rawParts, fmt.Sprintf("StartInterval=%ds", startInterval))
	}
	if keepAlive {
		rawParts = append(rawParts, "KeepAlive")
	}
	if runAtLoad {
		rawParts = append(rawParts, "RunAtLoad")
	}
	rawSched = strings.Join(rawParts, "; ")

	var labelParts []string
	if len(calExprs) > 0 {
		base := calExprs[0]
		if len(calExprs) > 1 {
			base = fmt.Sprintf("%s (+%d)", base, len(calExprs)-1)
		}
		labelParts = append(labelParts, base)
	}
	if startInterval > 0 {
		labelParts = append(labelParts, fmt.Sprintf("interval %ds", startInterval))
	}
	if keepAlive {
		labelParts = append(labelParts, "KeepAlive")
	}
	if runAtLoad {
		labelParts = append(labelParts, "RunAtLoad")
	}
	summary := strings.Join(labelParts, " + ")
	if disabled {
		summary += " (disabled)"
	}
	schedLabel = fmt.Sprintf("%s · %s", scope, summary)
	return rawSched, schedLabel
}

func isValidLaunchdScope(scope string) bool {
	switch scope {
	case "user-agent", "global-agent", "global-daemon", "system-agent", "system-daemon":
		return true
	default:
		return false
	}
}

// isSafeLaunchdLabel validates a launchd Label (typically reverse-DNS like
// com.example.backup): single-token [A-Za-z0-9._@-]+, 1..256 bytes, not "."/"..".
func isSafeLaunchdLabel(label string) bool {
	if label == "" || len(label) > maxLaunchdLabelBytes || label == "." || label == ".." {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == '@'
		if !ok {
			return false
		}
	}
	return true
}

func isSafeLaunchdFilename(name string) bool {
	if !strings.HasSuffix(name, ".plist") || len(name) > maxLaunchdLabelBytes {
		return false
	}
	return isSafeLaunchdLabel(strings.TrimSuffix(name, ".plist"))
}

// isLaunchdIntervalRawPart matches "StartInterval=<1..31536000>s", "KeepAlive", or "RunAtLoad"
// for day-one M-2 Branch A grammar governance.
func isLaunchdNonCalendarRawPart(s string) bool {
	if s == "KeepAlive" || s == "RunAtLoad" {
		return true
	}
	if strings.HasPrefix(s, "StartInterval=") && strings.HasSuffix(s, "s") {
		num := s[len("StartInterval=") : len(s)-1]
		v, err := strconv.ParseInt(num, 10, 64)
		return err == nil && v >= 1 && v <= maxLaunchdStartInterval
	}
	return false
}
