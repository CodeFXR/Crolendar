package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	maxLaunchdDirEntries    = 2000 // cap-before-work on directory entries enumerated during streaming ReadDir
	launchdReadDirBatch     = 128  // batch size for streaming directory enumeration
	maxLaunchdFiles         = 1000 // cap-before-work on .plist files opened across all scanned dirs
	maxLaunchdJobs          = 500  // cap-before-work on emitted scheduled/persistent jobs
	maxLaunchdWarnings      = 20
	maxLaunchdLabelBytes    = 256
	maxLaunchdStartInterval = 31536000 // 365 days in seconds
	launchdColor            = "#0891B2"
)

// LaunchdDir configures one directory scanned by LaunchdProvider with its
// normalized launchd scope ("user-agent", "global-agent", "global-daemon",
// "system-agent", "system-daemon", or "custom").
type LaunchdDir struct {
	Path  string
	Scope string
}

// LaunchdProvider reads macOS launchd.plist(5) files (both XML and bplist00)
// strictly read-only without executing launchctl and without retaining Program,
// ProgramArguments, or EnvironmentVariables in JobSpec or warnings.
//
// Declared M-1 policies:
//   - Symlink policy: both auto-discovery and explicit --launchd-dir directories
//     are opened with O_NOFOLLOW|O_DIRECTORY|O_NONBLOCK|O_CLOEXEC on Unix
//     (best-effort Lstat+Stat on non-Unix) and refused if symlinked.
//   - Streaming directory enumeration cap: ReadDir(128) stops at
//     maxLaunchdDirEntries (2000) across the scan before sorting or opening files,
//     with a 1-entry probe so exact-cap directories never falsely report truncation.
//   - Scan order: user/global directories are scanned before /System/Library/*
//     so system plists do not starve user agents under cap limits.
//   - Canonical-only scope: exact canonical path match against the 5 standard
//     macOS directories; any custom --launchd-dir receives scope "custom"
//     regardless of path substrings.
//
// Declared M-2 / M-2-R warning and derivation scheme:
//   - Plist filenames passing isSafeLaunchdFilename and !looksLikeSecretToken
//     (segment-aware across {'.', '-', '_', '@', ':', '/'}) appear as-is in
//     warnings and RawSourceRef; any other filename is replaced in warnings
//     with a non-reversible 64-bit "plist#<16hex>" SHA-256 prefix and omitted
//     from RawSourceRef (scope only).
//   - Plist Labels matching looksLikeSecretToken are replaced with a
//     non-reversible 64-bit "label#<16hex>" SHA-256 prefix during Title, ID,
//     and warning derivation so secret-bearing Labels never leak.
//   - Explicit --launchd-dir errors never echo the filesystem path (indexed as
//     "launchd explicit directory #N" with path-stripped OS reasons).
type LaunchdProvider struct {
	Dirs        []LaunchdDir
	defaultDirs func() []LaunchdDir // optional test seam for auto-discovery dirs
	nowFn       func() time.Time

	mu                    sync.Mutex
	everSucceeded         bool
	everReadableDirs      map[string]bool
	lastEntriesEnumerated int // observable in unit tests for M-1 cap-before-work proof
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
			Scope: canonicalLaunchdScope(clean),
		})
	}
	return &LaunchdProvider{Dirs: dirs}
}

func (p *LaunchdProvider) Name() string {
	return launchdProviderSource
}

// CarryOverStateFrom preserves session-scoped availability tracking
// (everSucceeded and everReadableDirs) across AppState.RebuildProviders when
// the normalized launchd directories match.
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
	var prevDirs map[string]bool
	if len(prev.everReadableDirs) > 0 {
		prevDirs = make(map[string]bool, len(prev.everReadableDirs))
		for k, v := range prev.everReadableDirs {
			prevDirs[k] = v
		}
	}
	prev.mu.Unlock()
	if !prevOK && len(prevDirs) == 0 {
		return
	}
	p.mu.Lock()
	if prevOK {
		p.everSucceeded = true
	}
	if len(prevDirs) > 0 {
		p.everReadableDirs = prevDirs
	}
	p.mu.Unlock()
}

// defaultMacOSLaunchdDirs returns the 5 standard macOS launchd directories in
// user-first priority order so /System/Library/* cannot exhaust caps before
// user or local admin agents are scanned.
func defaultMacOSLaunchdDirs() []LaunchdDir {
	var dirs []LaunchdDir
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		dirs = append(dirs, LaunchdDir{
			Path:  filepath.Clean(filepath.Join(home, "Library", "LaunchAgents")),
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

// canonicalLaunchdScope classifies a cleaned path ONLY by exact canonical
// equality against the 5 standard macOS launchd directories (M-1). Any other
// explicit --launchd-dir receives "custom" regardless of substrings so an
// attacker-influenced path can never spoof system-agent/system-daemon scope.
func canonicalLaunchdScope(cleanPath string) string {
	for _, std := range defaultMacOSLaunchdDirs() {
		if cleanPath == std.Path {
			return std.Scope
		}
	}
	return "custom"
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
	prevReadableDirs := make(map[string]bool, len(p.everReadableDirs))
	for k, v := range p.everReadableDirs {
		prevReadableDirs[k] = v
	}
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
	finalizeWarnings := func() []string {
		if suppressedWarnings > 0 {
			return append(warnings, formatSuppressedWarnings(suppressedWarnings))
		}
		return warnings
	}

	existingDirs := 0
	readableNow := make(map[string]bool)
	entriesEnumerated := 0
	filesOpened := 0
	cappedEntries := false
	cappedFiles := false
	cappedJobs := false
	seenIDs := make(map[string]int)

	for dirIdx, dirSpec := range dirs {
		if err := ctx.Err(); err != nil {
			return ProviderResult{}, fmt.Errorf("launchd load cancelled: %w", err)
		}
		if strings.ContainsAny(dirSpec.Path, "\x00\r\n") {
			if !autoMode {
				return ProviderResult{}, fmt.Errorf("invalid launchd explicit directory #%d", dirIdx+1)
			}
			continue
		}
		dirFile, err := openDirNoFollowReadOnly(dirSpec.Path, "launchd directory")
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if !autoMode {
					return ProviderResult{}, fmt.Errorf("launchd explicit directory #%d not found", dirIdx+1)
				}
				if prevReadableDirs[dirSpec.Path] {
					addWarning(fmt.Sprintf("launchd %s: directory no longer exists (previously readable)", dirSpec.Scope))
				}
				continue
			}
			if !autoMode {
				return ProviderResult{}, fmt.Errorf("read launchd explicit directory #%d: %s", dirIdx+1, formatLaunchdPathSafeError(err))
			}
			addWarning(fmt.Sprintf("launchd %s: %s", dirSpec.Scope, formatLaunchdPathSafeError(err)))
			continue
		}

		existingDirs++
		readableNow[dirSpec.Path] = true

		// M-1 true cap-before-work: stream directory entries in bounded batches,
		// stopping immediately at maxLaunchdDirEntries before sorting or opening files.
		remainingEntries := maxLaunchdDirEntries - entriesEnumerated
		if remainingEntries <= 0 {
			// Probe one entry to check whether this directory actually had entries we skipped.
			probe, probeErr := dirFile.ReadDir(1)
			_ = dirFile.Close()
			if len(probe) > 0 {
				skippedCount += len(probe)
				if !cappedEntries {
					cappedEntries = true
					addWarning(fmt.Sprintf("truncated directory scan at %d launchd entries (skipped_count is a lower bound)", maxLaunchdDirEntries))
				}
			} else if probeErr != nil && !errors.Is(probeErr, io.EOF) {
				addWarning(fmt.Sprintf("launchd %s: %s", dirSpec.Scope, formatLaunchdPathSafeError(probeErr)))
			}
			continue
		}

		entries, hitCap, readDirErr := readBoundedDirEntries(ctx, dirFile, remainingEntries)
		entriesEnumerated += len(entries)
		if readDirErr != nil {
			_ = dirFile.Close()
			if ctx.Err() != nil {
				return ProviderResult{}, fmt.Errorf("launchd load cancelled: %w", ctx.Err())
			}
			if !autoMode {
				return ProviderResult{}, fmt.Errorf("read launchd explicit directory #%d: %s", dirIdx+1, formatLaunchdPathSafeError(readDirErr))
			}
			addWarning(fmt.Sprintf("launchd %s: %s", dirSpec.Scope, formatLaunchdPathSafeError(readDirErr)))
			continue
		}
		if hitCap {
			skippedCount++
			if !cappedEntries {
				cappedEntries = true
				addWarning(fmt.Sprintf("truncated directory scan at %d launchd entries (skipped_count is a lower bound)", maxLaunchdDirEntries))
			}
		}

		// Deterministic sorted order over the bounded enumerated slice only.
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})

		for idx, ent := range entries {
			if idx%16 == 0 {
				if err := ctx.Err(); err != nil {
					_ = dirFile.Close()
					return ProviderResult{}, fmt.Errorf("launchd load cancelled: %w", err)
				}
			}
			name := ent.Name()
			if !strings.HasSuffix(name, ".plist") || ent.IsDir() {
				continue
			}

			// Cap-before-work on opened files and emitted jobs.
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

			raw, readErr := readLaunchdPlistFileAt(dirFile, name)
			if readErr != nil {
				skippedCount++
				addWarning(fmt.Sprintf("launchd %s:%s: %s", dirSpec.Scope, safeLaunchdWarningFileID(name), formatLaunchdPathSafeError(readErr)))
				continue
			}

			job, hasSchedule, itemWarns, parseErr := parseLaunchdPlist(raw, dirSpec.Scope, name, now)
			for _, w := range itemWarns {
				addWarning(w)
			}
			if parseErr != nil {
				skippedCount++
				addWarning(fmt.Sprintf("launchd %s:%s: %s", dirSpec.Scope, safeLaunchdWarningFileID(name), formatLaunchdPathSafeError(parseErr)))
				continue
			}
			if !hasSchedule {
				// Pure on-demand XPC/MachServices/WatchPaths/QueueDirectories/socket plist.
				continue
			}

			baseID := job.ID
			if count, exists := seenIDs[baseID]; exists {
				seenIDs[baseID] = count + 1
				suffix := fmt.Sprintf("#%d", count+1)
				job.ID = truncateUTF8Bytes(baseID, maxJobKeyBytes-len(suffix)) + suffix
			} else {
				seenIDs[baseID] = 1
			}
			jobs = append(jobs, job)
		}
		_ = dirFile.Close()
	}

	p.mu.Lock()
	p.lastEntriesEnumerated = entriesEnumerated
	p.mu.Unlock()

	if autoMode && existingDirs == 0 {
		if prevEverSucceeded {
			return ProviderResult{}, errors.New("launchd directories not found (previously available)")
		}
		// Preserve accumulated permission/symlink warnings instead of dropping them on Unavailable.
		return ProviderResult{
			Unavailable:  true,
			Warnings:     finalizeWarnings(),
			SkippedCount: skippedCount,
		}, nil
	}

	p.mu.Lock()
	p.everSucceeded = true
	if p.everReadableDirs == nil {
		p.everReadableDirs = make(map[string]bool, len(readableNow))
	}
	for k := range readableNow {
		p.everReadableDirs[k] = true
	}
	p.mu.Unlock()

	return ProviderResult{
		Jobs:         jobs,
		Warnings:     finalizeWarnings(),
		SkippedCount: skippedCount,
	}, nil
}

// readBoundedDirEntries streams entries from dirFile in batches up to limit,
// stopping immediately when limit is reached and issuing a single 1-entry probe
// to distinguish exact-limit from genuine truncation.
func readBoundedDirEntries(ctx context.Context, dirFile *os.File, limit int) ([]os.DirEntry, bool, error) {
	if limit <= 0 {
		return nil, false, nil
	}
	var out []os.DirEntry
	for len(out) < limit {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		want := launchdReadDirBatch
		if rem := limit - len(out); rem < want {
			want = rem
		}
		batch, err := dirFile.ReadDir(want)
		out = append(out, batch...)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out, false, nil
			}
			return nil, false, err
		}
		if len(batch) == 0 {
			return out, false, nil
		}
	}
	// Exact-cap probe: check if at least one more entry exists beyond limit.
	probe, err := dirFile.ReadDir(1)
	if len(probe) > 0 {
		return out, true, nil
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return out, false, err
	}
	return out, false, nil
}

func readLaunchdPlistFileAt(dirFile *os.File, name string) ([]byte, error) {
	f, err := openRegularFileAtNoFollowReadOnly(dirFile, name, "launchd plist")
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

// formatPathStrippedError formats OS/parser errors without echoing raw
// filesystem paths from *os.PathError / *os.LinkError (M-2).
func formatPathStrippedError(err error) string {
	return formatLaunchdPathSafeError(err)
}

// formatLaunchdPathSafeError formats OS/parser errors without echoing raw
// filesystem paths from *os.PathError / *os.LinkError (M-2).
func formatLaunchdPathSafeError(err error) string {
	if err == nil {
		return ""
	}
	var pe *os.PathError
	if errors.As(err, &pe) && pe.Err != nil {
		return FormatSafeError(pe.Err)
	}
	var le *os.LinkError
	if errors.As(err, &le) && le.Err != nil {
		return FormatSafeError(le.Err)
	}
	return FormatSafeError(err)
}

func shortLaunchdHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// safeLaunchdWarningFileID applies the declared M-2/M-2-R warning filename scheme:
// ordinary grammar-safe single-token filenames that pass the segment-aware
// !looksLikeSecretToken scan appear as-is; all other filenames are replaced by
// a non-reversible 64-bit "plist#<16hex>" SHA-256 prefix.
func safeLaunchdWarningFileID(name string) string {
	base := filepath.Base(name)
	if isSafeLaunchdFilename(base) && !looksLikeSecretToken(strings.TrimSuffix(base, ".plist")) {
		return base
	}
	return "plist#" + shortLaunchdHash(name)
}

func safeLaunchdWarningLabel(label string) string {
	if isSafeLaunchdLabel(label) && !looksLikeSecretToken(label) {
		return label
	}
	return "label#" + shortLaunchdHash(label)
}

// launchdJobID builds a collision-resistant JobSpec.ID strictly within
// maxJobKeyBytes (256 B), using a deterministic SHA-256 suffix when
// scope+":"+label exceeds the cap (mirroring systemdJobID).
func launchdJobID(scope, label string) string {
	full := scope + ":" + label
	if len(full) <= maxJobKeyBytes {
		return full
	}
	suffix := "-" + shortLaunchdHash(full)
	return truncateUTF8Bytes(full, maxJobKeyBytes-len(suffix)) + suffix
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
		scope = "custom"
	}

	safeLabel := safeLaunchdWarningLabel(label)
	warnLabel := safeLabel
	var warnings []string
	disabled := false
	if disVal, exists := root.dictVal["Disabled"]; exists {
		if disVal.kind == plistBool {
			disabled = disVal.boolVal
		} else {
			warnings = append(warnings, fmt.Sprintf("launchd %s: ignored non-boolean Disabled", warnLabel))
		}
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
					warnings = append(warnings, fmt.Sprintf("launchd %s: skipped non-dict StartCalendarInterval element", warnLabel))
					continue
				}
				dicts = append(dicts, elem.dictVal)
			}
		default:
			warnings = append(warnings, fmt.Sprintf("launchd %s: invalid StartCalendarInterval type", warnLabel))
		}
		if len(dicts) > maxCalendarExprsPerTimer {
			warnings = append(warnings, fmt.Sprintf("launchd %s: truncated StartCalendarInterval entries at %d", warnLabel, maxCalendarExprsPerTimer))
			dicts = dicts[:maxCalendarExprsPerTimer]
		}
		for _, d := range dicts {
			expr, ok := launchdCalendarDictToOnCalendar(d)
			if !ok {
				warnings = append(warnings, fmt.Sprintf("launchd %s: skipped invalid StartCalendarInterval entry", warnLabel))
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
			warnings = append(warnings, fmt.Sprintf("launchd %s: ignored out-of-range StartInterval", warnLabel))
		}
	}

	// 3. RunAtLoad and KeepAlive (boolean or dict presence only).
	runAtLoad := false
	if ralVal, exists := root.dictVal["RunAtLoad"]; exists {
		if ralVal.kind == plistBool {
			runAtLoad = ralVal.boolVal
		} else {
			warnings = append(warnings, fmt.Sprintf("launchd %s: ignored non-boolean RunAtLoad", warnLabel))
		}
	}
	keepAlive := false
	if kaVal, exists := root.dictVal["KeepAlive"]; exists {
		switch kaVal.kind {
		case plistBool:
			keepAlive = kaVal.boolVal
		case plistDict:
			keepAlive = len(kaVal.dictVal) > 0
		default:
			warnings = append(warnings, fmt.Sprintf("launchd %s: ignored unsupported KeepAlive type", warnLabel))
		}
	}

	// Skip pure on-demand XPC/MachServices/WatchPaths/QueueDirectories/socket helpers
	// with zero calendar/interval/persistence triggers.
	if len(calExprs) == 0 && startInterval == 0 && !runAtLoad && !keepAlive {
		return JobSpec{}, false, warnings, nil
	}

	sched := NewNoneSchedule()
	var nextRunPtr *time.Time
	if len(calExprs) > 0 {
		calSched, calWarns, calErr := NewCalendarSchedule(calExprs, nil)
		warnings = append(warnings, calWarns...)
		if calErr != nil {
			warnings = append(warnings, fmt.Sprintf("launchd %s: calendar compile error: %s", warnLabel, FormatSafeError(calErr)))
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
	if isSafeLaunchdFilename(cleanFile) && !looksLikeSecretToken(strings.TrimSuffix(cleanFile, ".plist")) {
		rawRef = scope + ":" + cleanFile
	}

	job := JobSpec{
		SchemaVersion:     CurrentJobSpecSchemaVersion,
		ID:                launchdJobID(scope, safeLabel),
		Title:             truncateUTF8Bytes(safeLabel, maxJobSpecTitleBytes),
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
// semantics for Day + Weekday. Omitted keys become '*'. Unknown keys or
// out-of-range/non-integer values fail closed.
func launchdCalendarDictToOnCalendar(d map[string]plistValue) (string, bool) {
	for k := range d {
		switch k {
		case "Month", "Day", "Weekday", "Hour", "Minute":
		default:
			return "", false
		}
	}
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
	case "user-agent", "global-agent", "global-daemon", "system-agent", "system-daemon", "custom":
		return true
	default:
		return false
	}
}

// isSafeLaunchdLabel validates a launchd Label (typically reverse-DNS like
// com.example.backup): single-token [A-Za-z0-9._@-]+, 1..256 bytes, not
// "."/"..", and no leading '-' (no flag-shaped labels).
func isSafeLaunchdLabel(label string) bool {
	if label == "" || len(label) > maxLaunchdLabelBytes || label == "." || label == ".." || label[0] == '-' {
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

// isLaunchdNonCalendarRawPart matches "StartInterval=<1..31536000>s", "KeepAlive", or "RunAtLoad"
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
