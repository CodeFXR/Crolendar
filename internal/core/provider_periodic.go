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
	"regexp"
	"sort"
	"strings"
	"sync"
)

const (
	periodicProviderSource        = "periodic"
	periodicColor                 = "#0D9488"
	maxPeriodicConfBytes          = 512 * 1024 // 512 KiB per periodic.conf file
	maxPeriodicConfFiles          = 8          // max periodic.conf files parsed per load
	maxPeriodicConfVars           = 4096       // max variables retained from periodic.conf
	maxPeriodicDirEntries         = 1000       // cap-before-work across periodic script dir entries
	periodicReadDirBatch          = 128
	maxPeriodicScripts            = 500       // cap-before-work on emitted periodic JobSpecs
	maxPeriodicScriptInspectBytes = 16 * 1024 // static read-only inspection cap per script
	maxPeriodicWarnings           = 20
	maxPeriodicLocalDirs          = 4
	defaultPeriodicLocalBase      = "/usr/local"
)

var periodicCategories = []string{"daily", "weekly", "monthly", "security"}

type periodicEnableState uint8

const (
	periodicStateUnknown periodicEnableState = iota
	periodicStateEnabled
	periodicStateDisabled
)

type periodicConfVal struct {
	value       string
	conditional bool
}

type periodicConfResult struct {
	vars           map[string]periodicConfVal
	localPeriodic  []string
	confFiles      []string
	warnings       []string
	skippedEntries int
}

type periodicCronSchedule struct {
	rawSchedule string
	tz          string
	sched       Schedule
}

type periodicRootSpec struct {
	path        string
	scope       string // "base", "local", or "custom"
	singleCat   string // non-empty if explicit dir itself is daily/weekly/monthly/security
	explicitIdx int    // 1-based index for explicit --periodic-dir error redaction (0 for auto)
	isExplicit  bool
}

// PeriodicProvider reads FreeBSD periodic(8) scripts strictly read-only without
// executing any script or sourcing periodic.conf in a shell:
//   - Scans /etc/periodic/{daily,weekly,monthly,security} and local_periodic
//     (default /usr/local/etc/periodic/...) using O_NOFOLLOW|O_DIRECTORY and
//     Openat child opens with cap-before-work limits.
//   - Derives schedules ONLY from actual system crontab periodic lines
//     (/etc/crontab, /etc/cron.d/*, /usr/local/etc/cron.d/*) — never hardcoded.
//   - Resolves *_enable and security *_period from /etc/defaults/periodic.conf,
//     /etc/periodic.conf, /etc/periodic.conf.local, and /usr/local/etc/periodic.conf:
//     disabled scripts are never shown armed (ScheduleNone + Suspended=true), and
//     conditional/unknown scripts are stated honestly as unknown (ScheduleNone).
type PeriodicProvider struct {
	Dirs []string

	// Optional overrides for deterministic testing on non-FreeBSD hosts.
	confFiles    []string
	crontabFiles []string
	crontabDirs  []string
	baseDir      string

	mu                    sync.Mutex
	everSucceeded         bool
	lastEntriesEnumerated int
}

// NewPeriodicProvider creates a read-only FreeBSD periodic(8) provider.
// Empty dirPaths enables standard FreeBSD auto-discovery (/etc/periodic + local_periodic).
func NewPeriodicProvider(dirPaths []string) *PeriodicProvider {
	var dirs []string
	for _, raw := range dirPaths {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		dirs = append(dirs, filepath.Clean(trimmed))
	}
	return &PeriodicProvider{Dirs: dirs}
}

func (p *PeriodicProvider) Name() string {
	return periodicProviderSource
}

// CarryOverStateFrom preserves session-scoped availability tracking across
// AppState.RebuildProviders when the configured periodic directories match.
func (p *PeriodicProvider) CarryOverStateFrom(prev *PeriodicProvider) {
	if p == nil || prev == nil || len(p.Dirs) != len(prev.Dirs) {
		return
	}
	for i := range p.Dirs {
		if filepath.Clean(p.Dirs[i]) != filepath.Clean(prev.Dirs[i]) {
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

func isValidPeriodicCategory(cat string) bool {
	switch cat {
	case "daily", "weekly", "monthly", "security":
		return true
	default:
		return false
	}
}

func isSafePeriodicScriptName(name string) bool {
	if name == "" || len(name) > 128 || name[0] == '.' || name == ".." {
		return false
	}
	if strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".bak") ||
		strings.HasSuffix(name, ".sample") || strings.HasSuffix(name, ".orig") {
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

func periodicSafeScriptName(raw string) (safeName string, refSafe bool) {
	clean := strings.TrimSpace(SanitizeText(raw))
	if isSafePeriodicScriptName(clean) && !looksLikeSecretToken(clean) {
		return clean, true
	}
	sum := sha256.Sum256([]byte(raw))
	return "script#" + hex.EncodeToString(sum[:8]), false
}

func (p *PeriodicProvider) ListJobs(ctx context.Context) (ProviderResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if p == nil {
		return ProviderResult{}, errors.New("periodic provider is nil")
	}
	if err := ctx.Err(); err != nil {
		return ProviderResult{}, fmt.Errorf("periodic load cancelled: %w", err)
	}

	p.mu.Lock()
	prevEverSucceeded := p.everSucceeded
	explicitDirs := cloneStrings(p.Dirs)
	confFilesOverride := cloneStrings(p.confFiles)
	crontabFilesOverride := cloneStrings(p.crontabFiles)
	crontabDirsOverride := cloneStrings(p.crontabDirs)
	baseDirOverride := p.baseDir
	p.mu.Unlock()

	var warnings []string
	suppressedWarnings := 0
	skippedCount := 0
	addWarning := func(msg string) {
		clean := SanitizeText(msg)
		if clean == "" {
			return
		}
		if len(warnings) < maxPeriodicWarnings {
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

	// 1. Load periodic.conf hierarchy statically (read-only, O_NOFOLLOW, never shell-sourced).
	confRes := loadPeriodicConfHierarchy(ctx, confFilesOverride)
	for _, w := range confRes.warnings {
		addWarning(w)
	}
	skippedCount += confRes.skippedEntries

	// 2. Determine roots to scan.
	autoMode := len(explicitDirs) == 0
	var roots []periodicRootSpec
	if autoMode {
		baseRoot := baseDirOverride
		if baseRoot == "" {
			baseRoot = "/etc/periodic"
		}
		roots = append(roots, periodicRootSpec{
			path:  filepath.Clean(baseRoot),
			scope: "base",
		})
		seenRoots := map[string]bool{filepath.Clean(baseRoot): true}
		for _, ld := range confRes.localPeriodic {
			cleanLD := filepath.Clean(ld)
			if seenRoots[cleanLD] {
				continue
			}
			seenRoots[cleanLD] = true
			roots = append(roots, periodicRootSpec{
				path:  cleanLD,
				scope: "local",
			})
		}
	} else {
		for idx, rawDir := range explicitDirs {
			if strings.ContainsAny(rawDir, "\x00\r\n") {
				return ProviderResult{}, fmt.Errorf("invalid periodic explicit directory #%d", idx+1)
			}
			clean := filepath.Clean(rawDir)
			spec := periodicRootSpec{
				path:        clean,
				scope:       "custom",
				explicitIdx: idx + 1,
				isExplicit:  true,
			}
			if isValidPeriodicCategory(filepath.Base(clean)) {
				spec.singleCat = filepath.Base(clean)
			}
			roots = append(roots, spec)
		}
	}

	// 3. Extract real periodic schedules from system crontabs (never hardcoded).
	catSchedules, schedWarns := loadPeriodicCrontabSchedules(ctx, crontabFilesOverride, crontabDirsOverride)
	for _, w := range schedWarns {
		addWarning(w)
	}

	// 4. Scan periodic directories with O_NOFOLLOW + Openat + cap-before-work.
	var jobs []JobSpec
	seenIDs := make(map[string]int)
	existingDirs := 0
	entriesEnumerated := 0
	cappedEntries := false
	cappedJobs := false

	scanCategoryDir := func(catDirPath, cat, scopeTag string, rootSpec periodicRootSpec) error {
		dirFile, err := openDirNoFollowReadOnly(catDirPath, "periodic directory")
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			if rootSpec.isExplicit {
				addWarning(fmt.Sprintf("periodic explicit directory #%d (%s): %s", rootSpec.explicitIdx, cat, formatPathStrippedError(err)))
			} else {
				addWarning(fmt.Sprintf("periodic %s (%s): %s", cat, scopeTag, formatPathStrippedError(err)))
			}
			return nil
		}
		defer dirFile.Close()
		existingDirs++

		var names []string
		for {
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("periodic load cancelled: %w", err)
			}
			if entriesEnumerated >= maxPeriodicDirEntries {
				// 1-entry probe so exact-cap dirs never falsely report truncation.
				probe, probeErr := dirFile.ReadDir(1)
				if len(probe) > 0 {
					skippedCount += len(probe)
					if !cappedEntries {
						cappedEntries = true
						addWarning(fmt.Sprintf("periodic directory scan truncated at %d entries (skipped count is a lower bound)", maxPeriodicDirEntries))
					}
				} else if probeErr != nil && probeErr != io.EOF {
					addWarning(fmt.Sprintf("periodic %s: %s", cat, formatPathStrippedError(probeErr)))
				}
				break
			}
			want := periodicReadDirBatch
			if rem := maxPeriodicDirEntries - entriesEnumerated; rem < want {
				want = rem
			}
			batch, readErr := dirFile.ReadDir(want)
			entriesEnumerated += len(batch)
			for _, ent := range batch {
				name := ent.Name()
				if name == "" || name[0] == '.' || strings.HasSuffix(name, "~") ||
					strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, ".sample") || strings.HasSuffix(name, ".orig") {
					continue
				}
				names = append(names, name)
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				addWarning(fmt.Sprintf("periodic %s: %s", cat, formatPathStrippedError(readErr)))
				break
			}
		}
		sort.Strings(names)

		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("periodic load cancelled: %w", err)
			}
			if len(jobs) >= maxPeriodicScripts {
				skippedCount++
				if !cappedJobs {
					cappedJobs = true
					addWarning(fmt.Sprintf("truncated at %d periodic scripts", maxPeriodicScripts))
				}
				continue
			}

			safeName, refSafe := periodicSafeScriptName(name)
			f, openErr := openRegularFileAtNoFollowReadOnly(dirFile, name, "periodic script")
			if openErr != nil {
				skippedCount++
				addWarning(fmt.Sprintf("periodic/%s/%s: %s", cat, safeName, formatPathStrippedError(openErr)))
				continue
			}
			st, statErr := f.Stat()
			if statErr != nil {
				_ = f.Close()
				skippedCount++
				addWarning(fmt.Sprintf("periodic/%s/%s: %s", cat, safeName, formatPathStrippedError(statErr)))
				continue
			}
			// Match FreeBSD /usr/sbin/periodic: non-executable files are skipped cleanly.
			if st.Mode()&0o111 == 0 {
				_ = f.Close()
				continue
			}
			rawHead, readErr := io.ReadAll(io.LimitReader(f, maxPeriodicScriptInspectBytes))
			_ = f.Close()
			if readErr != nil {
				skippedCount++
				addWarning(fmt.Sprintf("periodic/%s/%s: %s", cat, safeName, formatPathStrippedError(readErr)))
				continue
			}

			enableVar, periodVar := inspectPeriodicScriptGateVars(cat, name, string(rawHead), confRes.vars)
			state, resolvedSched, scheduled := resolvePeriodicScriptStatus(cat, enableVar, periodVar, confRes.vars, catSchedules)

			baseID := fmt.Sprintf("%s:%s:%s", cat, scopeTag, safeName)
			id := baseID
			if cnt, exists := seenIDs[baseID]; exists {
				seenIDs[baseID] = cnt + 1
				id = fmt.Sprintf("%s#%d", baseID, cnt+1)
			} else {
				seenIDs[baseID] = 1
			}

			title := fmt.Sprintf("periodic/%s/%s", cat, safeName)
			owner := cat
			rawRef := fmt.Sprintf("periodic:%s:%s", cat, safeName)
			if !refSafe {
				rawRef = fmt.Sprintf("periodic:%s", cat)
			}

			var sched Schedule
			var rawSched string
			var schedLabel string
			var tz string
			suspended := false

			switch state {
			case periodicStateDisabled:
				sched = NewNoneSchedule()
				suspended = true
				schedLabel = fmt.Sprintf("periodic · %s (disabled)", cat)
			case periodicStateEnabled:
				if scheduled {
					sched = resolvedSched.sched
					rawSched = resolvedSched.rawSchedule
					tz = resolvedSched.tz
					schedLabel = formatPeriodicScheduledLabel(cat, resolvedSched.rawSchedule, resolvedSched.tz, false)
				} else {
					sched = NewNoneSchedule()
					schedLabel = fmt.Sprintf("periodic · %s (not scheduled)", cat)
				}
			default: // periodicStateUnknown
				sched = NewNoneSchedule()
				if scheduled {
					rawSched = resolvedSched.rawSchedule
					tz = resolvedSched.tz
					schedLabel = formatPeriodicScheduledLabel(cat, resolvedSched.rawSchedule, resolvedSched.tz, true)
				} else {
					schedLabel = fmt.Sprintf("periodic · %s (enable state unknown)", cat)
				}
			}

			jobs = append(jobs, JobSpec{
				SchemaVersion:     CurrentJobSpecSchemaVersion,
				ID:                truncateUTF8Bytes(id, maxJobKeyBytes),
				Title:             truncateUTF8Bytes(title, maxJobSpecTitleBytes),
				Source:            periodicProviderSource,
				Owner:             truncateUTF8Bytes(owner, maxJobSpecOwnerBytes),
				RawSchedule:       truncateUTF8Bytes(rawSched, maxJobSpecRawScheduleBytes),
				RawSourceRef:      truncateUTF8Bytes(rawRef, maxJobSpecRawSourceRefBytes),
				TimeZone:          tz,
				ScheduleLabel:     truncateUTF8Bytes(schedLabel, maxJobSpecScheduleLabelBytes),
				Color:             periodicColor,
				Schedule:          sched,
				Suspended:         suspended,
				HistoryNotCovered: true, // periodic(8) mails/logs text without a structured per-script exit database.
			})
		}
		return nil
	}

	for _, rootSpec := range roots {
		if err := ctx.Err(); err != nil {
			return ProviderResult{}, fmt.Errorf("periodic load cancelled: %w", err)
		}
		if rootSpec.singleCat != "" {
			if err := scanCategoryDir(rootSpec.path, rootSpec.singleCat, rootSpec.scope, rootSpec); err != nil {
				return ProviderResult{}, err
			}
			continue
		}
		// Verify root itself is not a symlinked directory before scanning category subdirs.
		rootFD, rootErr := openDirNoFollowReadOnly(rootSpec.path, "periodic root directory")
		if rootErr != nil {
			if errors.Is(rootErr, os.ErrNotExist) {
				if rootSpec.isExplicit {
					return ProviderResult{}, fmt.Errorf("periodic explicit directory #%d not found", rootSpec.explicitIdx)
				}
				continue
			}
			if rootSpec.isExplicit {
				return ProviderResult{}, fmt.Errorf("periodic explicit directory #%d: %s", rootSpec.explicitIdx, formatPathStrippedError(rootErr))
			}
			addWarning(fmt.Sprintf("periodic %s root: %s", rootSpec.scope, formatPathStrippedError(rootErr)))
			continue
		}
		_ = rootFD.Close()

		for _, cat := range periodicCategories {
			if err := scanCategoryDir(filepath.Join(rootSpec.path, cat), cat, rootSpec.scope, rootSpec); err != nil {
				return ProviderResult{}, err
			}
		}
	}

	p.mu.Lock()
	p.lastEntriesEnumerated = entriesEnumerated
	p.mu.Unlock()

	if existingDirs == 0 {
		if !autoMode {
			return ProviderResult{
				Warnings:     finalizeWarnings(),
				SkippedCount: skippedCount,
			}, nil
		}
		if prevEverSucceeded {
			return ProviderResult{}, errors.New("periodic directories unavailable (previously available)")
		}
		return ProviderResult{Unavailable: true}, nil
	}

	p.mu.Lock()
	p.everSucceeded = true
	p.mu.Unlock()

	return ProviderResult{
		Jobs:         jobs,
		Warnings:     finalizeWarnings(),
		SkippedCount: skippedCount,
	}, nil
}

func formatPeriodicScheduledLabel(cat, rawCron, tz string, unknownState bool) string {
	base := fmt.Sprintf("periodic · %s · %s", cat, rawCron)
	if tz != "" {
		base += fmt.Sprintf(" (%s)", tz)
	}
	if unknownState {
		base += " (enable state unknown)"
	}
	return base
}

// -----------------------------------------------------------------------------
// Static periodic.conf(5) parser (zero shell execution, bounded, O_NOFOLLOW)
// -----------------------------------------------------------------------------

// ParsePeriodicConfWithWarnings parses a single periodic.conf(5) document
// statically without invoking a shell. Exported for deterministic tests and fuzzing.
func ParsePeriodicConfWithWarnings(content string) (map[string]string, map[string]bool, []string) {
	vars := make(map[string]periodicConfVal)
	var warns []string
	parsePeriodicConfContent(content, vars, &warns)
	resolved := make(map[string]string, len(vars))
	conditional := make(map[string]bool)
	for k, v := range vars {
		if v.conditional {
			conditional[k] = true
		} else {
			resolved[k] = v.value
		}
	}
	return resolved, conditional, warns
}

func loadPeriodicConfHierarchy(ctx context.Context, overrideFiles []string) periodicConfResult {
	res := periodicConfResult{
		vars: make(map[string]periodicConfVal),
	}
	initial := overrideFiles
	if len(initial) == 0 {
		initial = []string{
			"/etc/defaults/periodic.conf",
			"/etc/periodic.conf",
			"/etc/periodic.conf.local",
			"/usr/local/etc/periodic.conf",
		}
	}

	seen := make(map[string]bool)
	queue := append([]string(nil), initial...)
	filesRead := 0

	for i := 0; i < len(queue); i++ {
		if ctx != nil && ctx.Err() != nil {
			break
		}
		if filesRead >= maxPeriodicConfFiles {
			res.skippedEntries++
			res.warnings = append(res.warnings, fmt.Sprintf("periodic.conf file list truncated at %d files", maxPeriodicConfFiles))
			break
		}
		path := filepath.Clean(strings.TrimSpace(queue[i]))
		if path == "" || seen[path] || strings.ContainsAny(path, "\x00\r\n") {
			continue
		}
		seen[path] = true

		f, err := openRegularFileNoFollowReadOnly(path, "periodic.conf")
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, os.ErrPermission) {
				res.warnings = append(res.warnings, fmt.Sprintf("periodic.conf #%d: %s", i+1, formatPathStrippedError(err)))
			}
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(f, maxPeriodicConfBytes+1))
		_ = f.Close()
		if readErr != nil {
			res.warnings = append(res.warnings, fmt.Sprintf("periodic.conf #%d: %s", i+1, formatPathStrippedError(readErr)))
			continue
		}
		if len(data) > maxPeriodicConfBytes {
			res.skippedEntries++
			res.warnings = append(res.warnings, fmt.Sprintf("periodic.conf #%d exceeds 512 KiB limit", i+1))
			continue
		}
		filesRead++
		res.confFiles = append(res.confFiles, path)
		parsePeriodicConfContent(string(data), res.vars, &res.warnings)

		// Honor periodic_conf_files only when using default FreeBSD layout and only
		// for clean absolute paths inside /etc or /usr/local/etc (no traversal).
		if len(overrideFiles) == 0 && i == 0 {
			if pcf, ok := res.vars["periodic_conf_files"]; ok && !pcf.conditional {
				for _, tok := range strings.Fields(pcf.value) {
					cleanTok := filepath.Clean(tok)
					if isSafePeriodicConfPath(cleanTok) && !seen[cleanTok] {
						queue = append(queue, cleanTok)
					}
				}
			}
		}
	}

	// Resolve local_periodic directories (default /usr/local/etc/periodic).
	localDirs := []string{"/usr/local/etc/periodic"}
	if lp, ok := res.vars["local_periodic"]; ok && !lp.conditional {
		localDirs = nil
		for _, tok := range strings.Fields(lp.value) {
			if len(localDirs) >= maxPeriodicLocalDirs {
				res.warnings = append(res.warnings, fmt.Sprintf("local_periodic truncated at %d directories", maxPeriodicLocalDirs))
				break
			}
			if isSafePeriodicDirPath(tok) {
				localDirs = append(localDirs, filepath.Clean(tok))
			}
		}
	}
	res.localPeriodic = localDirs
	return res
}

func isSafePeriodicConfPath(p string) bool {
	if p == "" || len(p) > 256 || !strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
		return false
	}
	return strings.HasPrefix(p, "/etc/") || strings.HasPrefix(p, "/usr/local/etc/")
}

func isSafePeriodicDirPath(p string) bool {
	if p == "" || len(p) > 256 || !strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
		return false
	}
	if strings.ContainsAny(p, "\x00\r\n \t\"'`|$&<>=") {
		return false
	}
	return true
}

func parsePeriodicConfContent(content string, vars map[string]periodicConfVal, warnings *[]string) {
	depth := 0
	cappedVars := false
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Track top-level shell control structures / function blocks so conditional
		// assignments (like daily_backup_gpart_enable inside `if [ ... ]` in
		// /etc/defaults/periodic.conf) are never falsely treated as unconditional.
		if isShellBlockClose(line) {
			if depth > 0 {
				depth--
			}
			continue
		}
		if isShellBlockMiddle(line) {
			continue
		}
		if isShellBlockOpen(line) {
			depth++
			if strings.HasSuffix(line, "fi") || strings.HasSuffix(line, "esac") || strings.HasSuffix(line, "done") || strings.HasSuffix(line, "}") {
				if depth > 0 {
					depth--
				}
			}
			continue
		}

		key, rawVal, ok := splitPeriodicConfAssignment(line)
		if !ok {
			continue
		}
		if _, exists := vars[key]; !exists && len(vars) >= maxPeriodicConfVars {
			if !cappedVars && warnings != nil {
				cappedVars = true
				*warnings = append(*warnings, fmt.Sprintf("periodic.conf variables truncated at %d entries", maxPeriodicConfVars))
			}
			continue
		}

		if depth > 0 {
			vars[key] = periodicConfVal{conditional: true}
			continue
		}

		val, dynamic := decodePeriodicConfValue(rawVal)
		if dynamic {
			vars[key] = periodicConfVal{conditional: true}
			continue
		}
		vars[key] = periodicConfVal{value: val, conditional: false}
	}
}

func isShellBlockOpen(line string) bool {
	if strings.HasPrefix(line, "if ") || strings.HasPrefix(line, "if\t") ||
		strings.HasPrefix(line, "case ") || strings.HasPrefix(line, "case\t") ||
		strings.HasPrefix(line, "for ") || strings.HasPrefix(line, "for\t") ||
		strings.HasPrefix(line, "while ") || strings.HasPrefix(line, "while\t") ||
		strings.HasPrefix(line, "until ") || strings.HasPrefix(line, "until\t") {
		return true
	}
	if strings.Contains(line, "()") && strings.HasSuffix(line, "{") {
		return true
	}
	return line == "{"
}

func isShellBlockMiddle(line string) bool {
	return line == "else" || strings.HasPrefix(line, "elif ") || strings.HasPrefix(line, "elif\t") ||
		strings.HasPrefix(line, "else ") || line == "then"
}

func isShellBlockClose(line string) bool {
	return line == "fi" || line == "esac" || line == "done" || line == "}" ||
		strings.HasPrefix(line, "fi ") || strings.HasPrefix(line, "fi;") ||
		strings.HasPrefix(line, "esac ") || strings.HasPrefix(line, "esac;") ||
		strings.HasPrefix(line, "done ") || strings.HasPrefix(line, "done;")
}

func splitPeriodicConfAssignment(line string) (key, rawVal string, ok bool) {
	eq := strings.IndexByte(line, '=')
	if eq <= 0 {
		return "", "", false
	}
	k := strings.TrimSpace(line[:eq])
	if !isValidEnvName(k) || len(k) > 128 {
		return "", "", false
	}
	return k, strings.TrimSpace(line[eq+1:]), true
}

func decodePeriodicConfValue(raw string) (val string, dynamic bool) {
	if raw == "" {
		return "", false
	}
	var unquoted string
	if raw[0] == '"' || raw[0] == '\'' {
		q := raw[0]
		end := -1
		escaped := false
		for i := 1; i < len(raw); i++ {
			c := raw[i]
			if q == '"' && escaped {
				escaped = false
				continue
			}
			if q == '"' && c == '\\' {
				escaped = true
				continue
			}
			if c == q {
				end = i
				break
			}
		}
		if end < 0 {
			return "", true
		}
		unquoted = raw[1:end]
		if q == '\'' {
			return unquoted, false
		}
	} else {
		// Unquoted value ends at first '#' comment or whitespace followed by '#'.
		if hash := strings.IndexByte(raw, '#'); hash >= 0 {
			raw = raw[:hash]
		}
		unquoted = strings.TrimSpace(raw)
	}

	if strings.Contains(unquoted, "$(") || strings.Contains(unquoted, "`") {
		return "", true
	}
	// Expand only the standard FreeBSD ${_localbase} / $_localbase placeholder.
	expanded := strings.ReplaceAll(unquoted, "${_localbase}", defaultPeriodicLocalBase)
	expanded = strings.ReplaceAll(expanded, "$_localbase", defaultPeriodicLocalBase)
	if strings.Contains(expanded, "$") {
		return "", true
	}
	return expanded, false
}

// -----------------------------------------------------------------------------
// System crontab periodic schedule extraction (never hardcoded)
// -----------------------------------------------------------------------------

func loadPeriodicCrontabSchedules(ctx context.Context, crontabFilesOverride, crontabDirsOverride []string) (map[string]periodicCronSchedule, []string) {
	schedules := make(map[string]periodicCronSchedule)
	var warnings []string

	files := crontabFilesOverride
	dirs := crontabDirsOverride
	if len(files) == 0 && len(dirs) == 0 {
		files = []string{"/etc/crontab"}
		dirs = []string{"/etc/cron.d", "/usr/local/etc/cron.d"}
	}

	ingestJobs := func(jobs []JobSpec) {
		for _, j := range jobs {
			if j.Schedule.Kind != ScheduleCron {
				continue
			}
			cats := extractPeriodicCategoriesFromCommand(j.Title)
			for _, cat := range cats {
				if _, exists := schedules[cat]; !exists {
					schedules[cat] = periodicCronSchedule{
						rawSchedule: j.RawSchedule,
						tz:          j.TimeZone,
						sched:       j.Schedule,
					}
				}
			}
		}
	}

	for _, fpath := range files {
		if ctx != nil && ctx.Err() != nil {
			break
		}
		raw, err := readCrontabFileNoFollow(ctx, fpath, "periodic crontab")
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, os.ErrPermission) {
				warnings = append(warnings, fmt.Sprintf("periodic crontab: %s", formatPathStrippedError(err)))
			}
			continue
		}
		jobs, _, _ := parseCrontabFullWithOptions(raw, fpath, cronParseOptions{systemFormat: true})
		ingestJobs(jobs)
	}

	for _, dirPath := range dirs {
		if ctx != nil && ctx.Err() != nil {
			break
		}
		_, jobs, _, _ := scanCronDirNoFollow(ctx, dirPath, cronDirScanOptions{
			systemFormat: true,
			refPrefix:    canonicalCronDirRefPrefix(dirPath),
		})
		ingestJobs(jobs)
	}

	return schedules, warnings
}

func extractPeriodicCategoriesFromCommand(cmd string) []string {
	tokens := splitShellTokens(strings.TrimSpace(SanitizeText(cmd)))
	if len(tokens) < 2 {
		return nil
	}
	idx := 0
	for idx < len(tokens) && isEnvAssignmentToken(tokens[idx]) {
		idx++
	}
	if idx < len(tokens) && isEnvBinaryToken(tokens[idx]) {
		idx++
		for idx < len(tokens) {
			tok := stripOuterQuotes(tokens[idx])
			if tok == "--" {
				idx++
				break
			}
			if tok == "-u" || tok == "--unset" || tok == "-C" || tok == "--chdir" || tok == "-S" || tok == "--split-string" {
				idx += 2
				continue
			}
			if strings.HasPrefix(tok, "-") && len(tok) > 1 {
				idx++
				continue
			}
			if isEnvAssignmentToken(tokens[idx]) {
				idx++
				continue
			}
			break
		}
	}
	// Tolerate optional `nice [-n N]` wrapper before `periodic`.
	if idx < len(tokens) {
		tok := stripOuterQuotes(tokens[idx])
		if tok == "nice" || tok == "/usr/bin/nice" {
			idx++
			if idx < len(tokens) && stripOuterQuotes(tokens[idx]) == "-n" {
				idx += 2
			}
		}
	}
	if idx >= len(tokens) {
		return nil
	}
	bin := stripOuterQuotes(tokens[idx])
	if bin != "periodic" && bin != "/usr/sbin/periodic" {
		return nil
	}
	var cats []string
	seen := make(map[string]bool)
	for _, rawArg := range tokens[idx+1:] {
		arg := stripOuterQuotes(rawArg)
		if arg == "" || strings.HasPrefix(arg, "#") || strings.HasPrefix(arg, ">") || arg == "||" || arg == "&&" || arg == ";" || arg == "|" {
			break
		}
		if isValidPeriodicCategory(arg) && !seen[arg] {
			seen[arg] = true
			cats = append(cats, arg)
		}
	}
	return cats
}

// -----------------------------------------------------------------------------
// Static script gate inspection & enable/period state resolution
// -----------------------------------------------------------------------------

var (
	reCheckYesNoPeriod = regexp.MustCompile(`check_yesno_period\s+["']?([A-Za-z_][A-Za-z0-9_]*_enable)["']?`)
	reCaseEnableVar    = regexp.MustCompile(`case\s+["']?\$\{?([A-Za-z_][A-Za-z0-9_]*_enable)\}?["']?\s+in`)
)

func inspectPeriodicScriptGateVars(cat, scriptName, scriptHead string, conf map[string]periodicConfVal) (enableVar, periodVar string) {
	if m := reCheckYesNoPeriod.FindStringSubmatch(scriptHead); len(m) == 2 {
		ev := m[1]
		pv := strings.TrimSuffix(ev, "_enable") + "_period"
		return ev, pv
	}
	if m := reCaseEnableVar.FindStringSubmatch(scriptHead); len(m) == 2 {
		ev := m[1]
		if cat == "security" {
			return ev, strings.TrimSuffix(ev, "_enable") + "_period"
		}
		return ev, ""
	}
	// Conventional FreeBSD naming fallback: strip leading "NNN." and normalize "-" -> "_".
	slug := scriptName
	if dot := strings.IndexByte(slug, '.'); dot > 0 && dot+1 < len(slug) {
		allDigits := true
		for i := 0; i < dot; i++ {
			if slug[i] < '0' || slug[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			slug = slug[dot+1:]
		}
	}
	slug = strings.ReplaceAll(slug, "-", "_")
	slug = strings.ReplaceAll(slug, ".", "_")
	if cat == "security" {
		cand := "security_status_" + slug + "_enable"
		if _, ok := conf[cand]; ok {
			return cand, "security_status_" + slug + "_period"
		}
	} else {
		cand := cat + "_" + slug + "_enable"
		if _, ok := conf[cand]; ok {
			return cand, ""
		}
	}
	return "", ""
}

func resolvePeriodicScriptStatus(
	cat, enableVar, periodVar string,
	conf map[string]periodicConfVal,
	catSchedules map[string]periodicCronSchedule,
) (state periodicEnableState, sched periodicCronSchedule, scheduled bool) {
	if enableVar == "" {
		if s, ok := catSchedules[cat]; ok {
			return periodicStateUnknown, s, true
		}
		return periodicStateUnknown, periodicCronSchedule{}, false
	}
	ev, exists := conf[enableVar]
	if !exists || ev.conditional {
		if s, ok := catSchedules[cat]; ok {
			return periodicStateUnknown, s, true
		}
		return periodicStateUnknown, periodicCronSchedule{}, false
	}

	switch strings.ToUpper(strings.TrimSpace(ev.value)) {
	case "NO":
		return periodicStateDisabled, periodicCronSchedule{}, false
	case "YES":
		// Enabled; now determine schedule.
	default:
		if s, ok := catSchedules[cat]; ok {
			return periodicStateUnknown, s, true
		}
		return periodicStateUnknown, periodicCronSchedule{}, false
	}

	if cat != "security" {
		if s, ok := catSchedules[cat]; ok {
			return periodicStateEnabled, s, true
		}
		return periodicStateEnabled, periodicCronSchedule{}, false
	}

	// Security scripts: check *_period first ("NO" disables even when direct crontab exists).
	periodVal := ""
	if periodVar != "" {
		pv, pvExists := conf[periodVar]
		if pvExists {
			if pv.conditional {
				return periodicStateUnknown, periodicCronSchedule{}, false
			}
			periodVal = strings.ToLower(strings.TrimSpace(pv.value))
			if periodVal == "no" {
				return periodicStateDisabled, periodicCronSchedule{}, false
			}
		}
	}

	// Direct `periodic security` line in crontab takes precedence if present.
	if s, ok := catSchedules["security"]; ok {
		return periodicStateEnabled, s, true
	}

	// Otherwise, spawned via 450.status-security from daily/weekly/monthly.
	if periodVal == "daily" || periodVal == "weekly" || periodVal == "monthly" {
		wrapperKey := periodVal + "_status_security_enable"
		wv, wExists := conf[wrapperKey]
		if !wExists || wv.conditional {
			if s, ok := catSchedules[periodVal]; ok {
				return periodicStateUnknown, s, true
			}
			return periodicStateUnknown, periodicCronSchedule{}, false
		}
		switch strings.ToUpper(strings.TrimSpace(wv.value)) {
		case "NO":
			return periodicStateDisabled, periodicCronSchedule{}, false
		case "YES":
			if s, ok := catSchedules[periodVal]; ok {
				return periodicStateEnabled, s, true
			}
			return periodicStateEnabled, periodicCronSchedule{}, false
		default:
			return periodicStateUnknown, periodicCronSchedule{}, false
		}
	}

	return periodicStateUnknown, periodicCronSchedule{}, false
}
