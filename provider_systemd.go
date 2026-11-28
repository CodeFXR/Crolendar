package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultSystemdColor      = "#0F766E"
	maxSystemdBytes          = 2 << 20 // 2 MiB stdout limit per systemctl call
	maxSystemdTimers         = 2000
	maxSystemdWarnings       = 20
	maxSystemdShowBatch      = 200
	maxSystemdSearchDays     = 3660 // 10 years of evaluated days (sparse years/months jump in O(1))
	maxCalendarExprsPerTimer = 32
	maxCalendarExprLen       = 512
	maxCalendarFieldParts    = 64
	minSystemdYear           = 1970
	maxSystemdYear           = 2199 // systemd.time(7) CALENDAR_YEAR_MAX
	usecPerSecond            = 1_000_000
	usecPerMinute            = 60 * usecPerSecond
)

// SystemdScope controls which systemd manager scopes SystemdProvider queries.
type SystemdScope string

const (
	SystemdScopeAuto   SystemdScope = "auto"
	SystemdScopeAll    SystemdScope = "all"
	SystemdScopeUser   SystemdScope = "user"
	SystemdScopeSystem SystemdScope = "system"
	SystemdScopeOff    SystemdScope = "off"
)

// ParseSystemdScope validates a --systemd CLI flag value.
func ParseSystemdScope(raw string) (SystemdScope, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return SystemdScopeAuto, nil
	case "all", "both":
		return SystemdScopeAll, nil
	case "user":
		return SystemdScopeUser, nil
	case "system":
		return SystemdScopeSystem, nil
	case "off", "none", "false", "disabled":
		return SystemdScopeOff, nil
	default:
		return "", fmt.Errorf("invalid --systemd scope %q (use auto, all, user, system, or off)", raw)
	}
}

type systemctlRunner func(ctx context.Context, args ...string) (stdout, stderr string, err error)

// SystemdProvider implements read-only JobProvider and WarningProvider for
// local systemd timers via `systemctl list-timers --all --output=json` (with
// pre-v245 fallback to `list-units --type=timer`) and batched `systemctl show`.
type SystemdProvider struct {
	Scope    SystemdScope
	Explicit bool
	runCmd   systemctlRunner

	mu            sync.Mutex
	everSucceeded bool
	lastScopeJobs map[string][]JobItem
}

// NewSystemdProvider constructs a read-only systemd timer provider.
// When explicit is false (auto-discovery), unavailable systemd / missing systemctl
// degrades cleanly to zero jobs with no error banner for non-systemd distros.
func NewSystemdProvider(scope SystemdScope, explicit bool) *SystemdProvider {
	if scope == "" {
		scope = SystemdScopeAuto
	}
	return &SystemdProvider{
		Scope:    scope,
		Explicit: explicit,
	}
}

func (p *SystemdProvider) Name() string {
	return "systemd"
}

func (p *SystemdProvider) Load(ctx context.Context) ([]JobItem, error) {
	items, _, err := p.LoadWithWarnings(ctx)
	return items, err
}

func (p *SystemdProvider) LoadWithWarnings(ctx context.Context) ([]JobItem, []string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if p == nil || p.Scope == SystemdScopeOff {
		return nil, nil, nil
	}

	scopes := p.targetScopes()
	if len(scopes) == 0 {
		return nil, nil, nil
	}

	runner := p.runCmd
	if runner == nil {
		runner = runSystemctlCommand
	}

	p.mu.Lock()
	prevEverSucceeded := p.everSucceeded
	prevScopeSnapshot := make(map[string][]JobItem, len(p.lastScopeJobs))
	for k, v := range p.lastScopeJobs {
		if len(v) > 0 {
			prevScopeSnapshot[k] = append([]JobItem(nil), v...)
		}
	}
	p.mu.Unlock()

	var jobs []JobItem
	var warnings []string
	suppressed := 0
	addWarn := func(msg string) {
		if len(warnings) < maxSystemdWarnings {
			warnings = append(warnings, msg)
		} else {
			suppressed++
		}
	}

	var firstRealErr error
	var firstUnavailErr error
	warnedRealErr := false
	warnedUnavailErr := false
	succeededScopes := 0
	unavailableScopes := 0
	updatedScopes := make(map[string][]JobItem, len(scopes))

	for _, sc := range scopes {
		if ctx.Err() != nil {
			return nil, nil, fmt.Errorf("systemd load cancelled: %w", ctx.Err())
		}
		scJobs, scWarns, unavail, err := loadSystemdScope(ctx, runner, sc, maxSystemdTimers-len(jobs))
		for _, w := range scWarns {
			addWarn(w)
		}
		if err != nil {
			if unavail {
				unavailableScopes++
				if firstUnavailErr == nil {
					firstUnavailErr = err
				}
			} else if firstRealErr == nil {
				firstRealErr = err
			}
			// Preserve last-known timers for this scope if it previously succeeded,
			// so a transient per-scope failure never silently wipes healthy timers.
			if cached := prevScopeSnapshot[sc]; len(cached) > 0 {
				rem := maxSystemdTimers - len(jobs)
				if rem > 0 {
					if len(cached) > rem {
						jobs = append(jobs, cached[:rem]...)
					} else {
						jobs = append(jobs, cached...)
					}
				}
				addWarn(fmt.Sprintf("systemd %s reload failed (showing last known timers): %s", sc, sanitizeText(err.Error())))
				if unavail {
					warnedUnavailErr = true
				} else {
					warnedRealErr = true
				}
			}
			continue
		}
		succeededScopes++
		updatedScopes[sc] = append([]JobItem(nil), scJobs...)
		jobs = append(jobs, scJobs...)
		if len(jobs) >= maxSystemdTimers {
			addWarn(fmt.Sprintf("systemd timer cap (%d) reached; remaining timers ignored", maxSystemdTimers))
			break
		}
	}

	if succeededScopes > 0 {
		p.mu.Lock()
		p.everSucceeded = true
		if p.lastScopeJobs == nil {
			p.lastScopeJobs = make(map[string][]JobItem, len(updatedScopes))
		}
		for sc, scJobs := range updatedScopes {
			p.lastScopeJobs[sc] = scJobs
		}
		p.mu.Unlock()
	}

	if succeededScopes == 0 {
		if suppressed > 0 {
			warnings = append(warnings, formatSuppressedWarnings(suppressed))
		}
		if firstRealErr != nil {
			return nil, warnings, firstRealErr
		}
		if (p.Explicit || prevEverSucceeded) && firstUnavailErr != nil {
			// If systemd previously loaded on this host and is now transiently unavailable,
			// surface the error so mergeReloadJobs retains last-known timers instead of wiping them.
			return nil, warnings, firstUnavailErr
		}
		// Auto mode with all scopes unavailable on first load (e.g., Alpine, Void, containers,
		// macOS, Windows): silently return zero jobs and nil error.
		if unavailableScopes == len(scopes) && !p.Explicit {
			return nil, warnings, nil
		}
	} else {
		// Always surface real operational errors (even in auto mode) if the other scope worked.
		if firstRealErr != nil && !warnedRealErr {
			addWarn(sanitizeText(firstRealErr.Error()))
		} else if p.Explicit && firstUnavailErr != nil && !warnedUnavailErr {
			// In explicit mode (e.g., --systemd=all), surface an unavailable scope as a warning.
			addWarn(sanitizeText(firstUnavailErr.Error()))
		}
	}

	if suppressed > 0 {
		warnings = append(warnings, formatSuppressedWarnings(suppressed))
	}

	return jobs, warnings, nil
}

func (p *SystemdProvider) targetScopes() []string {
	switch p.Scope {
	case SystemdScopeUser:
		return []string{"user"}
	case SystemdScopeSystem:
		return []string{"system"}
	case SystemdScopeAuto, SystemdScopeAll:
		return []string{"user", "system"}
	default:
		return nil
	}
}

func runSystemctlCommand(ctx context.Context, args ...string) (string, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, "systemctl", args...)
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr limitedBuffer
	stdout.limit = maxSystemdBytes + 1
	stderr.limit = 64 * 1024
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		if ctx.Err() != nil {
			return "", stderr.String(), fmt.Errorf("systemctl timed out: %w", ctx.Err())
		}
		if errors.Is(err, exec.ErrNotFound) {
			return "", stderr.String(), exec.ErrNotFound
		}
		return stdout.String(), stderr.String(), err
	}
	if stdout.Len() > maxSystemdBytes {
		return "", stderr.String(), fmt.Errorf("systemctl output exceeds %d byte limit", maxSystemdBytes)
	}
	return stdout.String(), stderr.String(), nil
}

func isSystemdUnavailable(err error, lowerStderr string) bool {
	if errors.Is(err, exec.ErrNotFound) {
		return true
	}
	// Never treat explicit permission/authorization denials as "systemd unavailable".
	if strings.Contains(lowerStderr, "access denied") || strings.Contains(lowerStderr, "permission denied") {
		return false
	}
	indicators := []string{
		"system has not been booted with systemd",
		"failed to connect to bus",
		"failed to connect to user scope bus",
		"failed to connect to system scope bus",
		"failed to get d-bus connection",
		"no medium found",
		"transport endpoint is not connected",
		"can't operate. failed to connect",
	}
	for _, ind := range indicators {
		if strings.Contains(lowerStderr, ind) {
			return true
		}
	}
	return false
}

func isUnsupportedJSONOutputErr(lowerStderr string) bool {
	hasOptErr := strings.Contains(lowerStderr, "unrecognized option") ||
		strings.Contains(lowerStderr, "unknown option") ||
		strings.Contains(lowerStderr, "invalid option")
	if !hasOptErr {
		return false
	}
	return strings.Contains(lowerStderr, "--output") ||
		strings.Contains(lowerStderr, "output") ||
		strings.Contains(lowerStderr, "json") ||
		strings.Contains(lowerStderr, "'o'")
}

type systemdListTimerEntry struct {
	Next      *int64 `json:"next"`
	Left      *int64 `json:"left"`
	Last      *int64 `json:"last"`
	Passed    *int64 `json:"passed"`
	Unit      string `json:"unit"`
	Activates string `json:"activates"`
}

type systemdUnitProps struct {
	ID                     string
	Description            string
	Unit                   string
	ActiveState            string
	NextElapseUSecRealtime string
	TimersCalendar         []string
	TimersMonotonic        []string
	TruncatedCalendar      int
	TruncatedMonotonic     int
}

func loadSystemdScope(ctx context.Context, runner systemctlRunner, scope string, budget int) ([]JobItem, []string, bool, error) {
	if budget <= 0 {
		return nil, nil, false, nil
	}
	scopeFlag := "--" + scope
	fromLegacyList := false

	var validEntries []systemdListTimerEntry
	var unitNames []string
	var warnings []string

	stdout, stderr, err := runner(ctx, scopeFlag, "list-timers", "--all", "--output=json", "--no-pager")
	if err != nil {
		lowerErr := strings.ToLower(strings.TrimSpace(stderr))
		if isSystemdUnavailable(err, lowerErr) {
			if errors.Is(err, exec.ErrNotFound) {
				return nil, nil, true, errors.New("systemctl command not found")
			}
			if lowerErr != "" {
				return nil, nil, true, fmt.Errorf("systemd %s scope unavailable: %s", scope, sanitizeText(lowerErr))
			}
			return nil, nil, true, fmt.Errorf("systemd %s scope unavailable", scope)
		}
		if isUnsupportedJSONOutputErr(lowerErr) {
			// Fallback for pre-v245 systemd (e.g. RHEL 8 / Debian 10) lacking list-timers --output=json.
			fromLegacyList = true
			legOut, legErr, lerr := runner(ctx, scopeFlag, "list-units", "--type=timer", "--all", "--plain", "--no-legend", "--no-pager")
			if lerr != nil {
				lowLeg := strings.ToLower(strings.TrimSpace(legErr))
				if isSystemdUnavailable(lerr, lowLeg) {
					return nil, nil, true, fmt.Errorf("systemd %s scope unavailable: %s", scope, sanitizeText(lowLeg))
				}
				if lowLeg != "" {
					return nil, nil, false, fmt.Errorf("systemctl %s list-units failed: %s", scope, sanitizeText(lowLeg))
				}
				return nil, nil, false, fmt.Errorf("systemctl %s list-units failed: %w", scope, lerr)
			}
			if len(legOut) > maxSystemdBytes {
				return nil, nil, false, fmt.Errorf("systemctl %s output exceeds %d byte limit", scope, maxSystemdBytes)
			}
			validEntries, unitNames, warnings = parseLegacyTimerUnitList(legOut, scope, budget)
		} else {
			if lowerErr != "" {
				return nil, nil, false, fmt.Errorf("systemctl %s list-timers failed: %s", scope, sanitizeText(lowerErr))
			}
			return nil, nil, false, fmt.Errorf("systemctl %s list-timers failed: %w", scope, err)
		}
	} else {
		trimmed := strings.TrimSpace(stdout)
		if trimmed == "" || trimmed == "[]" {
			return nil, nil, false, nil
		}
		if len(stdout) > maxSystemdBytes {
			return nil, nil, false, fmt.Errorf("systemctl %s output exceeds %d byte limit", scope, maxSystemdBytes)
		}

		validEntries, unitNames, warnings, err = decodeSystemdListTimersJSON([]byte(trimmed), scope, budget)
		if err != nil {
			return nil, nil, false, err
		}
	}

	if len(validEntries) == 0 {
		return nil, warnings, false, nil
	}

	// Batch-query timer calendar/monotonic properties in chunks so we avoid N+1
	// subprocess spawns and stay well under ARG_MAX.
	propsByUnit := make(map[string]systemdUnitProps, len(unitNames))
	for start := 0; start < len(unitNames); start += maxSystemdShowBatch {
		if ctx.Err() != nil {
			return nil, warnings, false, fmt.Errorf("systemd show cancelled: %w", ctx.Err())
		}
		end := start + maxSystemdShowBatch
		if end > len(unitNames) {
			end = len(unitNames)
		}
		args := make([]string, 0, 5+(end-start))
		args = append(args, scopeFlag, "show", "--property=Id,Description,TimersCalendar,TimersMonotonic,ActiveState,NextElapseUSecRealtime,Unit", "--no-pager", "--")
		args = append(args, unitNames[start:end]...)

		showOut, showErr, err := runner(ctx, args...)
		if err != nil {
			// Non-fatal fallback: keep list-timers entries (using next-run when available).
			errTxt := sanitizeText(strings.TrimSpace(showErr))
			if errTxt == "" {
				errTxt = sanitizeText(err.Error())
			}
			if fromLegacyList {
				warnings = append(warnings, fmt.Sprintf("systemd %s show failed (schedule details unavailable): %s", scope, errTxt))
			} else {
				warnings = append(warnings, fmt.Sprintf("systemd %s show failed (using next-run fallback): %s", scope, errTxt))
			}
			break
		}
		for id, pr := range parseSystemctlShowOutput(showOut) {
			propsByUnit[id] = pr
		}
	}

	items := make([]JobItem, 0, len(validEntries))
	for _, entry := range validEntries {
		pr := propsByUnit[entry.Unit]
		item, itemWarns := buildSystemdJobItem(scope, entry, pr, fromLegacyList)
		warnings = append(warnings, itemWarns...)
		items = append(items, item)
	}
	return items, warnings, false, nil
}

func parseLegacyTimerUnitList(raw, scope string, budget int) ([]systemdListTimerEntry, []string, []string) {
	var validEntries []systemdListTimerEntry
	var unitNames []string
	var warnings []string
	seenUnits := make(map[string]struct{})
	capWarned := false

	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		unit := fields[0]
		if !isValidSystemdUnitName(unit) {
			warnings = append(warnings, fmt.Sprintf("systemd %s: skipped invalid timer unit name", scope))
			continue
		}
		if _, dup := seenUnits[unit]; dup {
			continue
		}
		if len(validEntries) >= budget {
			if !capWarned {
				warnings = append(warnings, fmt.Sprintf("systemd %s timer cap reached; remaining timers ignored", scope))
				capWarned = true
			}
			break
		}
		seenUnits[unit] = struct{}{}
		validEntries = append(validEntries, systemdListTimerEntry{Unit: unit})
		unitNames = append(unitNames, unit)
	}
	return validEntries, unitNames, warnings
}

func decodeSystemdListTimersJSON(data []byte, scope string, budget int) ([]systemdListTimerEntry, []string, []string, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid systemctl %s JSON: %w", scope, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '[' {
		return nil, nil, nil, fmt.Errorf("invalid systemctl %s JSON: expected array", scope)
	}

	var validEntries []systemdListTimerEntry
	var unitNames []string
	var warnings []string
	seenUnits := make(map[string]struct{})
	capWarned := false

	for dec.More() {
		if len(validEntries) >= budget {
			if !capWarned {
				warnings = append(warnings, fmt.Sprintf("systemd %s timer cap reached; remaining timers ignored", scope))
				capWarned = true
			}
			if err := skipJSONValue(dec); err != nil {
				return nil, nil, nil, fmt.Errorf("invalid systemctl %s JSON: %w", scope, err)
			}
			continue
		}
		var e systemdListTimerEntry
		if err := dec.Decode(&e); err != nil {
			return nil, nil, nil, fmt.Errorf("invalid systemctl %s JSON entry: %w", scope, err)
		}
		if !isValidSystemdUnitName(e.Unit) {
			warnings = append(warnings, fmt.Sprintf("systemd %s: skipped invalid timer unit name", scope))
			continue
		}
		if _, dup := seenUnits[e.Unit]; dup {
			continue
		}
		seenUnits[e.Unit] = struct{}{}
		validEntries = append(validEntries, e)
		unitNames = append(unitNames, e.Unit)
	}
	if _, err := dec.Token(); err != nil {
		return nil, nil, nil, fmt.Errorf("invalid systemctl %s JSON: %w", scope, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, nil, fmt.Errorf("invalid systemctl %s JSON: trailing data", scope)
	}
	return validEntries, unitNames, warnings, nil
}

// isValidSystemdUnitName enforces systemd.unit(5)'s valid unit name grammar:
// ASCII [A-Za-z0-9:._@\-], length 1..255, no leading '-', and not '.' or '..'.
func isValidSystemdUnitName(name string) bool {
	if name == "" || len(name) > 255 || name == "." || name == ".." || name[0] == '-' {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == ':' || c == '.' || c == '_' || c == '@' || c == '\\' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// systemdJobID guarantees the persisted JobItem.ID always satisfies config.go's
// maxJobKeyBytes (256-byte) invariant even for 250..256-byte systemd unit names.
func systemdJobID(scope, unit string) string {
	raw := scope + ":" + unit
	if len(raw) <= maxJobKeyBytes {
		return raw
	}
	sum := sha256.Sum256([]byte(raw))
	hashPrefix := hex.EncodeToString(sum[:12]) // 24 hex chars
	prefix := scope + ":" + hashPrefix + ":"
	rem := maxJobKeyBytes - len(prefix)
	if rem <= 0 {
		return prefix[:maxJobKeyBytes]
	}
	// Truncate unit cleanly on UTF-8 rune boundaries.
	cut := unit
	if len(cut) > rem {
		n := 0
		for i := range cut {
			if i > rem {
				break
			}
			n = i
		}
		cut = cut[:n]
	}
	return prefix + cut
}

func parseSystemctlShowOutput(raw string) map[string]systemdUnitProps {
	out := make(map[string]systemdUnitProps)
	blocks := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n\n")
	for _, block := range blocks {
		block = strings.TrimSpace(block)
		if block == "" {
			continue
		}
		var pr systemdUnitProps
		for _, line := range strings.Split(block, "\n") {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			switch k {
			case "Id":
				pr.ID = strings.TrimSpace(v)
			case "Description":
				pr.Description = strings.TrimSpace(v)
			case "Unit":
				pr.Unit = strings.TrimSpace(v)
			case "ActiveState":
				pr.ActiveState = strings.TrimSpace(v)
			case "NextElapseUSecRealtime":
				pr.NextElapseUSecRealtime = strings.TrimSpace(v)
			case "TimersCalendar":
				if expr := extractTimersCalendarExpr(v); expr != "" {
					if len(pr.TimersCalendar) < maxCalendarExprsPerTimer {
						pr.TimersCalendar = append(pr.TimersCalendar, expr)
					} else {
						pr.TruncatedCalendar++
					}
				}
			case "TimersMonotonic":
				if spec := extractTimersMonotonicSpec(v); spec != "" {
					if len(pr.TimersMonotonic) < maxCalendarExprsPerTimer {
						pr.TimersMonotonic = append(pr.TimersMonotonic, spec)
					} else {
						pr.TruncatedMonotonic++
					}
				}
			}
		}
		if pr.ID != "" {
			out[pr.ID] = pr
		}
	}
	return out
}

// extractTimersCalendarExpr extracts the OnCalendar expression from systemd's
// `TimersCalendar={ OnCalendar=<expr> ; next_elapse=... }` property line.
func extractTimersCalendarExpr(val string) string {
	val = strings.TrimSpace(val)
	if val == "" {
		return ""
	}
	val = strings.TrimPrefix(val, "{")
	val = strings.TrimSuffix(val, "}")
	for _, part := range strings.Split(val, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "OnCalendar=") {
			return strings.TrimSpace(strings.TrimPrefix(part, "OnCalendar="))
		}
	}
	return ""
}

// extractTimersMonotonicSpec extracts the trigger clause (e.g. `OnUnitInactiveUSec=3h`)
// from `TimersMonotonic={ OnUnitInactiveUSec=3h ; next_elapse=... }`.
func extractTimersMonotonicSpec(val string) string {
	val = strings.TrimSpace(val)
	if val == "" {
		return ""
	}
	val = strings.TrimPrefix(val, "{")
	val = strings.TrimSuffix(val, "}")
	for _, part := range strings.Split(val, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "On") && strings.Contains(part, "=") {
			k, v, _ := strings.Cut(part, "=")
			k = strings.TrimSuffix(strings.TrimPrefix(k, "On"), "USec")
			k = strings.TrimSuffix(k, "Sec")
			v = strings.TrimSpace(v)
			if v != "" {
				return fmt.Sprintf("%s %s", k, v)
			}
		}
	}
	return ""
}

func parseSystemdShowTimestamp(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "n/a" || raw == "infinity" {
		return time.Time{}, false
	}
	layouts := []string{
		"Mon 2006-01-02 15:04:05 MST",
		"Mon 2006-01-02 15:04:05.999999 MST",
		"2006-01-02 15:04:05 MST",
		time.RFC3339,
	}
	for _, layout := range layouts {
		if ts, err := time.ParseInLocation(layout, raw, time.Local); err == nil {
			return ts, true
		}
	}
	return time.Time{}, false
}

func buildSystemdJobItem(scope string, entry systemdListTimerEntry, pr systemdUnitProps, fromLegacyList bool) (JobItem, []string) {
	var warnings []string

	var nextTime time.Time
	hasNext := false
	if entry.Next != nil && *entry.Next > 0 {
		nextTime = time.UnixMicro(*entry.Next)
		hasNext = true
	} else if fromLegacyList && pr.NextElapseUSecRealtime != "" {
		if ts, ok := parseSystemdShowTimestamp(pr.NextElapseUSecRealtime); ok {
			nextTime = ts
			hasNext = true
		}
	}

	// Determine whether systemd actually has this timer active/armed.
	// With JSON list-timers, `next: null` means the timer is inactive/stopped/elapsed.
	// With pre-v245 legacy list-units fallback, `ActiveState == "active"` governs strictly.
	isActive := hasNext
	if fromLegacyList {
		isActive = pr.ActiveState == "active"
	}

	if pr.TruncatedCalendar > 0 {
		warnings = append(warnings, fmt.Sprintf("%s:%s: truncated %d additional OnCalendar entries beyond cap (%d)", scope, sanitizeText(entry.Unit), pr.TruncatedCalendar, maxCalendarExprsPerTimer))
	}
	if pr.TruncatedMonotonic > 0 {
		warnings = append(warnings, fmt.Sprintf("%s:%s: truncated %d additional monotonic entries beyond cap (%d)", scope, sanitizeText(entry.Unit), pr.TruncatedMonotonic, maxCalendarExprsPerTimer))
	}

	var specs []systemdCalendarSpec
	var parsedLabels []string
	var tzName string
	for _, rawExpr := range pr.TimersCalendar {
		spec, warn, err := parseSystemdCalendar(rawExpr)
		if warn != "" {
			warnings = append(warnings, fmt.Sprintf("%s:%s: %s", scope, sanitizeText(entry.Unit), warn))
		}
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s:%s: unparseable OnCalendar %q (%v)", scope, sanitizeText(entry.Unit), sanitizeText(rawExpr), err))
			continue
		}
		specs = append(specs, spec)
		parsedLabels = append(parsedLabels, sanitizeText(rawExpr))
		if tzName == "" && spec.tzName != "" {
			tzName = spec.tzName
		}
	}

	title := sanitizeText(entry.Unit)
	if title == "" {
		title = "systemd.timer"
	}

	hasMonotonic := len(pr.TimersMonotonic) > 0
	armedNoNext := pr.ActiveState == "active" && !hasNext
	schedLabel := scope
	switch {
	case len(parsedLabels) > 0:
		base := parsedLabels[0]
		if len(parsedLabels) > 1 {
			base = fmt.Sprintf("%s (+%d)", base, len(parsedLabels)-1)
		}
		if hasMonotonic {
			base = fmt.Sprintf("%s + monotonic", base)
		}
		if !isActive {
			if armedNoNext {
				schedLabel = fmt.Sprintf("%s · %s (no next run)", scope, base)
			} else {
				schedLabel = fmt.Sprintf("%s · %s (inactive)", scope, base)
			}
		} else {
			schedLabel = fmt.Sprintf("%s · %s", scope, base)
		}
	case hasMonotonic:
		if hasNext {
			schedLabel = fmt.Sprintf("%s · monotonic (%s)", scope, sanitizeText(pr.TimersMonotonic[0]))
		} else if armedNoNext {
			schedLabel = fmt.Sprintf("%s · monotonic (%s, no next run yet)", scope, sanitizeText(pr.TimersMonotonic[0]))
		} else {
			schedLabel = fmt.Sprintf("%s · monotonic (%s, inactive)", scope, sanitizeText(pr.TimersMonotonic[0]))
		}
	case hasNext:
		schedLabel = fmt.Sprintf("%s · next %s", scope, nextTime.In(time.Local).Format("Mon 15:04"))
	default:
		if armedNoNext {
			schedLabel = fmt.Sprintf("%s · no next run", scope)
		} else {
			schedLabel = fmt.Sprintf("%s · inactive", scope)
		}
	}

	item := JobItem{
		ID:            systemdJobID(scope, entry.Unit),
		Title:         title,
		Source:        "systemd",
		TimeZone:      tzName,
		ScheduleLabel: schedLabel,
		Color:         defaultSystemdColor,
	}

	if !isActive {
		// Inactive / stopped / elapsed timer: visible in Settings only, never plotted as active.
		item.HasOccurrenceInRange = func(start, end time.Time) bool { return false }
		item.OccurrencesInRange = func(start, end time.Time) []time.Time { return nil }
		return item, warnings
	}

	if len(specs) > 0 {
		copied := append([]systemdCalendarSpec(nil), specs...)
		includeExtraNext := hasMonotonic && hasNext
		nt := nextTime
		item.HasOccurrenceInRange = func(start, end time.Time) bool {
			if includeExtraNext && !nt.Before(start) && nt.Before(end) {
				return true
			}
			for i := range copied {
				if copied[i].hasOccurrenceIn(start, end) {
					return true
				}
			}
			return false
		}
		item.OccurrencesInRange = func(start, end time.Time) []time.Time {
			var extra []time.Time
			if includeExtraNext && !nt.Before(start) && nt.Before(end) {
				extra = []time.Time{nt}
			}
			if len(copied) == 1 && len(extra) == 0 {
				return copied[0].occurrences(start, end)
			}
			return mergeSystemdOccurrences(copied, extra, start, end)
		}
		return item, warnings
	}

	if hasNext {
		nt := nextTime
		item.HasOccurrenceInRange = func(start, end time.Time) bool {
			return !nt.Before(start) && nt.Before(end)
		}
		item.OccurrencesInRange = func(start, end time.Time) []time.Time {
			if !nt.Before(start) && nt.Before(end) {
				return []time.Time{nt}
			}
			return nil
		}
		return item, warnings
	}

	item.HasOccurrenceInRange = func(start, end time.Time) bool { return false }
	item.OccurrencesInRange = func(start, end time.Time) []time.Time { return nil }
	return item, warnings
}

// mergeSystemdOccurrences performs a memory-bounded k-way streaming merge across
// multiple OnCalendar specs (and any extra monotonic next-run timestamp). It never
// allocates more than O(len(specs) + maxOccurrencesPerQuery) timestamps.
func mergeSystemdOccurrences(specs []systemdCalendarSpec, extra []time.Time, start, end time.Time) []time.Time {
	if !start.Before(end) {
		return nil
	}
	cursors := make([]*systemdSpecCursor, 0, len(specs))
	heads := make([]time.Time, 0, len(specs))
	active := make([]bool, 0, len(specs))

	for i := range specs {
		c := newSystemdSpecCursor(&specs[i], start, end)
		ts, ok := c.next()
		if ok {
			cursors = append(cursors, c)
			heads = append(heads, ts)
			active = append(active, true)
		}
	}

	var extraCopy []time.Time
	if len(extra) > 0 {
		for _, ts := range extra {
			if !ts.Before(start) && ts.Before(end) {
				extraCopy = append(extraCopy, ts)
			}
		}
		if len(extraCopy) > 1 {
			sort.Slice(extraCopy, func(i, j int) bool { return extraCopy[i].Before(extraCopy[j]) })
		}
	}
	extraIdx := 0

	var out []time.Time
	for len(out) < maxOccurrencesPerQuery {
		bestIdx := -1
		var best time.Time
		bestIsExtra := false

		for i := range cursors {
			if !active[i] {
				continue
			}
			if bestIdx == -1 || heads[i].Before(best) {
				bestIdx = i
				best = heads[i]
			}
		}
		if extraIdx < len(extraCopy) {
			if bestIdx == -1 || extraCopy[extraIdx].Before(best) {
				best = extraCopy[extraIdx]
				bestIsExtra = true
			}
		}
		if bestIdx == -1 && !bestIsExtra {
			break
		}

		if len(out) == 0 || !out[len(out)-1].Equal(best) {
			out = append(out, best)
		}

		// Advance every source currently equal to best in lockstep so overlapping
		// specs deduplicate in O(len(specs)) per emitted timestamp rather than O(len(specs)^2).
		for extraIdx < len(extraCopy) && extraCopy[extraIdx].Equal(best) {
			extraIdx++
		}
		for i := range cursors {
			if !active[i] || !heads[i].Equal(best) {
				continue
			}
			ts, ok := cursors[i].next()
			if ok {
				heads[i] = ts
			} else {
				active[i] = false
			}
		}
	}
	return out
}

type usecStepRange struct {
	start int64 // microseconds in [0, 59_999_999]
	end   int64 // microseconds in [start, 59_999_999]
	step  int64 // microseconds >= 1
}

func (r usecStepRange) firstIn(lo, hi int64) (int64, bool) {
	if lo < r.start {
		lo = r.start
	}
	if hi > r.end {
		hi = r.end
	}
	if lo > hi {
		return 0, false
	}
	if lo == r.start {
		return r.start, true
	}
	k := (lo - r.start + r.step - 1) / r.step
	first := r.start + k*r.step
	if first > hi {
		return 0, false
	}
	return first, true
}

type systemdCalendarSpec struct {
	yearBits      [4]uint64       // bits 0..229 represent years 1970..2199
	hasYearFilter bool            // false means wildcard * (all years 1970..2199)
	month         uint16          // bits 1..12
	dom           uint32          // bits 1..31 (1 = first day of month)
	domRev        uint32          // bits 1..31 (1 = last day of month, ~01)
	dow           uint8           // bits 0..6 (Go time.Weekday: Sun=0..Sat=6)
	hour          uint32          // bits 0..23
	minute        uint64          // bits 0..59
	second        uint64          // bits 0..59 (used when len(secFrac) == 0)
	secFrac       []usecStepRange // non-empty when fractional seconds/steps are used
	loc           *time.Location
	tzName        string
}

func (s *systemdCalendarSpec) matchesYear(y int) bool {
	if y < minSystemdYear || y > maxSystemdYear {
		return false
	}
	if !s.hasYearFilter {
		return true
	}
	off := uint(y - minSystemdYear)
	return (s.yearBits[off/64] & (1 << (off % 64))) != 0
}

func (s *systemdCalendarSpec) nextMatchingYear(from int) (int, bool) {
	if from < minSystemdYear {
		from = minSystemdYear
	}
	if from > maxSystemdYear {
		return 0, false
	}
	if !s.hasYearFilter {
		return from, true
	}
	for off := uint(from - minSystemdYear); off <= uint(maxSystemdYear-minSystemdYear); {
		wordIdx := off / 64
		bitIdx := off % 64
		word := s.yearBits[wordIdx] >> bitIdx
		if word != 0 {
			found := int(off) + bits.TrailingZeros64(word) + minSystemdYear
			if found <= maxSystemdYear {
				return found, true
			}
			return 0, false
		}
		off = (wordIdx + 1) * 64
	}
	return 0, false
}

var systemdShorthands = map[string]string{
	"minutely":      "*-*-* *:*:00",
	"hourly":        "*-*-* *:00:00",
	"daily":         "*-*-* 00:00:00",
	"monthly":       "*-*-01 00:00:00",
	"weekly":        "Mon *-*-* 00:00:00",
	"yearly":        "*-01-01 00:00:00",
	"annually":      "*-01-01 00:00:00",
	"quarterly":     "*-01,04,07,10-01 00:00:00",
	"semiannually":  "*-01,07-01 00:00:00",
	"semi-annually": "*-01,07-01 00:00:00",
}

func parseSystemdCalendar(raw string) (systemdCalendarSpec, string, error) {
	expr := strings.TrimSpace(raw)
	if expr == "" {
		return systemdCalendarSpec{}, "", errors.New("empty OnCalendar expression")
	}
	if len(expr) > maxCalendarExprLen {
		return systemdCalendarSpec{}, "", fmt.Errorf("OnCalendar expression exceeds %d-byte limit", maxCalendarExprLen)
	}

	fields := strings.Fields(expr)
	if len(fields) == 0 || len(fields) > 4 {
		return systemdCalendarSpec{}, "", fmt.Errorf("expected 1-4 tokens, got %d", len(fields))
	}

	// Expand systemd.time(7) shorthands, preserving an optional trailing timezone
	// (e.g., `daily UTC`, `weekly Pacific/Auckland`, `daily America/Port-au-Prince`).
	if expanded, ok := systemdShorthands[strings.ToLower(fields[0])]; ok {
		if len(fields) > 2 {
			return systemdCalendarSpec{}, "", fmt.Errorf("unexpected tokens after shorthand %q", fields[0])
		}
		expFields := strings.Fields(expanded)
		if len(fields) == 2 {
			expFields = append(expFields, fields[1])
		}
		fields = expFields
	}

	spec := systemdCalendarSpec{
		month:  0x1FFE,     // bits 1..12
		dom:    0xFFFFFFFE, // bits 1..31
		dow:    0x7F,       // bits 0..6
		hour:   1 << 0,     // default 00:00:00 when date-only
		minute: 1 << 0,     // default 00
		second: 1 << 0,     // default 00
		loc:    time.Local,
	}

	idx := 0
	hasDOW := false
	hasDate := false
	hasTime := false

	// Optional DayOfWeek token.
	if idx < len(fields) && isSystemdDOWToken(fields[idx]) {
		dowMask, err := parseSystemdDOW(fields[idx])
		if err != nil {
			return systemdCalendarSpec{}, "", err
		}
		spec.dow = dowMask
		hasDOW = true
		idx++
	}

	// Optional Date token (numeric/wildcard characters only, containing '-' or '~').
	// Restricting to date characters prevents hyphenated IANA zones like
	// `America/Port-au-Prince` or `Etc/GMT-5` from being misclassified as dates.
	if idx < len(fields) && isSystemdDateToken(fields[idx]) {
		if err := parseSystemdDateToken(fields[idx], &spec); err != nil {
			return systemdCalendarSpec{}, "", err
		}
		hasDate = true
		idx++
	}

	// Optional Time token (numeric/wildcard characters only, containing ':').
	if idx < len(fields) && isSystemdTimeToken(fields[idx]) {
		if err := parseSystemdTimeToken(fields[idx], &spec); err != nil {
			return systemdCalendarSpec{}, "", err
		}
		hasTime = true
		idx++
	}

	if !hasDOW && !hasDate && !hasTime {
		return systemdCalendarSpec{}, "", errors.New("missing weekday, date, or time component")
	}

	var warn string
	// Optional Timezone token.
	if idx < len(fields) {
		tzTok := fields[idx]
		idx++
		if tzTok == "UTC" {
			spec.loc = time.UTC
			spec.tzName = "UTC"
		} else if loaded, err := time.LoadLocation(tzTok); err == nil {
			spec.loc = loaded
			spec.tzName = tzTok
		} else {
			// Reject tokens that are obviously non-timezone expressions (e.g., `daily 12:00` or `daily Mon`).
			if !isPlausibleTimezoneToken(tzTok) {
				return systemdCalendarSpec{}, "", fmt.Errorf("invalid timezone or trailing token %q", tzTok)
			}
			warn = fmt.Sprintf("unknown timezone %q; falling back to local time", sanitizeText(tzTok))
			spec.loc = time.Local
		}
	}

	if idx != len(fields) {
		return systemdCalendarSpec{}, "", fmt.Errorf("unexpected trailing token %q", fields[idx])
	}

	return spec, warn, nil
}

func isPlausibleTimezoneToken(tok string) bool {
	if tok == "" || len(tok) > 64 {
		return false
	}
	if _, isDOW := systemdDOWMap[strings.ToLower(tok)]; isDOW {
		return false
	}
	first := tok[0]
	if !((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z')) {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '/' || c == '_' || c == '-' || c == '+'
		if !ok {
			return false
		}
	}
	return true
}

func isSystemdDateToken(tok string) bool {
	if !strings.ContainsAny(tok, "-~") {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		ok := (c >= '0' && c <= '9') || c == '*' || c == ',' || c == '.' || c == '/' || c == '-' || c == '~'
		if !ok {
			return false
		}
	}
	return true
}

func isSystemdTimeToken(tok string) bool {
	if !strings.Contains(tok, ":") {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		ok := (c >= '0' && c <= '9') || c == '*' || c == ',' || c == '.' || c == '/' || c == ':'
		if !ok {
			return false
		}
	}
	return true
}

// systemd weekday order is Mon(0)..Sun(6) for range validation (e.g. Mon..Sun valid,
// Sun..Mon and Fri..Mon rejected per systemd.time(7)).
type systemdWeekdayInfo struct {
	order int // 0=Mon..6=Sun
	goDay int // 0=Sun..6=Sat (Go time.Weekday)
}

var systemdDOWMap = map[string]systemdWeekdayInfo{
	"mon": {0, int(time.Monday)}, "monday": {0, int(time.Monday)},
	"tue": {1, int(time.Tuesday)}, "tuesday": {1, int(time.Tuesday)},
	"wed": {2, int(time.Wednesday)}, "wednesday": {2, int(time.Wednesday)},
	"thu": {3, int(time.Thursday)}, "thursday": {3, int(time.Thursday)},
	"fri": {4, int(time.Friday)}, "friday": {4, int(time.Friday)},
	"sat": {5, int(time.Saturday)}, "saturday": {5, int(time.Saturday)},
	"sun": {6, int(time.Sunday)}, "sunday": {6, int(time.Sunday)},
}

var systemdOrderToGoDay = [7]int{
	int(time.Monday),
	int(time.Tuesday),
	int(time.Wednesday),
	int(time.Thursday),
	int(time.Friday),
	int(time.Saturday),
	int(time.Sunday),
}

func isSystemdDOWToken(tok string) bool {
	if strings.ContainsAny(tok, "-:~") {
		return false
	}
	parts := strings.Split(tok, ",")
	if len(parts) > maxCalendarFieldParts {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		if a, b, ok := strings.Cut(p, ".."); ok {
			if _, okA := systemdDOWMap[strings.ToLower(a)]; !okA {
				return false
			}
			if _, okB := systemdDOWMap[strings.ToLower(b)]; !okB {
				return false
			}
		} else {
			if _, okP := systemdDOWMap[strings.ToLower(p)]; !okP {
				return false
			}
		}
	}
	return true
}

func parseSystemdDOW(tok string) (uint8, error) {
	parts := strings.Split(tok, ",")
	if len(parts) > maxCalendarFieldParts {
		return 0, fmt.Errorf("weekday list exceeds %d elements", maxCalendarFieldParts)
	}
	var mask uint8
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return 0, errors.New("empty weekday item")
		}
		if a, b, ok := strings.Cut(part, ".."); ok {
			s, okA := systemdDOWMap[strings.ToLower(a)]
			e, okB := systemdDOWMap[strings.ToLower(b)]
			if !okA || !okB || s.order > e.order {
				return 0, fmt.Errorf("invalid weekday range %q", part)
			}
			for cur := s.order; cur <= e.order; cur++ {
				mask |= 1 << uint(systemdOrderToGoDay[cur])
			}
		} else {
			d, okD := systemdDOWMap[strings.ToLower(part)]
			if !okD {
				return 0, fmt.Errorf("invalid weekday %q", part)
			}
			mask |= 1 << uint(d.goDay)
		}
	}
	if mask == 0 {
		return 0, errors.New("empty weekday mask")
	}
	return mask, nil
}

func parseSystemdDateToken(tok string, spec *systemdCalendarSpec) error {
	var yStr, mStr, dStr string
	reverseDOM := false

	if strings.Contains(tok, "~") {
		// systemd.time(7): `~` replaces `-` before the day component
		// (e.g., `*-*~01`, `*-02~03`, `2026-02~01`, `02~01`).
		prefix, revDay, _ := strings.Cut(tok, "~")
		if revDay == "" || strings.ContainsAny(revDay, "~-") {
			return fmt.Errorf("invalid reverse-day date component %q", tok)
		}
		prefixParts := strings.Split(prefix, "-")
		switch len(prefixParts) {
		case 2:
			yStr, mStr, dStr = prefixParts[0], prefixParts[1], revDay
		case 1:
			yStr, mStr, dStr = "*", prefixParts[0], revDay
		default:
			return fmt.Errorf("invalid reverse-day date component %q", tok)
		}
		reverseDOM = true
	} else {
		parts := strings.Split(tok, "-")
		switch len(parts) {
		case 3:
			yStr, mStr, dStr = parts[0], parts[1], parts[2]
		case 2:
			yStr, mStr, dStr = "*", parts[0], parts[1]
		default:
			return fmt.Errorf("invalid date component %q", tok)
		}
	}

	if yStr != "*" {
		bits, err := parseSystemdYearField(yStr)
		if err != nil {
			return fmt.Errorf("year: %w", err)
		}
		spec.yearBits = bits
		spec.hasYearFilter = true
	}

	mMask, err := parseSystemdBitField(mStr, 1, 12)
	if err != nil {
		return fmt.Errorf("month: %w", err)
	}
	spec.month = uint16(mMask)

	if reverseDOM {
		revMask, err := parseSystemdRevDOMField(dStr)
		if err != nil {
			return fmt.Errorf("day: %w", err)
		}
		spec.dom = 0
		spec.domRev = revMask
	} else {
		domMask, err := parseSystemdBitField(dStr, 1, 31)
		if err != nil {
			return fmt.Errorf("day: %w", err)
		}
		spec.dom = uint32(domMask)
		spec.domRev = 0
	}
	return nil
}

func parseSystemdTimeToken(tok string, spec *systemdCalendarSpec) error {
	parts := strings.Split(tok, ":")
	if len(parts) != 2 && len(parts) != 3 {
		return fmt.Errorf("invalid time component %q", tok)
	}
	hMask, err := parseSystemdBitField(parts[0], 0, 23)
	if err != nil {
		return fmt.Errorf("hour: %w", err)
	}
	minMask, err := parseSystemdBitField(parts[1], 0, 59)
	if err != nil {
		return fmt.Errorf("minute: %w", err)
	}
	var secMask uint64 = 1 << 0
	var secFrac []usecStepRange
	if len(parts) == 3 {
		secStr := parts[2]
		if hasFractionalDot(secStr) {
			secFrac, err = parseSystemdFractionalSecondField(secStr)
			if err != nil {
				return fmt.Errorf("second: %w", err)
			}
			secMask = 0
		} else {
			secMask, err = parseSystemdBitField(secStr, 0, 59)
			if err != nil {
				return fmt.Errorf("second: %w", err)
			}
		}
	}
	spec.hour = uint32(hMask)
	spec.minute = minMask
	spec.second = secMask
	spec.secFrac = secFrac
	return nil
}

// hasFractionalDot reports whether s contains a decimal point '.' that is not part of a '..' range.
func hasFractionalDot(s string) bool {
	return strings.Contains(strings.ReplaceAll(s, "..", ""), ".")
}

func parseSystemdFractionalSecondField(field string) ([]usecStepRange, error) {
	parts := strings.Split(field, ",")
	if len(parts) > maxCalendarFieldParts {
		return nil, fmt.Errorf("second list exceeds %d elements", maxCalendarFieldParts)
	}
	ranges := make([]usecStepRange, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, errors.New("empty second element")
		}
		base, stepStr, hasStep := strings.Cut(part, "/")
		step := int64(usecPerSecond)
		if hasStep {
			s, err := parseSystemdUsecValue(stepStr, 1, usecPerMinute)
			if err != nil {
				return nil, fmt.Errorf("invalid second step %q", stepStr)
			}
			step = s
		}

		var startVal, endVal int64
		if base == "*" {
			if hasStep {
				return nil, fmt.Errorf("wildcard repetition %q is invalid in systemd.time(7)", part)
			}
			startVal, endVal = 0, usecPerMinute-1
		} else if a, b, ok := strings.Cut(base, ".."); ok {
			sv, errA := parseSystemdUsecValue(a, 0, usecPerMinute-1)
			ev, errB := parseSystemdUsecValue(b, 0, usecPerMinute-1)
			if errA != nil || errB != nil || sv > ev {
				return nil, fmt.Errorf("invalid second range %q", base)
			}
			startVal, endVal = sv, ev
		} else {
			v, err := parseSystemdUsecValue(base, 0, usecPerMinute-1)
			if err != nil {
				return nil, fmt.Errorf("invalid second value %q", base)
			}
			startVal = v
			if hasStep {
				endVal = usecPerMinute - 1
			} else {
				endVal = v
			}
		}
		ranges = append(ranges, usecStepRange{start: startVal, end: endVal, step: step})
	}
	if len(ranges) == 0 {
		return nil, errors.New("empty second field")
	}
	return ranges, nil
}

// parseSystemdUsecValue parses a non-negative decimal seconds string (0..59 or 0..60 for step)
// with up to 6 fractional digits (extra trailing digits truncated per systemd.time(7) rounding?
// We strictly accept 1..9 ASCII digits and round to nearest microsecond, rejecting non-digits).
func parseSystemdUsecValue(raw string, minUsec, maxUsec int64) (int64, error) {
	if raw == "" {
		return 0, errors.New("empty decimal")
	}
	wholeStr, fracStr, hasDot := strings.Cut(raw, ".")
	if wholeStr == "" || (hasDot && (fracStr == "" || strings.Contains(fracStr, "."))) {
		return 0, fmt.Errorf("malformed decimal %q", raw)
	}
	if !isAllASCIIDigits(wholeStr) || (hasDot && !isAllASCIIDigits(fracStr)) {
		return 0, fmt.Errorf("non-digit in decimal %q", raw)
	}
	whole, err := strconv.ParseInt(wholeStr, 10, 64)
	if err != nil || whole < 0 || whole > 60 {
		return 0, fmt.Errorf("out-of-range seconds %q", raw)
	}
	var fracUsec int64
	if hasDot {
		if len(fracStr) > 9 {
			return 0, fmt.Errorf("excessive fractional precision %q", raw)
		}
		// Scale to 6 microsecond digits, rounding half-up per systemd.time(7).
		padded := fracStr
		roundUp := false
		if len(padded) < 6 {
			padded += strings.Repeat("0", 6-len(padded))
		} else if len(padded) > 6 {
			roundUp = padded[6] >= '5'
			padded = padded[:6]
		}
		fv, err := strconv.ParseInt(padded, 10, 64)
		if err != nil {
			return 0, err
		}
		if roundUp {
			fv++
		}
		fracUsec = fv
	}
	total := whole*usecPerSecond + fracUsec
	if total < minUsec || total > maxUsec {
		return 0, fmt.Errorf("seconds value %q out of range", raw)
	}
	return total, nil
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseSystemdYearNumber(raw string) (int, error) {
	if !isAllASCIIDigits(raw) {
		return 0, fmt.Errorf("invalid year %q", raw)
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid year %q", raw)
	}
	// systemd.time(7): 2-digit years < 70 map to 2000+y; 70..99 map to 1900+y.
	if len(raw) <= 2 {
		if v < 70 {
			v += 2000
		} else {
			v += 1900
		}
	}
	if v < minSystemdYear || v > maxSystemdYear {
		return 0, fmt.Errorf("year %d out of range (%d..%d)", v, minSystemdYear, maxSystemdYear)
	}
	return v, nil
}

func parseSystemdYearField(field string) ([4]uint64, error) {
	parts := strings.Split(field, ",")
	if len(parts) > maxCalendarFieldParts {
		return [4]uint64{}, fmt.Errorf("year list exceeds %d elements", maxCalendarFieldParts)
	}
	var out [4]uint64
	anySet := false
	setYear := func(y int) {
		off := uint(y - minSystemdYear)
		out[off/64] |= 1 << (off % 64)
		anySet = true
	}

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return [4]uint64{}, errors.New("empty year element")
		}
		base, stepStr, hasStep := strings.Cut(part, "/")
		step := 1
		if hasStep {
			if !isAllASCIIDigits(stepStr) {
				return [4]uint64{}, fmt.Errorf("invalid year step %q", stepStr)
			}
			s, err := strconv.Atoi(stepStr)
			if err != nil || s <= 0 || s > (maxSystemdYear-minSystemdYear+1) {
				return [4]uint64{}, fmt.Errorf("invalid year step %q", stepStr)
			}
			step = s
		}
		var startVal, endVal int
		if base == "*" {
			if hasStep {
				return [4]uint64{}, fmt.Errorf("wildcard repetition %q is invalid in systemd.time(7)", part)
			}
			startVal, endVal = minSystemdYear, maxSystemdYear
		} else if a, b, ok := strings.Cut(base, ".."); ok {
			sv, errA := parseSystemdYearNumber(a)
			ev, errB := parseSystemdYearNumber(b)
			if errA != nil || errB != nil || sv > ev {
				return [4]uint64{}, fmt.Errorf("invalid year range %q", base)
			}
			startVal, endVal = sv, ev
		} else {
			v, err := parseSystemdYearNumber(base)
			if err != nil {
				return [4]uint64{}, err
			}
			startVal = v
			if hasStep {
				endVal = maxSystemdYear
			} else {
				endVal = v
			}
		}
		for y := startVal; y <= endVal; {
			setYear(y)
			if step > endVal-y {
				break
			}
			y += step
		}
	}
	if !anySet {
		return [4]uint64{}, errors.New("empty year field")
	}
	return out, nil
}

// parseSystemdRevDOMField parses the day list after `~` per systemd.time(7):
//   - Valid EOM offsets are 1..28 (systemd rejects 29..31 so dates exist in every month).
//   - `~01` -> last day of month (offset 1)
//   - `~01..03[/step]` -> offsets lo, lo+step, ... <= hi (strictly requires 1 <= lo <= hi <= 28)
//   - `~07/2` -> single start offset stepping chronologically forward toward month end:
//     offsets v, v-step, ... >= 1 (e.g., ~07/2 -> 7, 5, 3, 1; rejects non-repeating step >= v).
func parseSystemdRevDOMField(field string) (uint32, error) {
	parts := strings.Split(field, ",")
	if len(parts) > maxCalendarFieldParts {
		return 0, fmt.Errorf("day list exceeds %d elements", maxCalendarFieldParts)
	}
	var rev uint32
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return 0, errors.New("empty day element")
		}
		base, stepStr, hasStep := strings.Cut(part, "/")
		step := 1
		if hasStep {
			if !isAllASCIIDigits(stepStr) {
				return 0, fmt.Errorf("invalid day step %q", stepStr)
			}
			s, err := strconv.Atoi(stepStr)
			if err != nil || s <= 0 || s > 28 {
				return 0, fmt.Errorf("invalid day step %q", stepStr)
			}
			step = s
		}
		if a, b, ok := strings.Cut(base, ".."); ok {
			if !isAllASCIIDigits(a) || !isAllASCIIDigits(b) {
				return 0, fmt.Errorf("invalid reverse day range %q", part)
			}
			sv, errA := strconv.Atoi(a)
			ev, errB := strconv.Atoi(b)
			if errA != nil || errB != nil || sv < 1 || ev > 28 || sv > ev {
				return 0, fmt.Errorf("invalid reverse day range %q", part)
			}
			for v := sv; v <= ev; {
				rev |= 1 << uint(v)
				if step > ev-v {
					break
				}
				v += step
			}
		} else {
			if !isAllASCIIDigits(base) {
				return 0, fmt.Errorf("invalid reverse day %q", part)
			}
			v, err := strconv.Atoi(base)
			if err != nil || v < 1 || v > 28 {
				return 0, fmt.Errorf("invalid reverse day %q", part)
			}
			if !hasStep {
				rev |= 1 << uint(v)
			} else {
				if step >= v {
					return 0, fmt.Errorf("reverse day step %d cannot repeat from ~%02d", step, v)
				}
				// Step downward in reverse-offset (chronologically forward toward month-end ~01).
				for cur := v; cur >= 1; {
					rev |= 1 << uint(cur)
					if step >= cur {
						break
					}
					cur -= step
				}
			}
		}
	}
	if rev == 0 {
		return 0, errors.New("empty reverse day mask")
	}
	return rev, nil
}

func parseSystemdBitField(field string, minVal, maxVal int) (uint64, error) {
	parts := strings.Split(field, ",")
	if len(parts) > maxCalendarFieldParts {
		return 0, fmt.Errorf("field list exceeds %d elements", maxCalendarFieldParts)
	}
	var mask uint64
	maxStep := maxVal - minVal + 1
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return 0, errors.New("empty element")
		}
		base, stepStr, hasStep := strings.Cut(part, "/")
		step := 1
		if hasStep {
			if !isAllASCIIDigits(stepStr) {
				return 0, fmt.Errorf("invalid step %q", stepStr)
			}
			s, err := strconv.Atoi(stepStr)
			if err != nil || s <= 0 || s > maxStep {
				return 0, fmt.Errorf("invalid step %q", stepStr)
			}
			step = s
		}

		var startVal, endVal int
		if base == "*" {
			if hasStep {
				return 0, fmt.Errorf("wildcard repetition %q is invalid in systemd.time(7)", part)
			}
			startVal, endVal = minVal, maxVal
		} else if a, b, ok := strings.Cut(base, ".."); ok {
			if !isAllASCIIDigits(a) || !isAllASCIIDigits(b) {
				return 0, fmt.Errorf("invalid range %q", base)
			}
			sv, errA := strconv.Atoi(a)
			ev, errB := strconv.Atoi(b)
			if errA != nil || errB != nil || sv < minVal || ev > maxVal || sv > ev {
				return 0, fmt.Errorf("invalid range %q", base)
			}
			startVal, endVal = sv, ev
		} else {
			if !isAllASCIIDigits(base) {
				return 0, fmt.Errorf("invalid value %q", base)
			}
			v, err := strconv.Atoi(base)
			if err != nil || v < minVal || v > maxVal {
				return 0, fmt.Errorf("invalid value %q", base)
			}
			startVal = v
			if hasStep {
				endVal = maxVal
			} else {
				endVal = v
			}
		}

		for v := startVal; v <= endVal; {
			mask |= 1 << uint(v)
			if step > endVal-v {
				break
			}
			v += step
		}
	}
	if mask == 0 {
		return 0, errors.New("empty field mask")
	}
	return mask, nil
}

func (s *systemdCalendarSpec) matchesCivilDay(y int, m time.Month, d int, wd time.Weekday) bool {
	if !s.matchesYear(y) {
		return false
	}
	if (s.month & (1 << uint(m))) == 0 {
		return false
	}
	// Systemd always ANDs weekday with date (unlike Vixie cron's OR semantics).
	if (s.dow & (1 << uint(wd))) == 0 {
		return false
	}
	if (s.dom & (1 << uint(d))) != 0 {
		return true
	}
	if s.domRev != 0 {
		dim := systemdDaysInMonth(y, m)
		revIdx := dim - d + 1
		if revIdx >= 1 && revIdx <= 31 && (s.domRev&(1<<uint(revIdx))) != 0 {
			return true
		}
	}
	return false
}

func systemdDaysInMonth(y int, m time.Month) int {
	return time.Date(y, m+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

// earlierWallTime resolves wall time (y, m, d, h, min, sec, nsec) in loc.
// Returns (_, false) for nonexistent spring-forward DST gap times, and explicitly
// resolves ambiguous fall-back times to the earlier fold regardless of time.Date's choice.
func earlierWallTime(y int, m time.Month, d, h, min, sec, nsec int, loc *time.Location) (time.Time, bool) {
	ts := time.Date(y, m, d, h, min, sec, nsec, loc)
	if ts.Year() != y || ts.Month() != m || ts.Day() != d || ts.Hour() != h || ts.Minute() != min || ts.Second() != sec {
		return time.Time{}, false
	}
	if start, _ := ts.ZoneBounds(); !start.IsZero() {
		if delta := ts.Sub(start); delta >= 0 && delta < 24*time.Hour {
			_, prevOff := start.Add(-time.Second).Zone()
			_, curOff := ts.Zone()
			if shift := prevOff - curOff; shift > 0 {
				earlier := ts.Add(-time.Duration(shift) * time.Second)
				if earlier.Year() == y && earlier.Month() == m && earlier.Day() == d && earlier.Hour() == h && earlier.Minute() == min && earlier.Second() == sec {
					return earlier, true
				}
			}
		}
	}
	return ts, true
}

// minuteUsecBounds computes the inclusive microsecond range [loUsec, hiUsec] within
// the minute starting at minuteBase that satisfies start <= minuteBase + u*us < end.
func minuteUsecBounds(minuteBase, start, end time.Time) (int64, int64, bool) {
	var loUsec int64
	if start.After(minuteBase) {
		diff := start.Sub(minuteBase)
		if diff >= time.Minute {
			return 0, 0, false
		}
		// Smallest u >= 0 such that u*1000 >= diff.
		loUsec = (int64(diff) + 999) / 1000
	}
	hiUsec := int64(usecPerMinute - 1)
	minuteEnd := minuteBase.Add(time.Minute)
	if end.Before(minuteEnd) {
		diff := end.Sub(minuteBase)
		if diff <= 0 {
			return 0, 0, false
		}
		// Largest u such that u*1000 < diff -> u <= (diff - 1) / 1000.
		hiUsec = (int64(diff) - 1) / 1000
	}
	if loUsec > hiUsec || loUsec >= usecPerMinute || hiUsec < 0 {
		return 0, 0, false
	}
	return loUsec, hiUsec, true
}

func (s *systemdCalendarSpec) hasMatchInMinute(minuteBase, start, end time.Time) bool {
	loUsec, hiUsec, ok := minuteUsecBounds(minuteBase, start, end)
	if !ok {
		return false
	}
	if len(s.secFrac) == 0 {
		loSec := (loUsec + usecPerSecond - 1) / usecPerSecond
		hiSec := hiUsec / usecPerSecond
		if loSec > hiSec || loSec > 59 || hiSec < 0 {
			return false
		}
		mask := s.second
		if loSec > 0 {
			mask &^= (uint64(1) << uint(loSec)) - 1
		}
		if hiSec < 59 {
			mask &= (uint64(1) << uint(hiSec+1)) - 1
		}
		return mask != 0
	}
	for i := range s.secFrac {
		if _, matched := s.secFrac[i].firstIn(loUsec, hiUsec); matched {
			return true
		}
	}
	return false
}

// nextMatchingCivilDay advances civilDate (UTC midnight) to the next civil date <= endCivil
// that matches s, jumping non-matching years and months in O(1) while bounding evaluated days.
func (s *systemdCalendarSpec) nextMatchingCivilDay(curCivil, endCivil time.Time, evalDays *int) (time.Time, bool) {
	for !curCivil.After(endCivil) {
		y, m, d := curCivil.Date()
		if !s.matchesYear(y) {
			ny, ok := s.nextMatchingYear(y + 1)
			if !ok {
				return time.Time{}, false
			}
			curCivil = time.Date(ny, time.January, 1, 0, 0, 0, 0, time.UTC)
			continue
		}
		if (s.month & (1 << uint(m))) == 0 {
			rem := s.month >> uint(m+1)
			if rem != 0 {
				nm := int(m) + 1 + bits.TrailingZeros16(rem)
				curCivil = time.Date(y, time.Month(nm), 1, 0, 0, 0, 0, time.UTC)
			} else {
				ny, ok := s.nextMatchingYear(y + 1)
				if !ok {
					return time.Time{}, false
				}
				curCivil = time.Date(ny, time.January, 1, 0, 0, 0, 0, time.UTC)
			}
			continue
		}
		if *evalDays >= maxSystemdSearchDays {
			return time.Time{}, false
		}
		*evalDays++
		if s.matchesCivilDay(y, m, d, curCivil.Weekday()) {
			return curCivil, true
		}
		curCivil = curCivil.AddDate(0, 0, 1)
	}
	return time.Time{}, false
}

func clampHourMaskForDay(hMask uint32, y int, m time.Month, d int, sy int, sm time.Month, sd, sh int, ey int, em time.Month, ed, eh int) uint32 {
	// Keep a 1-hour DST safety margin around start/end boundaries while still skipping
	// up to 22 irrelevant hours on single-hour queries.
	if y == sy && m == sm && d == sd && sh > 1 {
		hMask &^= (uint32(1) << uint(sh-1)) - 1
	}
	if y == ey && m == em && d == ed && eh < 22 {
		hMask &= (uint32(1) << uint(eh+2)) - 1
	}
	return hMask
}

func (s *systemdCalendarSpec) hasOccurrenceIn(start, end time.Time) bool {
	if !start.Before(end) {
		return false
	}
	loc := s.loc
	if loc == nil {
		loc = time.Local
	}
	sLoc := start.In(loc)
	sy, sm, sd := sLoc.Date()
	sh := sLoc.Hour()

	// Zero-allocation fast path for sLoc's own hour (covers hourly Week/Day grid slots).
	if s.matchesCivilDay(sy, sm, sd, sLoc.Weekday()) && (s.hour&(1<<uint(sh))) != 0 {
		mMask := s.minute
		if sLoc.Minute() > 0 {
			mMask &^= (uint64(1) << uint(sLoc.Minute())) - 1
		}
		for mMask != 0 {
			min := bits.TrailingZeros64(mMask)
			mMask &^= 1 << uint(min)
			minuteBase, ok := earlierWallTime(sy, sm, sd, sh, min, 0, 0, loc)
			if !ok {
				continue
			}
			if !minuteBase.Before(end) {
				break
			}
			if s.hasMatchInMinute(minuteBase, start, end) {
				return true
			}
		}
	}

	eLoc := end.In(loc)
	ey, em, ed := eLoc.Date()
	eh := eLoc.Hour()
	if sy == ey && sm == em && sd == ed && sh == eh {
		return false
	}

	curCivil := time.Date(sy, sm, sd, 0, 0, 0, 0, time.UTC)
	endCivil := time.Date(ey, em, ed, 0, 0, 0, 0, time.UTC)
	evalDays := 0

	for !curCivil.After(endCivil) {
		day, ok := s.nextMatchingCivilDay(curCivil, endCivil, &evalDays)
		if !ok {
			return false
		}
		y, m, d := day.Date()
		hMask := clampHourMaskForDay(s.hour, y, m, d, sy, sm, sd, sh, ey, em, ed, eh)
		for hMask != 0 {
			h := bits.TrailingZeros32(hMask)
			hMask &^= 1 << uint(h)
			for mMask := s.minute; mMask != 0; {
				min := bits.TrailingZeros64(mMask)
				mMask &^= 1 << uint(min)
				minuteBase, ok := earlierWallTime(y, m, d, h, min, 0, 0, loc)
				if !ok {
					continue
				}
				if s.hasMatchInMinute(minuteBase, start, end) {
					return true
				}
			}
		}
		curCivil = day.AddDate(0, 0, 1)
	}
	return false
}

// systemdSpecCursor streams occurrences for a single systemdCalendarSpec in strictly
// chronological order using O(len(secFrac)) memory (O(1) for whole-second schedules).
type systemdSpecCursor struct {
	spec     *systemdCalendarSpec
	loc      *time.Location
	start    time.Time
	end      time.Time
	sy, ey   int
	sm, em   time.Month
	sd, ed   int
	sh, eh   int
	curCivil time.Time
	endCivil time.Time
	evalDays int

	inDay      bool
	dayY       int
	dayM       time.Month
	dayD       int
	hMask      uint32
	curH       int
	mMask      uint64
	minuteBase time.Time

	// Whole-second iteration state within current minute.
	sMask uint64

	// Fractional-second iteration state within current minute.
	fracActive bool
	fracLo     int64
	fracHi     int64
	fracNext   []int64
	fracLast   int64
}

func newSystemdSpecCursor(spec *systemdCalendarSpec, start, end time.Time) *systemdSpecCursor {
	loc := spec.loc
	if loc == nil {
		loc = time.Local
	}
	sLoc := start.In(loc)
	eLoc := end.In(loc)
	sy, sm, sd := sLoc.Date()
	ey, em, ed := eLoc.Date()
	c := &systemdSpecCursor{
		spec:     spec,
		loc:      loc,
		start:    start,
		end:      end,
		sy:       sy,
		sm:       sm,
		sd:       sd,
		sh:       sLoc.Hour(),
		ey:       ey,
		em:       em,
		ed:       ed,
		eh:       eLoc.Hour(),
		curCivil: time.Date(sy, sm, sd, 0, 0, 0, 0, time.UTC),
		endCivil: time.Date(ey, em, ed, 0, 0, 0, 0, time.UTC),
		fracLast: -1,
	}
	if len(spec.secFrac) > 0 {
		c.fracNext = make([]int64, len(spec.secFrac))
	}
	return c
}

func (c *systemdSpecCursor) next() (time.Time, bool) {
	if !c.start.Before(c.end) {
		return time.Time{}, false
	}
	for {
		// 1. Emit next whole second in current minute.
		if c.sMask != 0 {
			sec := bits.TrailingZeros64(c.sMask)
			c.sMask &^= 1 << uint(sec)
			return c.minuteBase.Add(time.Duration(sec) * time.Second), true
		}

		// 2. Emit next fractional microsecond in current minute (k-way merge across secFrac).
		if c.fracActive {
			bestIdx := -1
			var bestUsec int64
			for i, u := range c.fracNext {
				if u < 0 {
					continue
				}
				if bestIdx == -1 || u < bestUsec {
					bestIdx = i
					bestUsec = u
				}
			}
			if bestIdx == -1 {
				c.fracActive = false
			} else {
				// Advance every range currently at bestUsec to deduplicate overlapping terms.
				for i := range c.fracNext {
					if c.fracNext[i] == bestUsec {
						r := c.spec.secFrac[i]
						nxt := bestUsec + r.step
						if nxt > c.fracHi || nxt > r.end {
							c.fracNext[i] = -1
						} else {
							c.fracNext[i] = nxt
						}
					}
				}
				if bestUsec != c.fracLast {
					c.fracLast = bestUsec
					return c.minuteBase.Add(time.Duration(bestUsec) * time.Microsecond), true
				}
				continue
			}
		}

		// 3. Advance to next minute in current hour.
		if c.mMask != 0 {
			min := bits.TrailingZeros64(c.mMask)
			c.mMask &^= 1 << uint(min)
			mb, ok := earlierWallTime(c.dayY, c.dayM, c.dayD, c.curH, min, 0, 0, c.loc)
			if !ok {
				continue
			}
			loUsec, hiUsec, ok := minuteUsecBounds(mb, c.start, c.end)
			if !ok {
				continue
			}
			c.minuteBase = mb
			if len(c.spec.secFrac) == 0 {
				loSec := (loUsec + usecPerSecond - 1) / usecPerSecond
				hiSec := hiUsec / usecPerSecond
				if loSec > hiSec || loSec > 59 || hiSec < 0 {
					continue
				}
				mask := c.spec.second
				if loSec > 0 {
					mask &^= (uint64(1) << uint(loSec)) - 1
				}
				if hiSec < 59 {
					mask &= (uint64(1) << uint(hiSec+1)) - 1
				}
				c.sMask = mask
			} else {
				c.fracLo = loUsec
				c.fracHi = hiUsec
				c.fracLast = -1
				any := false
				for i := range c.spec.secFrac {
					if first, matched := c.spec.secFrac[i].firstIn(loUsec, hiUsec); matched {
						c.fracNext[i] = first
						any = true
					} else {
						c.fracNext[i] = -1
					}
				}
				c.fracActive = any
			}
			continue
		}

		// 4. Advance to next hour in current day.
		if c.hMask != 0 {
			c.curH = bits.TrailingZeros32(c.hMask)
			c.hMask &^= 1 << uint(c.curH)
			c.mMask = c.spec.minute
			continue
		}

		// 5. Advance to next matching civil day.
		if c.inDay {
			c.curCivil = time.Date(c.dayY, c.dayM, c.dayD, 0, 0, 0, 0, time.UTC).AddDate(0, 0, 1)
			c.inDay = false
		}
		day, ok := c.spec.nextMatchingCivilDay(c.curCivil, c.endCivil, &c.evalDays)
		if !ok {
			return time.Time{}, false
		}
		c.dayY, c.dayM, c.dayD = day.Date()
		c.inDay = true
		c.hMask = clampHourMaskForDay(c.spec.hour, c.dayY, c.dayM, c.dayD, c.sy, c.sm, c.sd, c.sh, c.ey, c.em, c.ed, c.eh)
	}
}

func (s *systemdCalendarSpec) occurrences(start, end time.Time) []time.Time {
	if !start.Before(end) {
		return nil
	}
	c := newSystemdSpecCursor(s, start, end)
	var out []time.Time
	for len(out) < maxOccurrencesPerQuery {
		ts, ok := c.next()
		if !ok {
			break
		}
		out = append(out, ts)
	}
	return out
}
