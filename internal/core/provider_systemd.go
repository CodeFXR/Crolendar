package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	defaultSystemdColor = "#0F766E"
	maxSystemdBytes     = 2 << 20 // 2 MiB stdout limit per systemctl call
	maxSystemdTimers    = 2000
	maxSystemdWarnings  = 20
	maxSystemdShowBatch = 200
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

// SystemdProvider implements read-only JobProvider for local systemd timers via
// `systemctl list-timers --all --output=json` (with pre-v245 fallback to
// `list-units --type=timer`) and batched `systemctl show`, emitting declarative JobSpecs.
type SystemdProvider struct {
	Scope    SystemdScope
	Explicit bool
	runCmd   systemctlRunner

	mu            sync.Mutex
	everSucceeded bool
	lastScopeJobs map[string][]JobSpec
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

// CarryOverStateFrom preserves session-scoped availability tracking (everSucceeded
// and lastScopeJobs) across AppState.RebuildProviders when scope/explicit match.
func (p *SystemdProvider) CarryOverStateFrom(prev *SystemdProvider) {
	if p == nil || prev == nil || p.Scope != prev.Scope || p.Explicit != prev.Explicit {
		return
	}
	prev.mu.Lock()
	prevOK := prev.everSucceeded
	var snap map[string][]JobSpec
	if len(prev.lastScopeJobs) > 0 {
		snap = make(map[string][]JobSpec, len(prev.lastScopeJobs))
		for k, v := range prev.lastScopeJobs {
			snap[k] = append([]JobSpec(nil), v...)
		}
	}
	prev.mu.Unlock()
	p.mu.Lock()
	if prevOK {
		p.everSucceeded = true
	}
	if len(snap) > 0 && len(p.lastScopeJobs) == 0 {
		p.lastScopeJobs = snap
	}
	p.mu.Unlock()
}

func (p *SystemdProvider) ListJobs(ctx context.Context) (ProviderResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if p == nil || p.Scope == SystemdScopeOff {
		return ProviderResult{}, nil
	}

	scopes := p.targetScopes()
	if len(scopes) == 0 {
		return ProviderResult{}, nil
	}

	runner := p.runCmd
	if runner == nil {
		runner = runSystemctlCommand
	}

	p.mu.Lock()
	prevEverSucceeded := p.everSucceeded
	prevScopeSnapshot := make(map[string][]JobSpec, len(p.lastScopeJobs))
	for k, v := range p.lastScopeJobs {
		if len(v) > 0 {
			prevScopeSnapshot[k] = append([]JobSpec(nil), v...)
		}
	}
	p.mu.Unlock()

	var jobs []JobSpec
	var warnings []string
	suppressed := 0
	skippedTotal := 0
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
	updatedScopes := make(map[string][]JobSpec, len(scopes))

	for _, sc := range scopes {
		if ctx.Err() != nil {
			return ProviderResult{}, fmt.Errorf("systemd load cancelled: %w", ctx.Err())
		}
		scJobs, scWarns, scSkipped, unavail, err := loadSystemdScope(ctx, runner, sc, maxSystemdTimers-len(jobs))
		skippedTotal += scSkipped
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
		updatedScopes[sc] = append([]JobSpec(nil), scJobs...)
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
			p.lastScopeJobs = make(map[string][]JobSpec, len(updatedScopes))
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
			return ProviderResult{Warnings: warnings, SkippedCount: skippedTotal}, firstRealErr
		}
		if (p.Explicit || prevEverSucceeded) && firstUnavailErr != nil {
			return ProviderResult{Warnings: warnings, SkippedCount: skippedTotal}, firstUnavailErr
		}
		if unavailableScopes == len(scopes) && !p.Explicit {
			return ProviderResult{Warnings: warnings, SkippedCount: skippedTotal, Unavailable: true}, nil
		}
	} else {
		if firstRealErr != nil && !warnedRealErr {
			addWarn(sanitizeText(firstRealErr.Error()))
		} else if p.Explicit && firstUnavailErr != nil && !warnedUnavailErr {
			addWarn(sanitizeText(firstUnavailErr.Error()))
		}
	}

	if suppressed > 0 {
		warnings = append(warnings, formatSuppressedWarnings(suppressed))
	}

	return ProviderResult{
		Jobs:         jobs,
		Warnings:     warnings,
		SkippedCount: skippedTotal,
	}, nil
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
	cmd.Env = subprocessEnvWithCLocale()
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

const maxSystemdWarningsInline = 64

type systemdWarningCapper struct {
	items      []string
	suppressed int
	limit      int
}

func newSystemdWarningCapper(limit int) *systemdWarningCapper {
	if limit <= 0 {
		limit = maxSystemdWarningsInline
	}
	return &systemdWarningCapper{limit: limit}
}

func (w *systemdWarningCapper) Add(msg string) {
	if msg == "" {
		return
	}
	if len(w.items) < w.limit {
		w.items = append(w.items, truncateUTF8Bytes(sanitizeText(msg), maxProviderWarningBytes))
		return
	}
	w.suppressed++
}

func (w *systemdWarningCapper) AddAll(msgs []string) {
	for _, m := range msgs {
		w.Add(m)
	}
}

func (w *systemdWarningCapper) Slice() []string {
	if w.suppressed > 0 {
		return append(w.items, fmt.Sprintf("... and %d more warning(s) suppressed", w.suppressed))
	}
	return w.items
}

func loadSystemdScope(ctx context.Context, runner systemctlRunner, scope string, budget int) ([]JobSpec, []string, int, bool, error) {
	if budget <= 0 {
		return nil, nil, 0, false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	scopeFlag := "--" + scope
	fromLegacyList := false

	var validEntries []systemdListTimerEntry
	var unitNames []string
	warns := newSystemdWarningCapper(maxSystemdWarningsInline)
	skipped := 0

	stdout, stderr, err := runner(ctx, scopeFlag, "list-timers", "--all", "--output=json", "--no-pager")
	if err != nil {
		lowerErr := strings.ToLower(strings.TrimSpace(stderr))
		if isSystemdUnavailable(err, lowerErr) {
			if errors.Is(err, exec.ErrNotFound) {
				return nil, nil, 0, true, errors.New("systemctl command not found")
			}
			if lowerErr != "" {
				return nil, nil, 0, true, fmt.Errorf("systemd %s scope unavailable: %s", scope, sanitizeText(lowerErr))
			}
			return nil, nil, 0, true, fmt.Errorf("systemd %s scope unavailable", scope)
		}
		if isUnsupportedJSONOutputErr(lowerErr) {
			fromLegacyList = true
			legOut, legErr, lerr := runner(ctx, scopeFlag, "list-units", "--type=timer", "--all", "--plain", "--no-legend", "--no-pager")
			if lerr != nil {
				lowLeg := strings.ToLower(strings.TrimSpace(legErr))
				if isSystemdUnavailable(lerr, lowLeg) {
					return nil, nil, 0, true, fmt.Errorf("systemd %s scope unavailable: %s", scope, sanitizeText(lowLeg))
				}
				if lowLeg != "" {
					return nil, nil, 0, false, fmt.Errorf("systemctl %s list-units failed: %s", scope, sanitizeText(lowLeg))
				}
				return nil, nil, 0, false, fmt.Errorf("systemctl %s list-units failed: %w", scope, lerr)
			}
			if len(legOut) > maxSystemdBytes {
				return nil, nil, 0, false, fmt.Errorf("systemctl %s output exceeds %d byte limit", scope, maxSystemdBytes)
			}
			var legWarns []string
			validEntries, unitNames, legWarns, skipped, err = parseLegacyTimerUnitList(ctx, legOut, scope, budget)
			warns.AddAll(legWarns)
			if err != nil {
				return nil, warns.Slice(), skipped, false, err
			}
		} else {
			if lowerErr != "" {
				return nil, nil, 0, false, fmt.Errorf("systemctl %s list-timers failed: %s", scope, sanitizeText(lowerErr))
			}
			return nil, nil, 0, false, fmt.Errorf("systemctl %s list-timers failed: %w", scope, err)
		}
	} else {
		trimmed := strings.TrimSpace(stdout)
		if trimmed == "" || trimmed == "[]" {
			return nil, nil, 0, false, nil
		}
		if len(stdout) > maxSystemdBytes {
			return nil, nil, 0, false, fmt.Errorf("systemctl %s output exceeds %d byte limit", scope, maxSystemdBytes)
		}

		var decWarns []string
		validEntries, unitNames, decWarns, skipped, err = decodeSystemdListTimersJSON(ctx, []byte(trimmed), scope, budget)
		warns.AddAll(decWarns)
		if err != nil {
			return nil, warns.Slice(), skipped, false, err
		}
	}

	if len(validEntries) == 0 {
		return nil, warns.Slice(), skipped, false, nil
	}

	propsByUnit := make(map[string]systemdUnitProps, len(unitNames))
	for start := 0; start < len(unitNames); start += maxSystemdShowBatch {
		if ctx.Err() != nil {
			return nil, warns.Slice(), skipped, false, fmt.Errorf("systemd show cancelled: %w", ctx.Err())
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
			errTxt := sanitizeText(strings.TrimSpace(showErr))
			if errTxt == "" {
				errTxt = sanitizeText(err.Error())
			}
			if fromLegacyList {
				warns.Add(fmt.Sprintf("systemd %s show failed (schedule details unavailable): %s", scope, errTxt))
			} else {
				warns.Add(fmt.Sprintf("systemd %s show failed (using next-run fallback): %s", scope, errTxt))
			}
			break
		}
		for id, pr := range parseSystemctlShowOutput(showOut) {
			propsByUnit[id] = pr
		}
	}

	items := make([]JobSpec, 0, len(validEntries))
	for i, entry := range validEntries {
		if i&63 == 0 && ctx.Err() != nil {
			return items, warns.Slice(), skipped, false, fmt.Errorf("systemd %s build cancelled: %w", scope, ctx.Err())
		}
		pr := propsByUnit[entry.Unit]
		item, itemWarns := buildSystemdJobSpec(scope, entry, pr, fromLegacyList)
		warns.AddAll(itemWarns)
		items = append(items, item)
	}
	return items, warns.Slice(), skipped, false, nil
}

func parseLegacyTimerUnitList(ctx context.Context, raw, scope string, budget int) ([]systemdListTimerEntry, []string, []string, int, error) {
	var validEntries []systemdListTimerEntry
	var unitNames []string
	warns := newSystemdWarningCapper(maxSystemdWarningsInline)
	seenUnits := make(map[string]struct{})
	capWarned := false
	skipped := 0

	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for i, line := range lines {
		if i&63 == 0 && ctx != nil && ctx.Err() != nil {
			return validEntries, unitNames, warns.Slice(), skipped, fmt.Errorf("systemd %s legacy list cancelled: %w", scope, ctx.Err())
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		unit := fields[0]
		if !isValidSystemdUnitName(unit) {
			skipped++
			warns.Add(fmt.Sprintf("systemd %s: skipped invalid timer unit name", scope))
			continue
		}
		if _, dup := seenUnits[unit]; dup {
			continue
		}
		if len(validEntries) >= budget {
			skipped++
			if !capWarned {
				warns.Add(fmt.Sprintf("systemd %s timer cap reached; remaining timers ignored", scope))
				capWarned = true
			}
			break
		}
		seenUnits[unit] = struct{}{}
		validEntries = append(validEntries, systemdListTimerEntry{Unit: unit})
		unitNames = append(unitNames, unit)
	}
	return validEntries, unitNames, warns.Slice(), skipped, nil
}

func decodeSystemdListTimersJSON(ctx context.Context, data []byte, scope string, budget int) ([]systemdListTimerEntry, []string, []string, int, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, nil, nil, 0, fmt.Errorf("invalid systemctl %s JSON: %w", scope, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '[' {
		return nil, nil, nil, 0, fmt.Errorf("invalid systemctl %s JSON: expected array", scope)
	}

	var validEntries []systemdListTimerEntry
	var unitNames []string
	warns := newSystemdWarningCapper(maxSystemdWarningsInline)
	seenUnits := make(map[string]struct{})
	capWarned := false
	skipped := 0

	itemIdx := 0
	for dec.More() {
		if itemIdx&63 == 0 && ctx != nil && ctx.Err() != nil {
			return validEntries, unitNames, warns.Slice(), skipped, fmt.Errorf("systemd %s JSON decode cancelled: %w", scope, ctx.Err())
		}
		itemIdx++
		if len(validEntries) >= budget {
			skipped++
			if !capWarned {
				warns.Add(fmt.Sprintf("systemd %s timer cap reached; remaining timers ignored", scope))
				capWarned = true
			}
			// Stop decoding excess items once budget is reached (K2).
			return validEntries, unitNames, warns.Slice(), skipped, nil
		}
		var e systemdListTimerEntry
		if err := dec.Decode(&e); err != nil {
			return nil, nil, warns.Slice(), skipped, fmt.Errorf("invalid systemctl %s JSON entry: %w", scope, err)
		}
		if !isValidSystemdUnitName(e.Unit) {
			skipped++
			warns.Add(fmt.Sprintf("systemd %s: skipped invalid timer unit name", scope))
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
		return nil, nil, warns.Slice(), skipped, fmt.Errorf("invalid systemctl %s JSON: %w", scope, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, warns.Slice(), skipped, fmt.Errorf("invalid systemctl %s JSON: trailing data", scope)
	}
	return validEntries, unitNames, warns.Slice(), skipped, nil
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

// systemdJobID guarantees the persisted JobSpec.ID always satisfies config.go's
// maxJobKeyBytes (256-byte) invariant even for 250..255-byte systemd unit names.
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

func buildSystemdJobSpec(scope string, entry systemdListTimerEntry, pr systemdUnitProps, fromLegacyList bool) (JobSpec, []string) {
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

	var validExprs []string
	var compiledRules []calendarRule
	var parsedLabels []string
	for _, rawExpr := range pr.TimersCalendar {
		rule, warn, err := parseSystemdCalendarRule(rawExpr)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s:%s: unparseable OnCalendar (%v)", scope, sanitizeText(entry.Unit), err))
			continue
		}
		if warn != "" {
			warnings = append(warnings, fmt.Sprintf("%s:%s: skipped OnCalendar with %s", scope, sanitizeText(entry.Unit), warn))
			continue
		}
		validExprs = append(validExprs, strings.TrimSpace(rawExpr))
		compiledRules = append(compiledRules, rule)
		parsedLabels = append(parsedLabels, sanitizeText(rawExpr))
	}
	tzName, sharedLoc := sharedCalendarTZ(compiledRules)

	title := sanitizeText(entry.Unit)
	if title == "" {
		title = "systemd.timer"
	}

	hasMonotonic := len(pr.TimersMonotonic) > 0
	armedNoNext := pr.ActiveState == "active" && !hasNext
	schedLabel := scope
	rawSched := ""
	switch {
	case len(parsedLabels) > 0:
		rawSched = strings.Join(validExprs, "; ")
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
		rawSched = strings.Join(pr.TimersMonotonic, "; ")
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

	var nextRunPtr *time.Time
	if hasNext {
		nt := nextTime
		nextRunPtr = &nt
	}

	sched := NewNoneSchedule()
	if isActive {
		if len(validExprs) > 0 {
			var extra []time.Time
			if hasMonotonic && hasNext {
				extra = []time.Time{nextTime}
			}
			sched = Schedule{
				Kind:      ScheduleCalendar,
				Calendars: validExprs,
				Instants:  normalizeInstants(extra),
				TimeZone:  tzName,
				rules:     compiledRules,
				loc:       sharedLoc,
			}
		} else if hasNext {
			sched = Schedule{
				Kind:     ScheduleOnce,
				Instants: []time.Time{nextTime},
			}
		}
	}

	targetUnit := strings.TrimSpace(pr.Unit)
	if targetUnit == "" && strings.HasSuffix(entry.Unit, ".timer") {
		targetUnit = strings.TrimSuffix(entry.Unit, ".timer") + ".service"
	}
	if !isValidSystemdUnitName(targetUnit) {
		targetUnit = ""
	}

	item := JobSpec{
		SchemaVersion: CurrentJobSpecSchemaVersion,
		ID:            systemdJobID(scope, entry.Unit),
		Title:         truncateUTF8Bytes(title, maxJobSpecTitleBytes),
		Source:        "systemd",
		Owner:         scope,
		TargetUnit:    truncateUTF8Bytes(targetUnit, maxJobKeyBytes),
		RawSchedule:   truncateUTF8Bytes(rawSched, maxJobSpecRawScheduleBytes),
		RawSourceRef:  truncateUTF8Bytes(fmt.Sprintf("%s:%s", scope, entry.Unit), maxJobSpecRawSourceRefBytes),
		TimeZone:      tzName,
		ScheduleLabel: truncateUTF8Bytes(schedLabel, maxJobSpecScheduleLabelBytes),
		NextRun:       nextRunPtr,
		Color:         defaultSystemdColor,
		Schedule:      sched,
	}
	return item, warnings
}
