package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	defaultSystemdColor      = "#0F766E"
	maxSystemdBytes          = 2 << 20 // 2 MiB stdout limit per systemctl call
	maxSystemdTimers         = 2000
	maxSystemdWarnings       = 20
	maxSystemdShowBatch      = 200
	maxSystemdSearchDays     = 3660 // 10 years, matching CronProvider
	maxCalendarExprsPerTimer = 32
	maxSystemdYear           = 9999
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
// local systemd timers via `systemctl list-timers --all --output=json` and
// batched `systemctl show` queries.
type SystemdProvider struct {
	Scope    SystemdScope
	Explicit bool
	runCmd   systemctlRunner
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

	var firstErr error
	succeededScopes := 0
	unavailableScopes := 0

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
				if p.Explicit && firstErr == nil {
					firstErr = err
				}
			} else if firstErr == nil {
				firstErr = err
			}
			continue
		}
		succeededScopes++
		jobs = append(jobs, scJobs...)
		if len(jobs) >= maxSystemdTimers {
			addWarn(fmt.Sprintf("systemd timer cap (%d) reached; remaining timers ignored", maxSystemdTimers))
			break
		}
	}

	if succeededScopes == 0 {
		if suppressed > 0 {
			warnings = append(warnings, formatSuppressedWarnings(suppressed))
		}
		if firstErr != nil {
			return nil, warnings, firstErr
		}
		// Auto mode with all scopes unavailable (e.g., Alpine, Void, containers, macOS, Windows):
		// silently return zero jobs and nil error.
		if unavailableScopes == len(scopes) && !p.Explicit {
			return nil, warnings, nil
		}
	} else if firstErr != nil && p.Explicit {
		// When explicitly asking for "all" and one scope failed with a real error
		// (or unavailable), surface it as a warning while keeping the loaded scope's jobs.
		addWarn(sanitizeText(firstErr.Error()))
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
	indicators := []string{
		"system has not been booted with systemd",
		"failed to connect to bus",
		"failed to connect to user scope bus",
		"failed to get d-bus connection",
		"no medium found",
		"transport endpoint is not connected",
		"dbus",
	}
	for _, ind := range indicators {
		if strings.Contains(lowerStderr, ind) {
			return true
		}
	}
	return false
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
	ID              string
	Description     string
	Unit            string
	TimersCalendar  []string
	TimersMonotonic []string
}

func loadSystemdScope(ctx context.Context, runner systemctlRunner, scope string, budget int) ([]JobItem, []string, bool, error) {
	if budget <= 0 {
		return nil, nil, false, nil
	}
	scopeFlag := "--" + scope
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
		if lowerErr != "" {
			return nil, nil, false, fmt.Errorf("systemctl %s list-timers failed: %s", scope, sanitizeText(lowerErr))
		}
		return nil, nil, false, fmt.Errorf("systemctl %s list-timers failed: %w", scope, err)
	}

	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" || trimmed == "[]" {
		return nil, nil, false, nil
	}
	if len(stdout) > maxSystemdBytes {
		return nil, nil, false, fmt.Errorf("systemctl %s output exceeds %d byte limit", scope, maxSystemdBytes)
	}

	validEntries, unitNames, warnings, err := decodeSystemdListTimersJSON([]byte(trimmed), scope, budget)
	if err != nil {
		return nil, nil, false, err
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
		args = append(args, scopeFlag, "show", "--property=Id,Description,TimersCalendar,TimersMonotonic,Unit", "--no-pager", "--")
		args = append(args, unitNames[start:end]...)

		showOut, showErr, err := runner(ctx, args...)
		if err != nil {
			// Non-fatal fallback: keep list-timers entries using their `next` timestamp.
			errTxt := sanitizeText(strings.TrimSpace(showErr))
			if errTxt == "" {
				errTxt = sanitizeText(err.Error())
			}
			warnings = append(warnings, fmt.Sprintf("systemd %s show failed (using next-run fallback): %s", scope, errTxt))
			break
		}
		for id, pr := range parseSystemctlShowOutput(showOut) {
			propsByUnit[id] = pr
		}
	}

	items := make([]JobItem, 0, len(validEntries))
	for _, entry := range validEntries {
		pr := propsByUnit[entry.Unit]
		item, itemWarns := buildSystemdJobItem(scope, entry, pr)
		warnings = append(warnings, itemWarns...)
		items = append(items, item)
	}
	return items, warnings, false, nil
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

func isValidSystemdUnitName(name string) bool {
	if name == "" || len(name) > 256 || strings.HasPrefix(name, "-") || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if r == 0 || r <= 0x20 || r == 0x7f || isBlockedControlRune(r) || r == '/' {
			return false
		}
	}
	return true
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
			case "TimersCalendar":
				if expr := extractTimersCalendarExpr(v); expr != "" && len(pr.TimersCalendar) < maxCalendarExprsPerTimer {
					pr.TimersCalendar = append(pr.TimersCalendar, expr)
				}
			case "TimersMonotonic":
				if spec := extractTimersMonotonicSpec(v); spec != "" && len(pr.TimersMonotonic) < maxCalendarExprsPerTimer {
					pr.TimersMonotonic = append(pr.TimersMonotonic, spec)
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

func buildSystemdJobItem(scope string, entry systemdListTimerEntry, pr systemdUnitProps) (JobItem, []string) {
	var warnings []string

	var nextTime time.Time
	hasNext := false
	if entry.Next != nil && *entry.Next > 0 {
		nextTime = time.UnixMicro(*entry.Next)
		hasNext = true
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

	schedLabel := scope
	switch {
	case len(parsedLabels) == 1:
		schedLabel = fmt.Sprintf("%s · %s", scope, parsedLabels[0])
	case len(parsedLabels) > 1:
		schedLabel = fmt.Sprintf("%s · %s (+%d)", scope, parsedLabels[0], len(parsedLabels)-1)
	case len(pr.TimersMonotonic) > 0:
		if hasNext {
			schedLabel = fmt.Sprintf("%s · monotonic (%s)", scope, sanitizeText(pr.TimersMonotonic[0]))
		} else {
			schedLabel = fmt.Sprintf("%s · monotonic (%s, inactive)", scope, sanitizeText(pr.TimersMonotonic[0]))
		}
	case hasNext:
		schedLabel = fmt.Sprintf("%s · next %s", scope, nextTime.In(time.Local).Format("Mon 15:04"))
	default:
		schedLabel = fmt.Sprintf("%s · inactive", scope)
	}

	item := JobItem{
		ID:            fmt.Sprintf("%s:%s", scope, entry.Unit),
		Title:         title,
		Source:        "systemd",
		TimeZone:      tzName,
		ScheduleLabel: schedLabel,
		Color:         defaultSystemdColor,
	}

	if len(specs) > 0 {
		copied := append([]systemdCalendarSpec(nil), specs...)
		item.HasOccurrenceInRange = func(start, end time.Time) bool {
			for i := range copied {
				if copied[i].hasOccurrenceIn(start, end) {
					return true
				}
			}
			return false
		}
		item.OccurrencesInRange = func(start, end time.Time) []time.Time {
			if len(copied) == 1 {
				return copied[0].occurrences(start, end)
			}
			return mergeSystemdOccurrences(copied, start, end)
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

	// Inactive / boot-only timer with no future elapse: visible in Settings only.
	item.HasOccurrenceInRange = func(start, end time.Time) bool { return false }
	item.OccurrencesInRange = func(start, end time.Time) []time.Time { return nil }
	return item, warnings
}

func mergeSystemdOccurrences(specs []systemdCalendarSpec, start, end time.Time) []time.Time {
	var merged []time.Time
	for i := range specs {
		merged = append(merged, specs[i].occurrences(start, end)...)
	}
	if len(merged) <= 1 {
		return merged
	}
	sort.Slice(merged, func(i, j int) bool {
		return merged[i].Before(merged[j])
	})
	dedup := merged[:0]
	for _, ts := range merged {
		if len(dedup) > 0 && dedup[len(dedup)-1].Equal(ts) {
			continue
		}
		dedup = append(dedup, ts)
		if len(dedup) >= maxOccurrencesPerQuery {
			break
		}
	}
	return dedup
}

type intStepRange struct {
	start int
	end   int
	step  int
}

func (r intStepRange) matches(v int) bool {
	if v < r.start || v > r.end {
		return false
	}
	if r.step <= 1 {
		return true
	}
	return (v-r.start)%r.step == 0
}

type systemdCalendarSpec struct {
	yearRanges []intStepRange // empty means wildcard *
	month      uint16         // bits 1..12
	dom        uint32         // bits 1..31 (1 = first day of month)
	domRev     uint32         // bits 1..31 (1 = last day of month, ~01)
	dow        uint8          // bits 0..6 (Sun=0..Sat=6)
	hour       uint32         // bits 0..23
	minute     uint64         // bits 0..59
	second     uint64         // bits 0..59
	loc        *time.Location
	tzName     string
}

func parseSystemdCalendar(raw string) (systemdCalendarSpec, string, error) {
	expr := strings.TrimSpace(raw)
	if expr == "" {
		return systemdCalendarSpec{}, "", errors.New("empty OnCalendar expression")
	}

	// Expand systemd.time(7) shorthands before tokenizing.
	switch strings.ToLower(expr) {
	case "minutely":
		expr = "*-*-* *:*:00"
	case "hourly":
		expr = "*-*-* *:00:00"
	case "daily":
		expr = "*-*-* 00:00:00"
	case "monthly":
		expr = "*-*-01 00:00:00"
	case "weekly":
		expr = "Mon *-*-* 00:00:00"
	case "yearly", "annually":
		expr = "*-01-01 00:00:00"
	case "quarterly":
		expr = "*-01,04,07,10-01 00:00:00"
	case "semiannually", "semi-annually":
		expr = "*-01,07-01 00:00:00"
	}

	fields := strings.Fields(expr)
	if len(fields) == 0 || len(fields) > 4 {
		return systemdCalendarSpec{}, "", fmt.Errorf("expected 1-4 tokens, got %d", len(fields))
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
	// Optional DayOfWeek token (contains letters, no '-', no ':').
	if idx < len(fields) && isSystemdDOWToken(fields[idx]) {
		dowMask, err := parseSystemdDOW(fields[idx])
		if err != nil {
			return systemdCalendarSpec{}, "", err
		}
		spec.dow = dowMask
		idx++
	}

	hasDate := false
	hasTime := false

	// Optional Date token (contains '-').
	if idx < len(fields) && strings.Contains(fields[idx], "-") {
		if err := parseSystemdDateToken(fields[idx], &spec); err != nil {
			return systemdCalendarSpec{}, "", err
		}
		hasDate = true
		idx++
	}

	// Optional Time token (contains ':').
	if idx < len(fields) && strings.Contains(fields[idx], ":") {
		if err := parseSystemdTimeToken(fields[idx], &spec); err != nil {
			return systemdCalendarSpec{}, "", err
		}
		hasTime = true
		idx++
	}

	if !hasDate && !hasTime && spec.dow == 0x7F {
		return systemdCalendarSpec{}, "", errors.New("missing date or time component")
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
			warn = fmt.Sprintf("unknown timezone %q; falling back to local time", sanitizeText(tzTok))
			spec.loc = time.Local
		}
	}

	if idx != len(fields) {
		return systemdCalendarSpec{}, "", fmt.Errorf("unexpected trailing token %q", fields[idx])
	}

	return spec, warn, nil
}

var systemdDOWMap = map[string]int{
	"sun": 0, "sunday": 0,
	"mon": 1, "monday": 1,
	"tue": 2, "tuesday": 2,
	"wed": 3, "wednesday": 3,
	"thu": 4, "thursday": 4,
	"fri": 5, "friday": 5,
	"sat": 6, "saturday": 6,
}

func isSystemdDOWToken(tok string) bool {
	if strings.ContainsAny(tok, "-:") {
		return false
	}
	parts := strings.Split(tok, ",")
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
	var mask uint8
	for _, part := range strings.Split(tok, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return 0, errors.New("empty weekday item")
		}
		if a, b, ok := strings.Cut(part, ".."); ok {
			s, okA := systemdDOWMap[strings.ToLower(a)]
			e, okB := systemdDOWMap[strings.ToLower(b)]
			if !okA || !okB {
				return 0, fmt.Errorf("invalid weekday range %q", part)
			}
			cur := s
			for {
				mask |= 1 << uint(cur)
				if cur == e {
					break
				}
				cur = (cur + 1) % 7
			}
		} else {
			d, okD := systemdDOWMap[strings.ToLower(part)]
			if !okD {
				return 0, fmt.Errorf("invalid weekday %q", part)
			}
			mask |= 1 << uint(d)
		}
	}
	if mask == 0 {
		return 0, errors.New("empty weekday mask")
	}
	return mask, nil
}

func parseSystemdDateToken(tok string, spec *systemdCalendarSpec) error {
	// Reject fractional or malformed dates; accept YYYY-MM-DD or MM-DD.
	parts := strings.Split(tok, "-")
	var yStr, mStr, dStr string
	switch len(parts) {
	case 3:
		yStr, mStr, dStr = parts[0], parts[1], parts[2]
	case 2:
		yStr, mStr, dStr = "*", parts[0], parts[1]
	default:
		return fmt.Errorf("invalid date component %q", tok)
	}

	if yStr != "*" {
		yr, err := parseSystemdYearField(yStr)
		if err != nil {
			return fmt.Errorf("year: %w", err)
		}
		spec.yearRanges = yr
	}

	mMask, err := parseSystemdBitField(mStr, 1, 12)
	if err != nil {
		return fmt.Errorf("month: %w", err)
	}
	spec.month = uint16(mMask)

	domMask, domRevMask, err := parseSystemdDOMField(dStr)
	if err != nil {
		return fmt.Errorf("day: %w", err)
	}
	spec.dom = domMask
	spec.domRev = domRevMask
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
	if len(parts) == 3 {
		secStr := parts[2]
		// Strip optional fractional seconds (e.g., 00.500000 -> 00) only when it's a single decimal, not "..".
		if !strings.Contains(secStr, "..") && strings.Contains(secStr, ".") {
			secStr, _, _ = strings.Cut(secStr, ".")
		}
		secMask, err = parseSystemdBitField(secStr, 0, 59)
		if err != nil {
			return fmt.Errorf("second: %w", err)
		}
	}
	spec.hour = uint32(hMask)
	spec.minute = minMask
	spec.second = secMask
	return nil
}

func parseSystemdYearField(field string) ([]intStepRange, error) {
	var ranges []intStepRange
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, errors.New("empty year element")
		}
		base, stepStr, hasStep := strings.Cut(part, "/")
		step := 1
		if hasStep {
			s, err := strconv.Atoi(stepStr)
			if err != nil || s <= 0 || s > maxSystemdYear {
				return nil, fmt.Errorf("invalid year step %q", stepStr)
			}
			step = s
		}
		if base == "*" {
			ranges = append(ranges, intStepRange{start: 1970, end: maxSystemdYear, step: step})
			continue
		}
		if a, b, ok := strings.Cut(base, ".."); ok {
			sv, errA := strconv.Atoi(a)
			ev, errB := strconv.Atoi(b)
			if errA != nil || errB != nil || sv < 1970 || ev > maxSystemdYear || sv > ev {
				return nil, fmt.Errorf("invalid year range %q", base)
			}
			ranges = append(ranges, intStepRange{start: sv, end: ev, step: step})
		} else {
			v, err := strconv.Atoi(base)
			if err != nil || v < 1970 || v > maxSystemdYear {
				return nil, fmt.Errorf("invalid year %q", base)
			}
			end := v
			if hasStep {
				end = maxSystemdYear
			}
			ranges = append(ranges, intStepRange{start: v, end: end, step: step})
		}
	}
	if len(ranges) == 0 {
		return nil, errors.New("empty year field")
	}
	return ranges, nil
}

func parseSystemdDOMField(field string) (uint32, uint32, error) {
	var fwd, rev uint32
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return 0, 0, errors.New("empty day element")
		}
		if strings.HasPrefix(part, "~") {
			// Tilde syntax counts backward from month end (~01 = last day).
			base, stepStr, hasStep := strings.Cut(part, "/")
			step := 1
			if hasStep {
				s, err := strconv.Atoi(stepStr)
				if err != nil || s <= 0 || s > 31 {
					return 0, 0, fmt.Errorf("invalid day step %q", stepStr)
				}
				step = s
			}
			if a, b, ok := strings.Cut(base, ".."); ok {
				a = strings.TrimPrefix(a, "~")
				b = strings.TrimPrefix(b, "~")
				sv, errA := strconv.Atoi(a)
				ev, errB := strconv.Atoi(b)
				if errA != nil || errB != nil || sv < 1 || sv > 31 || ev < 1 || ev > 31 {
					return 0, 0, fmt.Errorf("invalid reverse day range %q", part)
				}
				lo, hi := sv, ev
				if lo > hi {
					// systemd allows both ~07..~01 (descending offset) and ~01..~07.
					lo, hi = ev, sv
				}
				for v := lo; v <= hi; {
					rev |= 1 << uint(v)
					if step > hi-v {
						break
					}
					v += step
				}
			} else {
				v, err := strconv.Atoi(strings.TrimPrefix(base, "~"))
				if err != nil || v < 1 || v > 31 {
					return 0, 0, fmt.Errorf("invalid reverse day %q", part)
				}
				end := v
				if hasStep {
					end = 31
				}
				for cur := v; cur <= end; {
					rev |= 1 << uint(cur)
					if step > end-cur {
						break
					}
					cur += step
				}
			}
			continue
		}

		m, err := parseSystemdBitField(part, 1, 31)
		if err != nil {
			return 0, 0, err
		}
		fwd |= uint32(m)
	}
	if fwd == 0 && rev == 0 {
		return 0, 0, errors.New("empty day mask")
	}
	return fwd, rev, nil
}

func parseSystemdBitField(field string, minVal, maxVal int) (uint64, error) {
	var mask uint64
	maxStep := maxVal - minVal + 1
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return 0, errors.New("empty element")
		}
		base, stepStr, hasStep := strings.Cut(part, "/")
		step := 1
		if hasStep {
			s, err := strconv.Atoi(stepStr)
			if err != nil || s <= 0 || s > maxStep {
				return 0, fmt.Errorf("invalid step %q", stepStr)
			}
			step = s
		}

		var startVal, endVal int
		if base == "*" {
			startVal, endVal = minVal, maxVal
		} else if a, b, ok := strings.Cut(base, ".."); ok {
			sv, errA := strconv.Atoi(a)
			ev, errB := strconv.Atoi(b)
			if errA != nil || errB != nil || sv < minVal || ev > maxVal || sv > ev {
				return 0, fmt.Errorf("invalid range %q", base)
			}
			startVal, endVal = sv, ev
		} else {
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

func (s systemdCalendarSpec) matchesDate(t time.Time) bool {
	if len(s.yearRanges) > 0 {
		y := t.Year()
		matched := false
		for _, r := range s.yearRanges {
			if r.matches(y) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if (s.month & (1 << uint(t.Month()))) == 0 {
		return false
	}
	// Systemd always ANDs weekday with date (unlike Vixie cron's OR semantics).
	if (s.dow & (1 << uint(t.Weekday()))) == 0 {
		return false
	}
	d := t.Day()
	if (s.dom & (1 << uint(d))) != 0 {
		return true
	}
	if s.domRev != 0 {
		dim := systemdDaysInMonth(t.Year(), t.Month())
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

// earlierWallSecond resolves wall time (y, m, d, h, min, sec) in loc.
// Returns (_, false) for nonexistent spring-forward DST gap times, and explicitly
// resolves ambiguous fall-back times to the earlier fold regardless of time.Date's choice.
func earlierWallSecond(y int, m time.Month, d, h, min, sec int, loc *time.Location) (time.Time, bool) {
	ts := time.Date(y, m, d, h, min, sec, 0, loc)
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

func (s systemdCalendarSpec) hasOccurrenceIn(start, end time.Time) bool {
	if !start.Before(end) {
		return false
	}
	loc := s.loc
	if loc == nil {
		loc = time.Local
	}
	sLoc := start.In(loc)

	// Zero-allocation fast path for sLoc's own hour.
	if s.matchesDate(sLoc) {
		sh := sLoc.Hour()
		if (s.hour & (1 << uint(sh))) != 0 {
			sy, sm, sd := sLoc.Date()
			if sLoc.Nanosecond() == 0 && (s.minute&(1<<uint(sLoc.Minute()))) != 0 && (s.second&(1<<uint(sLoc.Second()))) != 0 {
				if ts, ok := earlierWallSecond(sy, sm, sd, sh, sLoc.Minute(), sLoc.Second(), loc); ok && ts.Equal(sLoc) {
					return true
				}
			}
			mMask := s.minute
			if sLoc.Minute() > 0 {
				mMask &^= (uint64(1) << uint(sLoc.Minute())) - 1
			}
			for mMask != 0 {
				min := bits.TrailingZeros64(mMask)
				mMask &^= 1 << uint(min)
				sMask := s.second
				if min == sLoc.Minute() && sLoc.Second() > 0 {
					sMask &^= (uint64(1) << uint(sLoc.Second())) - 1
				}
				for sMask != 0 {
					sec := bits.TrailingZeros64(sMask)
					sMask &^= 1 << uint(sec)
					ts, ok := earlierWallSecond(sy, sm, sd, sh, min, sec, loc)
					if !ok {
						continue
					}
					if !ts.Before(start) && ts.Before(end) {
						return true
					}
				}
			}
		}
	}

	eLoc := end.In(loc)
	sy, sm, sd := sLoc.Date()
	ey, em, ed := eLoc.Date()
	if sy == ey && sm == em && sd == ed && sLoc.Hour() == eLoc.Hour() {
		return false
	}

	curDay := time.Date(sy, sm, sd, 0, 0, 0, 0, loc)
	endDay := time.Date(ey, em, ed, 0, 0, 0, 0, loc)

	for days := 0; !curDay.After(endDay) && days < maxSystemdSearchDays; days++ {
		if s.matchesDate(curDay) {
			y, m, d := curDay.Date()
			hMask := s.hour
			if y == sy && m == sm && d == sd && sLoc.Hour() > 0 {
				hMask &^= (uint32(1) << uint(sLoc.Hour())) - 1
			}
			if y == ey && m == em && d == ed && eLoc.Hour() < 23 {
				hMask &= (uint32(1) << uint(eLoc.Hour()+1)) - 1
			}
			for hMask != 0 {
				h := bits.TrailingZeros32(hMask)
				hMask &^= 1 << uint(h)
				for mMask := s.minute; mMask != 0; {
					min := bits.TrailingZeros64(mMask)
					mMask &^= 1 << uint(min)
					for sMask := s.second; sMask != 0; {
						sec := bits.TrailingZeros64(sMask)
						sMask &^= 1 << uint(sec)
						ts, ok := earlierWallSecond(y, m, d, h, min, sec, loc)
						if !ok {
							continue
						}
						if !ts.Before(start) && ts.Before(end) {
							return true
						}
					}
				}
			}
		}
		if curDay.Equal(endDay) {
			break
		}
		curDay = curDay.AddDate(0, 0, 1)
	}
	return false
}

func (s systemdCalendarSpec) occurrences(start, end time.Time) []time.Time {
	if !start.Before(end) {
		return nil
	}
	loc := s.loc
	if loc == nil {
		loc = time.Local
	}
	sLoc := start.In(loc)
	eLoc := end.In(loc)
	curDay := time.Date(sLoc.Year(), sLoc.Month(), sLoc.Day(), 0, 0, 0, 0, loc)
	endDay := time.Date(eLoc.Year(), eLoc.Month(), eLoc.Day(), 0, 0, 0, 0, loc)

	var out []time.Time
	for days := 0; !curDay.After(endDay) && days < maxSystemdSearchDays; days++ {
		if s.matchesDate(curDay) {
			y, m, d := curDay.Date()
			for hMask := s.hour; hMask != 0; {
				h := bits.TrailingZeros32(hMask)
				hMask &^= 1 << uint(h)
				for mMask := s.minute; mMask != 0; {
					min := bits.TrailingZeros64(mMask)
					mMask &^= 1 << uint(min)
					for sMask := s.second; sMask != 0; {
						sec := bits.TrailingZeros64(sMask)
						sMask &^= 1 << uint(sec)
						ts, ok := earlierWallSecond(y, m, d, h, min, sec, loc)
						if !ok {
							continue
						}
						if ts.Before(start) || !ts.Before(end) {
							continue
						}
						out = append(out, ts)
						if len(out) >= maxOccurrencesPerQuery {
							return out
						}
					}
				}
			}
		}
		if curDay.Equal(endDay) {
			break
		}
		curDay = curDay.AddDate(0, 0, 1)
	}
	return out
}
