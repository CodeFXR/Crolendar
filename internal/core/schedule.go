package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// MaxSearchDays caps the number of evaluated civil days per calendar rule
	// (100 years of evaluated days; sparse years/months jump in O(1)) to bound
	// impossible schedules such as Feb 30 without truncating multi-decade queries.
	MaxSearchDays            = 36600
	maxSearchDays            = MaxSearchDays
	maxCachedLocations       = 512
	maxJobSpecJSONBytes      = 64 * 1024
	maxCalendarExprsPerTimer = 32
	maxScheduleInstants      = 64
	maxCalendarExprLen       = 512
	maxCalendarFieldParts    = 64
	minSystemdYear           = 1970
	maxSystemdYear           = 2199 // systemd.time(7) CALENDAR_YEAR_MAX
	usecPerSecond            = 1_000_000
	usecPerMinute            = 60 * usecPerSecond
)

// ScheduleKind identifies the declarative schedule representation carried by a JobSpec.
type ScheduleKind string

const (
	ScheduleNone     ScheduleKind = "none"
	ScheduleCron     ScheduleKind = "cron"
	ScheduleCalendar ScheduleKind = "calendar"
	ScheduleOnce     ScheduleKind = "once"
)

// Schedule is a declarative, JSON-serializable schedule value evaluated by the
// single core occurrence engine. It contains zero function fields and round-trips
// losslessly through JSON.
type Schedule struct {
	Kind      ScheduleKind `json:"kind"`
	CronExpr  string       `json:"cron_expr,omitempty"`
	Calendars []string     `json:"calendars,omitempty"`
	Instants  []time.Time  `json:"instants,omitempty"`
	TimeZone  string       `json:"timezone,omitempty"`

	// rules and loc cache the compiled representation built on construction or
	// UnmarshalJSON so hot-path queries perform zero allocations.
	rules []calendarRule
	loc   *time.Location
}

type scheduleJSON struct {
	Kind      ScheduleKind `json:"kind"`
	CronExpr  string       `json:"cron_expr,omitempty"`
	Calendars []string     `json:"calendars,omitempty"`
	Instants  []time.Time  `json:"instants,omitempty"`
	TimeZone  string       `json:"timezone,omitempty"`
}

// NewNoneSchedule constructs a schedule with zero calendar occurrences
// (e.g., @reboot cron entries, inactive timers, or armed monotonic timers with no next run yet).
func NewNoneSchedule() Schedule {
	return Schedule{Kind: ScheduleNone}
}

// NewCronSchedule validates and compiles a 5-field Vixie cron expression or standard
// cron macro (@daily, @hourly, etc.) with an optional IANA timezone (CRON_TZ).
func NewCronSchedule(expr, tz string) (Schedule, error) {
	expr = strings.TrimSpace(expr)
	tz = SanitizeText(tz)
	rule, err := parseCronRule(expr, tz)
	if err != nil {
		return Schedule{}, err
	}
	return Schedule{
		Kind:     ScheduleCron,
		CronExpr: expr,
		TimeZone: tz,
		rules:    []calendarRule{rule},
		loc:      rule.loc,
	}, nil
}

func sharedCalendarTZ(rules []calendarRule) (string, *time.Location) {
	if len(rules) == 0 || rules[0].tzName == "" || rules[0].loc == nil {
		return "", nil
	}
	tz := rules[0].tzName
	loc := rules[0].loc
	for i := 1; i < len(rules); i++ {
		if rules[i].tzName != tz || rules[i].loc == nil {
			return "", nil
		}
	}
	return tz, loc
}

// NewCalendarSchedule validates and compiles one or more systemd.time(7) OnCalendar
// expressions plus optional extra one-shot instants (e.g., combined monotonic next-elapse).
// Returns any non-fatal timezone fallback warnings alongside the compiled Schedule.
func NewCalendarSchedule(calendars []string, extraInstants []time.Time) (Schedule, []string, error) {
	if len(calendars) == 0 {
		return Schedule{}, nil, errors.New("calendar schedule requires at least one OnCalendar expression")
	}
	if len(calendars) > maxCalendarExprsPerTimer {
		return Schedule{}, nil, fmt.Errorf("calendar schedule exceeds %d expressions", maxCalendarExprsPerTimer)
	}
	if len(extraInstants) > maxScheduleInstants {
		return Schedule{}, nil, fmt.Errorf("schedule instants exceed %d cap", maxScheduleInstants)
	}
	rules := make([]calendarRule, 0, len(calendars))
	cleanExprs := make([]string, 0, len(calendars))
	var warnings []string
	for _, raw := range calendars {
		trimmed := strings.TrimSpace(raw)
		rule, warn, err := parseSystemdCalendarRule(trimmed)
		if warn != "" {
			warnings = append(warnings, warn)
		}
		if err != nil {
			return Schedule{}, warnings, err
		}
		rules = append(rules, rule)
		cleanExprs = append(cleanExprs, trimmed)
	}
	sharedTZ, sharedLoc := sharedCalendarTZ(rules)
	instants := normalizeInstants(extraInstants)
	return Schedule{
		Kind:      ScheduleCalendar,
		Calendars: cleanExprs,
		Instants:  instants,
		TimeZone:  sharedTZ,
		rules:     rules,
		loc:       sharedLoc,
	}, warnings, nil
}

// NewOnceSchedule constructs a schedule representing one or more explicit instants
// (e.g., an active monotonic-only systemd timer's next elapse timestamp).
func NewOnceSchedule(instants ...time.Time) (Schedule, error) {
	if len(instants) > maxScheduleInstants {
		return Schedule{}, fmt.Errorf("schedule instants exceed %d cap", maxScheduleInstants)
	}
	clean := normalizeInstants(instants)
	if len(clean) == 0 {
		return Schedule{Kind: ScheduleNone}, nil
	}
	return Schedule{
		Kind:     ScheduleOnce,
		Instants: clean,
	}, nil
}

func normalizeInstants(raw []time.Time) []time.Time {
	if len(raw) == 0 {
		return nil
	}
	out := make([]time.Time, 0, len(raw))
	for _, ts := range raw {
		if !ts.IsZero() {
			out = append(out, ts)
		}
	}
	if len(out) <= 1 {
		return out
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Before(out[j]) })
	dedup := out[:0]
	for _, ts := range out {
		if len(dedup) == 0 || !dedup[len(dedup)-1].Equal(ts) {
			dedup = append(dedup, ts)
		}
	}
	return dedup
}

var (
	locationCacheMu sync.RWMutex
	locationCache   = make(map[string]*time.Location)
)

// LoadLocationCached resolves an IANA timezone name via a process-wide bounded
// cache so hot schedule-indexing loops avoid repeatedly opening zoneinfo files.
// Invalid timezone names are never cached so untrusted inputs cannot grow the cache.
func LoadLocationCached(tz string) (*time.Location, error) {
	return loadCachedLocation(tz)
}

func loadCachedLocation(tz string) (*time.Location, error) {
	switch tz {
	case "", "UTC":
		return time.UTC, nil
	case "Local":
		return time.Local, nil
	}
	locationCacheMu.RLock()
	loc, ok := locationCache[tz]
	locationCacheMu.RUnlock()
	if ok {
		return loc, nil
	}
	loaded, err := time.LoadLocation(tz)
	if err != nil {
		return nil, err
	}
	locationCacheMu.Lock()
	if existing, exists := locationCache[tz]; exists {
		locationCacheMu.Unlock()
		return existing, nil
	}
	if len(locationCache) < maxCachedLocations {
		locationCache[tz] = loaded
	}
	locationCacheMu.Unlock()
	return loaded, nil
}

// ValidateTimeZone validates an optional IANA timezone name for JobSpec / Schedule fields.
func ValidateTimeZone(raw string) (string, *time.Location, error) {
	return validateTimeZone(raw)
}

func validateTimeZone(raw string) (string, *time.Location, error) {
	if raw == "" {
		return "", nil, nil
	}
	if len(raw) > maxJobSpecTimeZoneBytes {
		return "", nil, fmt.Errorf("timezone exceeds %d-byte limit", maxJobSpecTimeZoneBytes)
	}
	tz := SanitizeText(raw)
	if tz == "" || tz != strings.TrimSpace(raw) {
		return "", nil, errors.New("invalid timezone")
	}
	if tz == "UTC" {
		return "UTC", time.UTC, nil
	}
	if tz == "Local" {
		return "Local", time.Local, nil
	}
	loc, err := loadCachedLocation(tz)
	if err != nil {
		return "", nil, errors.New("unknown timezone")
	}
	return tz, loc, nil
}

// Validate checks that Schedule is well-formed and returns its compiled form.
func (s Schedule) Validate() (Schedule, error) {
	kind := s.Kind
	if kind == "" {
		kind = ScheduleNone
	}
	tz, tzLoc, err := validateTimeZone(s.TimeZone)
	if err != nil {
		return Schedule{}, fmt.Errorf("invalid schedule timezone: %w", err)
	}
	switch kind {
	case ScheduleNone:
		if s.CronExpr != "" || len(s.Calendars) > 0 || len(s.Instants) > 0 {
			return Schedule{}, errors.New("schedule kind 'none' must not include expressions or instants")
		}
		out := NewNoneSchedule()
		out.TimeZone = tz
		out.loc = tzLoc
		return out, nil
	case ScheduleCron:
		if len(s.Calendars) > 0 || len(s.Instants) > 0 {
			return Schedule{}, errors.New("schedule kind 'cron' must not include calendars or instants")
		}
		compiled, err := NewCronSchedule(s.CronExpr, tz)
		if err != nil {
			return Schedule{}, fmt.Errorf("invalid cron schedule: %w", err)
		}
		return compiled, nil
	case ScheduleCalendar:
		if s.CronExpr != "" {
			return Schedule{}, errors.New("schedule kind 'calendar' must not include cron_expr")
		}
		compiled, warns, err := NewCalendarSchedule(s.Calendars, s.Instants)
		if err != nil {
			return Schedule{}, fmt.Errorf("invalid calendar schedule: %w", err)
		}
		if len(warns) > 0 {
			return Schedule{}, errors.New("invalid calendar schedule: unknown or unloadable timezone")
		}
		if tz != "" {
			compiled.TimeZone = tz
			compiled.loc = tzLoc
		}
		return compiled, nil
	case ScheduleOnce:
		if s.CronExpr != "" || len(s.Calendars) > 0 {
			return Schedule{}, errors.New("schedule kind 'once' must not include cron_expr or calendars")
		}
		compiled, err := NewOnceSchedule(s.Instants...)
		if err != nil {
			return Schedule{}, fmt.Errorf("invalid once schedule: %w", err)
		}
		if tz != "" {
			compiled.TimeZone = tz
			compiled.loc = tzLoc
		}
		return compiled, nil
	default:
		return Schedule{}, errors.New("unknown schedule kind")
	}
}

// MarshalJSON validates Schedule and encodes it cleanly so every marshaled
// Schedule is guaranteed to satisfy UnmarshalJSON.
func (s Schedule) MarshalJSON() ([]byte, error) {
	valid, err := s.Validate()
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(scheduleJSON{
		Kind:      valid.Kind,
		CronExpr:  valid.CronExpr,
		Calendars: valid.Calendars,
		Instants:  valid.Instants,
		TimeZone:  valid.TimeZone,
	})
	if err != nil {
		return nil, err
	}
	if len(data) > maxJobSpecJSONBytes {
		return nil, fmt.Errorf("marshaled schedule JSON exceeds %d-byte limit", maxJobSpecJSONBytes)
	}
	return data, nil
}

// UnmarshalJSON decodes, strictly validates, and compiles Schedule into the core engine.
func (s *Schedule) UnmarshalJSON(data []byte) error {
	if len(data) > maxJobSpecJSONBytes {
		return fmt.Errorf("schedule JSON exceeds %d-byte limit", maxJobSpecJSONBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var raw scheduleJSON
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("schedule JSON contains trailing data")
	}
	if raw.Kind == "" {
		return errors.New("schedule missing required kind field")
	}
	candidate := Schedule{
		Kind:      raw.Kind,
		CronExpr:  raw.CronExpr,
		Calendars: raw.Calendars,
		Instants:  raw.Instants,
		TimeZone:  raw.TimeZone,
	}
	compiled, err := candidate.Validate()
	if err != nil {
		return err
	}
	*s = compiled
	return nil
}

func resolveOptionalLocation(tzName string) *time.Location {
	if tzName == "" {
		return nil
	}
	if tzName == "UTC" {
		return time.UTC
	}
	if loaded, err := loadCachedLocation(tzName); err == nil {
		return loaded
	}
	return nil
}

func (s Schedule) effectiveScheduleLoc(fallback *time.Location) *time.Location {
	if s.loc != nil {
		return s.loc
	}
	if s.TimeZone != "" {
		if loc := resolveOptionalLocation(s.TimeZone); loc != nil {
			return loc
		}
		if tz := SanitizeText(s.TimeZone); tz != "" && tz != s.TimeZone {
			if loc := resolveOptionalLocation(tz); loc != nil {
				return loc
			}
		}
	}
	if fallback != nil {
		return fallback
	}
	return time.Local
}

func (s Schedule) resolvedRules() []calendarRule {
	if len(s.rules) > 0 {
		return s.rules
	}
	switch s.Kind {
	case ScheduleCron:
		if rule, err := parseCronRule(s.CronExpr, s.TimeZone); err == nil {
			return []calendarRule{rule}
		}
	case ScheduleCalendar:
		if compiled, warns, err := NewCalendarSchedule(s.Calendars, s.Instants); err == nil && len(warns) == 0 {
			return compiled.rules
		}
	}
	return nil
}

// HasOccurrenceInRange reports whether Schedule produces at least one occurrence
// inside half-open [start, end) within MaxSearchDays evaluated civil days per calendar rule.
// Timezone precedence: per-expression OnCalendar TZ > Schedule.TimeZone > fallbackLoc > time.Local.
func (s Schedule) HasOccurrenceInRange(start, end time.Time, fallbackLoc *time.Location) bool {
	if !start.Before(end) {
		return false
	}
	if s.Kind == "" || s.Kind == ScheduleNone {
		return false
	}
	for _, ts := range s.Instants {
		if !ts.IsZero() && !ts.Before(start) && ts.Before(end) {
			return true
		}
	}
	if s.Kind == ScheduleOnce {
		return false
	}
	schedLoc := s.effectiveScheduleLoc(fallbackLoc)
	rules := s.resolvedRules()
	for i := range rules {
		if rules[i].hasOccurrenceIn(start, end, schedLoc) {
			return true
		}
	}
	return false
}

// OccurrencesInRange returns chronological, deduplicated occurrences inside half-open
// [start, end), bounded at MaxOccurrencesPerQuery and MaxSearchDays evaluated civil days per calendar rule.
// Timezone precedence: per-expression OnCalendar TZ > Schedule.TimeZone > fallbackLoc > time.Local.
func (s Schedule) OccurrencesInRange(start, end time.Time, fallbackLoc *time.Location) []time.Time {
	if !start.Before(end) {
		return nil
	}
	if s.Kind == "" || s.Kind == ScheduleNone {
		return nil
	}
	if s.Kind == ScheduleOnce {
		instants := normalizeInstants(s.Instants)
		var out []time.Time
		for _, ts := range instants {
			if !ts.Before(start) && ts.Before(end) {
				out = append(out, ts)
				if len(out) >= MaxOccurrencesPerQuery {
					break
				}
			}
		}
		return out
	}
	schedLoc := s.effectiveScheduleLoc(fallbackLoc)
	rules := s.resolvedRules()
	if len(rules) == 0 {
		return nil
	}
	if len(rules) == 1 && len(s.Instants) == 0 {
		return rules[0].occurrencesLimit(start, end, schedLoc, MaxOccurrencesPerQuery)
	}
	return mergeRuleOccurrencesLimit(rules, s.Instants, start, end, schedLoc, MaxOccurrencesPerQuery)
}

// NextNOccurrences returns at most limit chronological, deduplicated occurrences
// inside half-open [start, end) using the single core occurrence engine, stopping
// immediately once limit+1 occurrences are found (M-3/M-5). Returns (runs, truncated).
func (s Schedule) NextNOccurrences(start, end time.Time, limit int, fallbackLoc *time.Location) ([]time.Time, bool) {
	if limit <= 0 || !start.Before(end) {
		return nil, false
	}
	if limit > MaxOccurrencesPerQuery {
		limit = MaxOccurrencesPerQuery
	}
	if s.Kind == "" || s.Kind == ScheduleNone {
		return nil, false
	}
	// Probe one past limit (up to MaxOccurrencesPerQuery+1) so truncation is
	// accurately reported even when limit == MaxOccurrencesPerQuery.
	probeLimit := limit + 1
	var raw []time.Time
	if s.Kind == ScheduleOnce {
		instants := normalizeInstants(s.Instants)
		for _, ts := range instants {
			if !ts.Before(start) && ts.Before(end) {
				raw = append(raw, ts)
				if len(raw) >= probeLimit {
					break
				}
			}
		}
	} else {
		schedLoc := s.effectiveScheduleLoc(fallbackLoc)
		rules := s.resolvedRules()
		if len(rules) == 0 {
			return nil, false
		}
		if len(rules) == 1 && len(s.Instants) == 0 {
			raw = rules[0].occurrencesLimit(start, end, schedLoc, probeLimit)
		} else {
			raw = mergeRuleOccurrencesLimit(rules, s.Instants, start, end, schedLoc, probeLimit)
		}
	}
	if len(raw) > limit {
		return raw[:limit], true
	}
	return raw, false
}

// NextOccurrence returns the earliest occurrence of s at or after after within
// an 8-year horizon (covering leap-day Feb 29 schedules) using the single core
// occurrence engine. Returns (zero, false) for ScheduleNone or impossible dates (B-1).
func (s Schedule) NextOccurrence(after time.Time, fallbackLoc *time.Location) (time.Time, bool) {
	if s.Kind == "" || s.Kind == ScheduleNone || after.IsZero() {
		return time.Time{}, false
	}
	horizon := after.AddDate(8, 0, 1)
	var best time.Time
	hasBest := false
	consider := func(ts time.Time) {
		if ts.IsZero() || ts.Before(after) {
			return
		}
		if !hasBest || ts.Before(best) {
			best = ts
			hasBest = true
		}
	}
	for _, ts := range s.Instants {
		consider(ts)
	}
	if s.Kind == ScheduleOnce {
		return best, hasBest
	}
	schedLoc := s.effectiveScheduleLoc(fallbackLoc)
	rules := s.resolvedRules()
	for i := range rules {
		c := newCalendarCursor(&rules[i], after, horizon, schedLoc)
		if ts, ok := c.next(); ok {
			consider(ts)
		}
	}
	return best, hasBest
}

// -----------------------------------------------------------------------------
// Unified Core Occurrence Engine (Vixie Cron + systemd.time(7) OnCalendar)
// -----------------------------------------------------------------------------

type domDowMode uint8

const (
	matchStrictAND domDowMode = iota // systemd.time(7): DOM/domRev AND DOW must both match
	matchVixieOR                     // Vixie cron: if both DOM and DOW are restricted, either matches
)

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

type calendarRule struct {
	mode             domDowMode
	domWild          bool            // Vixie cron: true when DOM is * or */n
	dowWild          bool            // Vixie cron: true when DOW is * or */n
	yearBits         [4]uint64       // bits 0..229 -> years 1970..2199 (when hasYearFilter)
	hasYearFilter    bool            // false means wildcard * (all years)
	enforceSysYr     bool            // true for systemd rules (1970..2199 bounds)
	month            uint16          // bits 1..12
	dom              uint32          // bits 1..31 (1 = first day of month)
	domRev           uint32          // bits 1..28 (1 = last day of month, ~01)
	dow              uint8           // bits 0..6 (Go time.Weekday: Sun=0..Sat=6)
	hour             uint32          // bits 0..23
	minute           uint64          // bits 0..59
	second           uint64          // bits 0..59 (used when len(secFrac) == 0)
	secFrac          []usecStepRange // non-empty when fractional seconds/steps are used
	loc              *time.Location
	tzName           string
	hasExplicitLocal bool
}

func (r *calendarRule) effectiveLoc(fallback *time.Location) *time.Location {
	if r.loc != nil {
		return r.loc
	}
	if fallback != nil {
		return fallback
	}
	return time.Local
}

func (r *calendarRule) matchesYear(y int) bool {
	if r.enforceSysYr && (y < minSystemdYear || y > maxSystemdYear) {
		return false
	}
	if !r.hasYearFilter {
		return true
	}
	if y < minSystemdYear || y > maxSystemdYear {
		return false
	}
	off := uint(y - minSystemdYear)
	return (r.yearBits[off/64] & (1 << (off % 64))) != 0
}

func (r *calendarRule) nextMatchingYear(from int) (int, bool) {
	if r.enforceSysYr {
		if from < minSystemdYear {
			from = minSystemdYear
		}
		if from > maxSystemdYear {
			return 0, false
		}
	}
	if !r.hasYearFilter {
		return from, true
	}
	if from < minSystemdYear {
		from = minSystemdYear
	}
	if from > maxSystemdYear {
		return 0, false
	}
	for off := uint(from - minSystemdYear); off <= uint(maxSystemdYear-minSystemdYear); {
		wordIdx := off / 64
		bitIdx := off % 64
		word := r.yearBits[wordIdx] >> bitIdx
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

func (r *calendarRule) matchesDate(t time.Time) bool {
	return r.matchesCivilDay(t.Year(), t.Month(), t.Day(), t.Weekday())
}

func (r *calendarRule) matchesCivilDay(y int, m time.Month, d int, wd time.Weekday) bool {
	if !r.matchesYear(y) {
		return false
	}
	if (r.month & (1 << uint(m))) == 0 {
		return false
	}
	dowMatch := (r.dow & (1 << uint(wd))) != 0
	domMatch := (r.dom & (1 << uint(d))) != 0
	if !domMatch && r.domRev != 0 {
		dim := calendarDaysInMonth(y, m)
		revIdx := dim - d + 1
		if revIdx >= 1 && revIdx <= 28 && (r.domRev&(1<<uint(revIdx))) != 0 {
			domMatch = true
		}
	}
	if r.mode == matchVixieOR && !r.domWild && !r.dowWild {
		return domMatch || dowMatch
	}
	return domMatch && dowMatch
}

func calendarDaysInMonth(y int, m time.Month) int {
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
		loUsec = (int64(diff) + 999) / 1000
	}
	hiUsec := int64(usecPerMinute - 1)
	minuteEnd := minuteBase.Add(time.Minute)
	if end.Before(minuteEnd) {
		diff := end.Sub(minuteBase)
		if diff <= 0 {
			return 0, 0, false
		}
		hiUsec = (int64(diff) - 1) / 1000
	}
	if loUsec > hiUsec || loUsec >= usecPerMinute || hiUsec < 0 {
		return 0, 0, false
	}
	return loUsec, hiUsec, true
}

func (r *calendarRule) hasMatchInMinute(minuteBase, start, end time.Time) bool {
	loUsec, hiUsec, ok := minuteUsecBounds(minuteBase, start, end)
	if !ok {
		return false
	}
	if len(r.secFrac) == 0 {
		loSec := (loUsec + usecPerSecond - 1) / usecPerSecond
		hiSec := hiUsec / usecPerSecond
		if loSec > hiSec || loSec > 59 || hiSec < 0 {
			return false
		}
		mask := r.second
		if loSec > 0 {
			mask &^= (uint64(1) << uint(loSec)) - 1
		}
		if hiSec < 59 {
			mask &= (uint64(1) << uint(hiSec+1)) - 1
		}
		return mask != 0
	}
	for i := range r.secFrac {
		if _, matched := r.secFrac[i].firstIn(loUsec, hiUsec); matched {
			return true
		}
	}
	return false
}

// nextMatchingCivilDay advances curCivil (UTC midnight) to the next civil date <= endCivil
// that matches r, jumping non-matching years and months in O(1) while bounding evaluated days.
func (r *calendarRule) nextMatchingCivilDay(curCivil, endCivil time.Time, evalDays *int) (time.Time, bool) {
	for !curCivil.After(endCivil) {
		y, m, d := curCivil.Date()
		if !r.matchesYear(y) {
			ny, ok := r.nextMatchingYear(y + 1)
			if !ok {
				return time.Time{}, false
			}
			curCivil = time.Date(ny, time.January, 1, 0, 0, 0, 0, time.UTC)
			continue
		}
		if (r.month & (1 << uint(m))) == 0 {
			rem := r.month >> uint(m+1)
			if rem != 0 {
				nm := int(m) + 1 + bits.TrailingZeros16(rem)
				curCivil = time.Date(y, time.Month(nm), 1, 0, 0, 0, 0, time.UTC)
			} else {
				ny, ok := r.nextMatchingYear(y + 1)
				if !ok {
					return time.Time{}, false
				}
				curCivil = time.Date(ny, time.January, 1, 0, 0, 0, 0, time.UTC)
			}
			continue
		}
		if *evalDays >= maxSearchDays {
			return time.Time{}, false
		}
		*evalDays++
		if r.matchesCivilDay(y, m, d, curCivil.Weekday()) {
			return curCivil, true
		}
		curCivil = curCivil.AddDate(0, 0, 1)
	}
	return time.Time{}, false
}

func clampHourMaskForDay(hMask uint32, y int, m time.Month, d int, sy int, sm time.Month, sd, sh int, ey int, em time.Month, ed, eh int) uint32 {
	if y == sy && m == sm && d == sd && sh > 1 {
		hMask &^= (uint32(1) << uint(sh-1)) - 1
	}
	if y == ey && m == em && d == ed && eh < 22 {
		hMask &= (uint32(1) << uint(eh+2)) - 1
	}
	return hMask
}

func (r *calendarRule) hasOccurrenceIn(start, end time.Time, fallbackLoc *time.Location) bool {
	if !start.Before(end) {
		return false
	}
	loc := r.effectiveLoc(fallbackLoc)
	sLoc := start.In(loc)
	sy, sm, sd := sLoc.Date()
	sh := sLoc.Hour()

	// Zero-allocation fast path for sLoc's own hour (covers hourly Week/Day grid slots).
	if r.matchesCivilDay(sy, sm, sd, sLoc.Weekday()) && (r.hour&(1<<uint(sh))) != 0 {
		mMask := r.minute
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
			if r.hasMatchInMinute(minuteBase, start, end) {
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
		day, ok := r.nextMatchingCivilDay(curCivil, endCivil, &evalDays)
		if !ok {
			return false
		}
		y, m, d := day.Date()
		hMask := clampHourMaskForDay(r.hour, y, m, d, sy, sm, sd, sh, ey, em, ed, eh)
		for hMask != 0 {
			h := bits.TrailingZeros32(hMask)
			hMask &^= 1 << uint(h)
			for mMask := r.minute; mMask != 0; {
				min := bits.TrailingZeros64(mMask)
				mMask &^= 1 << uint(min)
				minuteBase, ok := earlierWallTime(y, m, d, h, min, 0, 0, loc)
				if !ok {
					continue
				}
				if r.hasMatchInMinute(minuteBase, start, end) {
					return true
				}
			}
		}
		curCivil = day.AddDate(0, 0, 1)
	}
	return false
}

// calendarCursor streams occurrences for a single calendarRule in strictly
// chronological order using O(len(secFrac)) memory (O(1) for whole-second rules).
type calendarCursor struct {
	rule     *calendarRule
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

	sMask uint64

	fracActive bool
	fracLo     int64
	fracHi     int64
	fracNext   []int64
	fracLast   int64
}

func newCalendarCursor(rule *calendarRule, start, end time.Time, fallbackLoc *time.Location) *calendarCursor {
	loc := rule.effectiveLoc(fallbackLoc)
	sLoc := start.In(loc)
	eLoc := end.In(loc)
	sy, sm, sd := sLoc.Date()
	ey, em, ed := eLoc.Date()
	c := &calendarCursor{
		rule:     rule,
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
	if len(rule.secFrac) > 0 {
		c.fracNext = make([]int64, len(rule.secFrac))
	}
	return c
}

func (c *calendarCursor) next() (time.Time, bool) {
	if !c.start.Before(c.end) {
		return time.Time{}, false
	}
	for {
		if c.sMask != 0 {
			sec := bits.TrailingZeros64(c.sMask)
			c.sMask &^= 1 << uint(sec)
			return c.minuteBase.Add(time.Duration(sec) * time.Second), true
		}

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
				for i := range c.fracNext {
					if c.fracNext[i] == bestUsec {
						r := c.rule.secFrac[i]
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
			if len(c.rule.secFrac) == 0 {
				loSec := (loUsec + usecPerSecond - 1) / usecPerSecond
				hiSec := hiUsec / usecPerSecond
				if loSec > hiSec || loSec > 59 || hiSec < 0 {
					continue
				}
				mask := c.rule.second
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
				for i := range c.rule.secFrac {
					if first, matched := c.rule.secFrac[i].firstIn(loUsec, hiUsec); matched {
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

		if c.hMask != 0 {
			c.curH = bits.TrailingZeros32(c.hMask)
			c.hMask &^= 1 << uint(c.curH)
			c.mMask = c.rule.minute
			continue
		}

		if c.inDay {
			c.curCivil = time.Date(c.dayY, c.dayM, c.dayD, 0, 0, 0, 0, time.UTC).AddDate(0, 0, 1)
			c.inDay = false
		}
		day, ok := c.rule.nextMatchingCivilDay(c.curCivil, c.endCivil, &c.evalDays)
		if !ok {
			return time.Time{}, false
		}
		c.dayY, c.dayM, c.dayD = day.Date()
		c.inDay = true
		c.hMask = clampHourMaskForDay(c.rule.hour, c.dayY, c.dayM, c.dayD, c.sy, c.sm, c.sd, c.sh, c.ey, c.em, c.ed, c.eh)
	}
}

func (r *calendarRule) occurrences(start, end time.Time, fallbackLoc *time.Location) []time.Time {
	return r.occurrencesLimit(start, end, fallbackLoc, MaxOccurrencesPerQuery)
}

func (r *calendarRule) occurrencesLimit(start, end time.Time, fallbackLoc *time.Location, limit int) []time.Time {
	if !start.Before(end) || limit <= 0 {
		return nil
	}
	if limit > MaxOccurrencesPerQuery+1 {
		limit = MaxOccurrencesPerQuery + 1
	}
	c := newCalendarCursor(r, start, end, fallbackLoc)
	out := make([]time.Time, 0, min(limit, 64))
	for len(out) < limit {
		ts, ok := c.next()
		if !ok {
			break
		}
		out = append(out, ts)
	}
	return out
}

// mergeRuleOccurrences performs a memory-bounded lockstep k-way streaming merge
// across multiple calendarRules and any extra one-shot instants.
func mergeRuleOccurrences(rules []calendarRule, extra []time.Time, start, end time.Time, fallbackLoc *time.Location) []time.Time {
	return mergeRuleOccurrencesLimit(rules, extra, start, end, fallbackLoc, MaxOccurrencesPerQuery)
}

func mergeRuleOccurrencesLimit(rules []calendarRule, extra []time.Time, start, end time.Time, fallbackLoc *time.Location, limit int) []time.Time {
	if !start.Before(end) || limit <= 0 {
		return nil
	}
	if limit > MaxOccurrencesPerQuery+1 {
		limit = MaxOccurrencesPerQuery + 1
	}
	cursors := make([]*calendarCursor, 0, len(rules))
	heads := make([]time.Time, 0, len(rules))
	active := make([]bool, 0, len(rules))

	for i := range rules {
		c := newCalendarCursor(&rules[i], start, end, fallbackLoc)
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
			if !ts.IsZero() && !ts.Before(start) && ts.Before(end) {
				extraCopy = append(extraCopy, ts)
			}
		}
		if len(extraCopy) > 1 {
			sort.Slice(extraCopy, func(i, j int) bool { return extraCopy[i].Before(extraCopy[j]) })
		}
	}
	extraIdx := 0

	out := make([]time.Time, 0, min(limit, 64))
	for len(out) < limit {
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

// -----------------------------------------------------------------------------
// Cron Expression Parser -> calendarRule
// -----------------------------------------------------------------------------

var cronMonthNames = map[string]int{
	"JAN": 1, "FEB": 2, "MAR": 3, "APR": 4, "MAY": 5, "JUN": 6,
	"JUL": 7, "AUG": 8, "SEP": 9, "OCT": 10, "NOV": 11, "DEC": 12,
}

var cronDOWNames = map[string]int{
	"SUN": 0, "MON": 1, "TUE": 2, "WED": 3, "THU": 4, "FRI": 5, "SAT": 6,
}

var cronMacros = map[string]string{
	"@yearly":       "0 0 1 1 *",
	"@annually":     "0 0 1 1 *",
	"@monthly":      "0 0 1 * *",
	"@weekly":       "0 0 * * 0",
	"@daily":        "0 0 * * *",
	"@midnight":     "0 0 * * *",
	"@hourly":       "0 * * * *",
	"@every_minute": "* * * * *",
}

const maxFreeBSDCronIntervalSeconds = 31536000 // 365 days

// ParseFreeBSDIntervalMacro parses FreeBSD crontab(5) post-completion interval
// macros of the form "@<seconds>" (positive decimal integer 1..31536000).
// Unlike standard cron expressions, "@<seconds>" fires N seconds after completion
// of the previous invocation (non-overlapping), so it has no fixed wall-clock
// calendar schedule.
func ParseFreeBSDIntervalMacro(macro string) (int64, bool) {
	s := strings.TrimSpace(macro)
	if len(s) < 2 || s[0] != '@' {
		return 0, false
	}
	digits := s[1:]
	if len(digits) > 10 || digits[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || v < 1 || v > maxFreeBSDCronIntervalSeconds {
		return 0, false
	}
	return v, true
}

func parseCronRule(expr, tz string) (calendarRule, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return calendarRule{}, errors.New("empty cron expression")
	}
	if len(expr) > maxCalendarExprLen {
		return calendarRule{}, fmt.Errorf("cron expression exceeds %d-byte limit", maxCalendarExprLen)
	}
	if strings.EqualFold(expr, "@every_second") {
		tzName, loc, err := validateTimeZone(tz)
		if err != nil {
			return calendarRule{}, err
		}
		return calendarRule{
			mode:    matchVixieOR,
			domWild: true,
			dowWild: true,
			month:   0x1FFE,                // bits 1..12
			dom:     0xFFFFFFFE,            // bits 1..31
			dow:     0x7F,                  // bits 0..6
			hour:    0x00FFFFFF,            // bits 0..23
			minute:  (uint64(1) << 60) - 1, // bits 0..59
			second:  (uint64(1) << 60) - 1, // bits 0..59
			loc:     loc,
			tzName:  tzName,
		}, nil
	}
	if expanded, ok := cronMacros[strings.ToLower(expr)]; ok {
		expr = expanded
	}
	parts := strings.Fields(expr)
	if len(parts) != 5 {
		return calendarRule{}, fmt.Errorf("expected 5 fields, got %d", len(parts))
	}

	minMask, err := parseCronField(parts[0], 0, 59, nil, false)
	if err != nil {
		return calendarRule{}, fmt.Errorf("minute: %w", err)
	}
	hourMask, err := parseCronField(parts[1], 0, 23, nil, false)
	if err != nil {
		return calendarRule{}, fmt.Errorf("hour: %w", err)
	}
	domMask, err := parseCronField(parts[2], 1, 31, nil, false)
	if err != nil {
		return calendarRule{}, fmt.Errorf("dom: %w", err)
	}
	monMask, err := parseCronField(parts[3], 1, 12, cronMonthNames, false)
	if err != nil {
		return calendarRule{}, fmt.Errorf("month: %w", err)
	}
	dowMask, err := parseCronField(parts[4], 0, 7, cronDOWNames, true)
	if err != nil {
		return calendarRule{}, fmt.Errorf("dow: %w", err)
	}
	// Normalize Sunday (bit 7 -> bit 0).
	if (dowMask & (1 << 7)) != 0 {
		dowMask |= 1 << 0
		dowMask &^= 1 << 7
	}

	tzName, loc, err := validateTimeZone(tz)
	if err != nil {
		return calendarRule{}, err
	}

	return calendarRule{
		mode:    matchVixieOR,
		domWild: parts[2] == "*" || strings.HasPrefix(parts[2], "*/"),
		dowWild: parts[4] == "*" || strings.HasPrefix(parts[4], "*/"),
		month:   uint16(monMask),
		dom:     uint32(domMask),
		dow:     uint8(dowMask),
		hour:    uint32(hourMask),
		minute:  minMask,
		second:  1 << 0, // cron always fires at :00 seconds
		loc:     loc,
		tzName:  tzName,
	}, nil
}

func parseCronField(field string, minVal, maxVal int, names map[string]int, isDOW bool) (uint64, error) {
	if field == "" {
		return 0, errors.New("empty field")
	}
	parts := strings.Split(field, ",")
	if len(parts) > maxCalendarFieldParts {
		return 0, fmt.Errorf("cron field list exceeds %d elements", maxCalendarFieldParts)
	}
	var mask uint64
	for _, part := range parts {
		if part == "" {
			return 0, errors.New("empty list item")
		}
		step := 1
		rangePart := part
		hasStep := strings.Contains(part, "/")
		if hasStep {
			slashParts := strings.Split(part, "/")
			if len(slashParts) != 2 || slashParts[0] == "" || slashParts[1] == "" {
				return 0, errors.New("invalid step")
			}
			maxStep := maxVal - minVal + 1
			if isDOW {
				maxStep = 7
			}
			s, err := strconv.Atoi(slashParts[1])
			if err != nil || s <= 0 || s > maxStep {
				return 0, errors.New("invalid step")
			}
			step = s
			rangePart = slashParts[0]
		}

		var startVal, endVal int
		if rangePart == "*" {
			startVal = minVal
			endVal = maxVal
			if isDOW {
				endVal = 6
			}
		} else if strings.Contains(rangePart, "-") {
			bounds := strings.Split(rangePart, "-")
			if len(bounds) != 2 || bounds[0] == "" || bounds[1] == "" {
				return 0, errors.New("invalid range")
			}
			a, err := parseCronAtom(bounds[0], minVal, maxVal, names)
			if err != nil {
				return 0, err
			}
			b, err := parseCronAtom(bounds[1], minVal, maxVal, names)
			if err != nil {
				return 0, err
			}
			if isDOW && b == 0 && a > 0 {
				b = 7
			}
			if a > b {
				return 0, errors.New("inverted range")
			}
			startVal = a
			endVal = b
		} else {
			v, err := parseCronAtom(rangePart, minVal, maxVal, names)
			if err != nil {
				return 0, err
			}
			startVal = v
			if hasStep {
				if isDOW && startVal == 7 {
					startVal = 0
				}
				endVal = maxVal
				if isDOW {
					endVal = 6
				}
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
		return 0, errors.New("empty bitmask")
	}
	return mask, nil
}

func parseCronAtom(raw string, minVal, maxVal int, names map[string]int) (int, error) {
	if names != nil {
		if v, ok := names[strings.ToUpper(raw)]; ok {
			return v, nil
		}
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < minVal || v > maxVal {
		return 0, fmt.Errorf("value out of bounds [%d..%d]", minVal, maxVal)
	}
	return v, nil
}

// -----------------------------------------------------------------------------
// systemd.time(7) OnCalendar Parser -> calendarRule
// -----------------------------------------------------------------------------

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

func parseSystemdCalendarRule(raw string) (calendarRule, string, error) {
	expr := strings.TrimSpace(raw)
	if expr == "" {
		return calendarRule{}, "", errors.New("empty OnCalendar expression")
	}
	if len(expr) > maxCalendarExprLen {
		return calendarRule{}, "", fmt.Errorf("OnCalendar expression exceeds %d-byte limit", maxCalendarExprLen)
	}

	fields := strings.Fields(expr)
	if len(fields) == 0 || len(fields) > 4 {
		return calendarRule{}, "", fmt.Errorf("expected 1-4 tokens, got %d", len(fields))
	}

	if expanded, ok := systemdShorthands[strings.ToLower(fields[0])]; ok {
		if len(fields) > 2 {
			return calendarRule{}, "", errors.New("unexpected tokens after calendar shorthand")
		}
		expFields := strings.Fields(expanded)
		if len(fields) == 2 {
			expFields = append(expFields, fields[1])
		}
		fields = expFields
	}

	rule := calendarRule{
		mode:         matchStrictAND,
		enforceSysYr: true,
		month:        0x1FFE,     // bits 1..12
		dom:          0xFFFFFFFE, // bits 1..31
		dow:          0x7F,       // bits 0..6
		hour:         1 << 0,     // default 00:00:00 when date-only
		minute:       1 << 0,     // default 00
		second:       1 << 0,     // default 00
		loc:          nil,        // nil defers to Schedule.TimeZone -> JobSpec.TimeZone -> time.Local
	}

	idx := 0
	hasDOW := false
	hasDate := false
	hasTime := false

	if idx < len(fields) && isSystemdDOWToken(fields[idx]) {
		dowMask, err := parseSystemdDOW(fields[idx])
		if err != nil {
			return calendarRule{}, "", err
		}
		rule.dow = dowMask
		hasDOW = true
		idx++
	}

	if idx < len(fields) && isSystemdDateToken(fields[idx]) {
		if err := parseSystemdDateToken(fields[idx], &rule); err != nil {
			return calendarRule{}, "", err
		}
		hasDate = true
		idx++
	}

	if idx < len(fields) && isSystemdTimeToken(fields[idx]) {
		if err := parseSystemdTimeToken(fields[idx], &rule); err != nil {
			return calendarRule{}, "", err
		}
		hasTime = true
		idx++
	}

	if !hasDOW && !hasDate && !hasTime {
		return calendarRule{}, "", errors.New("missing weekday, date, or time component")
	}

	var warn string
	if idx < len(fields) {
		tzTok := fields[idx]
		idx++
		if tzTok == "UTC" {
			rule.loc = time.UTC
			rule.tzName = "UTC"
		} else if strings.EqualFold(tzTok, "local") {
			// Treat literal "Local" (any case) as host-local (inherits Schedule/JobSpec TZ under TR-7).
			rule.loc = nil
			rule.tzName = ""
			rule.hasExplicitLocal = true
		} else if loaded, err := loadCachedLocation(tzTok); err == nil {
			rule.loc = loaded
			rule.tzName = tzTok
		} else {
			if !isPlausibleTimezoneToken(tzTok) {
				return calendarRule{}, "", errors.New("invalid timezone or trailing token")
			}
			warn = "unknown timezone; falling back to local time"
			rule.loc = time.Local
		}
	}

	if idx != len(fields) {
		return calendarRule{}, "", errors.New("unexpected trailing token")
	}

	return rule, warn, nil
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

func parseSystemdDateToken(tok string, rule *calendarRule) error {
	var yStr, mStr, dStr string
	reverseDOM := false

	if strings.Contains(tok, "~") {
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
		yBits, err := parseSystemdYearField(yStr)
		if err != nil {
			return fmt.Errorf("year: %w", err)
		}
		rule.yearBits = yBits
		rule.hasYearFilter = true
	}

	mMask, err := parseSystemdBitField(mStr, 1, 12)
	if err != nil {
		return fmt.Errorf("month: %w", err)
	}
	rule.month = uint16(mMask)

	if reverseDOM {
		revMask, err := parseSystemdRevDOMField(dStr)
		if err != nil {
			return fmt.Errorf("day: %w", err)
		}
		rule.dom = 0
		rule.domRev = revMask
	} else {
		domMask, err := parseSystemdBitField(dStr, 1, 31)
		if err != nil {
			return fmt.Errorf("day: %w", err)
		}
		rule.dom = uint32(domMask)
		rule.domRev = 0
	}
	return nil
}

func parseSystemdTimeToken(tok string, rule *calendarRule) error {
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
	rule.hour = uint32(hMask)
	rule.minute = minMask
	rule.second = secMask
	rule.secFrac = secFrac
	return nil
}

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
