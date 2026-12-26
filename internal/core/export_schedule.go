package core

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// scheduleEquivalenceWindowDays is the mandatory 91-day proof horizon (EB-11).
	scheduleEquivalenceWindowDays = 91
	scheduleEquivalenceChunkDays  = 7
)

var cronDOWToSystemd = [7]string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}

// VerifyScheduleEquivalence evaluates orig and rendered through the single core
// occurrence engine in 7-day chunks over a full 91-day window starting at now
// and verifies that every single UTC occurrence instant matches identically (EB-11).
// Chunking guarantees even per-minute schedules (* * * * *) are checked exhaustively
// without hitting MaxOccurrencesPerQuery (100,000).
func VerifyScheduleEquivalence(orig Schedule, origFallbackTZ string, rendered Schedule, renderedFallbackTZ string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	origLoc := resolveFallbackLocation(origFallbackTZ)
	rendLoc := resolveFallbackLocation(renderedFallbackTZ)

	start := now.UTC().Truncate(time.Second)
	end := start.AddDate(0, 0, scheduleEquivalenceWindowDays)

	for chunkStart := start; chunkStart.Before(end); {
		chunkEnd := chunkStart.AddDate(0, 0, scheduleEquivalenceChunkDays)
		if chunkEnd.After(end) {
			chunkEnd = end
		}
		origRuns := orig.OccurrencesInRange(chunkStart, chunkEnd, origLoc)
		rendRuns := rendered.OccurrencesInRange(chunkStart, chunkEnd, rendLoc)
		if len(origRuns) != len(rendRuns) {
			return fmt.Errorf("schedule fidelity check failed over 91-day window: source produces %d runs vs target %d runs in [%s, %s)",
				len(origRuns), len(rendRuns), chunkStart.Format(time.RFC3339), chunkEnd.Format(time.RFC3339))
		}
		for i := range origRuns {
			if !origRuns[i].UTC().Equal(rendRuns[i].UTC()) {
				return fmt.Errorf("schedule fidelity check failed: occurrence %d differs (source %s vs target %s)",
					i+1, origRuns[i].UTC().Format(time.RFC3339), rendRuns[i].UTC().Format(time.RFC3339))
			}
		}
		chunkStart = chunkEnd
	}
	return nil
}

func resolveFallbackLocation(tz string) *time.Location {
	tz = strings.TrimSpace(tz)
	if tz == "" {
		return time.Local
	}
	if tz == "UTC" {
		return time.UTC
	}
	loc, err := loadCachedLocation(tz)
	if err != nil {
		return time.Local
	}
	return loc
}

// effectiveJobTimeZone returns the explicit IANA timezone configured on a JobSpec
// (Schedule.TimeZone takes precedence over JobSpec.TimeZone; empty means machine local).
func effectiveJobTimeZone(job JobSpec) string {
	if tz := strings.TrimSpace(job.Schedule.TimeZone); tz != "" {
		return tz
	}
	return strings.TrimSpace(job.TimeZone)
}

// validateExportTimeZone validates an explicit timezone for proposal creation,
// storage, and export translation. Unlike read-only schedule parsing, exports
// MUST reject literal "Local" (case-insensitive) because CRON_TZ=Local,
// systemd OnCalendar=... Local, and Kubernetes CronJob timeZone="Local" are
// rejected or misbehave on target schedulers.
func validateExportTimeZone(raw string) (string, error) {
	tz := strings.TrimSpace(raw)
	if tz == "" {
		return "", nil
	}
	if strings.EqualFold(tz, "local") {
		suggested := DetectLocalTimeZone()
		if suggested == "" {
			suggested = "UTC"
		}
		return "", fmt.Errorf("timezone %q is not a concrete IANA timezone (CRON_TZ, systemd OnCalendar, and Kubernetes CronJob do not portably accept \"Local\"); omit --timezone for machine local time or specify a concrete IANA zone such as %q", SanitizeText(tz), suggested)
	}
	norm, _, err := ValidateTimeZone(tz)
	if err != nil {
		return "", err
	}
	if strings.EqualFold(norm, "local") {
		suggested := DetectLocalTimeZone()
		if suggested == "" {
			suggested = "UTC"
		}
		return "", fmt.Errorf("timezone %q is not a concrete IANA timezone; omit --timezone for machine local time or specify a concrete IANA zone such as %q", SanitizeText(tz), suggested)
	}
	return norm, nil
}

// TranslateScheduleToSystemd translates a JobSpec's declarative Schedule into
// one or more systemd.time(7) OnCalendar expressions and proves 91-day
// occurrence equivalence against the core engine (EB-11, EB-12).
func TranslateScheduleToSystemd(job JobSpec, now time.Time) ([]string, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	explicitTZ, err := validateExportTimeZone(effectiveJobTimeZone(job))
	if err != nil {
		return nil, fmt.Errorf("invalid timezone for systemd export: %w", err)
	}

	var exprs []string
	switch job.Schedule.Kind {
	case ScheduleNone:
		return nil, errors.New("cannot export unscheduled (none) job to systemd timer")
	case ScheduleCalendar:
		if len(job.Schedule.Calendars) == 0 {
			return nil, errors.New("calendar schedule has no OnCalendar expressions")
		}
		for _, raw := range job.Schedule.Calendars {
			clean := strings.TrimSpace(raw)
			if err := rejectCommandControlOrSpoof("calendar expression", clean); err != nil {
				return nil, err
			}
			if clean == "" {
				continue
			}
			// If the calendar expression already specifies its own trailing TZ, preserve it;
			// otherwise attach explicitTZ when set so systemd honors the JobSpec timezone.
			rule, warn, err := parseSystemdCalendarRule(clean)
			if err != nil {
				return nil, fmt.Errorf("invalid OnCalendar expression %q: %w", SanitizeText(clean), err)
			}
			if warn != "" {
				return nil, fmt.Errorf("invalid OnCalendar expression %q: %s", SanitizeText(clean), SanitizeText(warn))
			}
			if rule.tzName == "" && explicitTZ == "" && rule.hasExplicitLocal {
				suggested := DetectLocalTimeZone()
				if suggested == "" {
					suggested = "UTC"
				}
				return nil, fmt.Errorf("invalid OnCalendar expression %q: literal \"Local\" timezone is not accepted by systemd timers; omit \"Local\" for machine local time or specify a concrete IANA zone such as %q", SanitizeText(clean), suggested)
			}
			if rule.tzName == "" && explicitTZ != "" {
				if rule.hasExplicitLocal {
					// Strip trailing literal "Local" token (any case) before appending explicitTZ
					// so systemd never receives a malformed "... Local <TZ>" expression (M1).
					fields := strings.Fields(clean)
					if len(fields) > 1 && strings.EqualFold(fields[len(fields)-1], "local") {
						clean = strings.Join(fields[:len(fields)-1], " ")
					}
				}
				clean = clean + " " + explicitTZ
			}
			exprs = append(exprs, clean)
		}
	case ScheduleCron:
		converted, err := cronExprToSystemdCalendars(job.Schedule.CronExpr, explicitTZ)
		if err != nil {
			return nil, err
		}
		exprs = converted
	case ScheduleOnce:
		if len(job.Schedule.Instants) == 0 {
			return nil, errors.New("one-shot schedule has no instants")
		}
		loc := resolveFallbackLocation(explicitTZ)
		tzSuffix := ""
		if explicitTZ != "" {
			tzSuffix = " " + explicitTZ
		}
		for _, inst := range job.Schedule.Instants {
			t := inst.In(loc)
			exprs = append(exprs, t.Format("2006-01-02 15:04:05")+tzSuffix)
		}
	default:
		return nil, fmt.Errorf("unsupported schedule kind %q for systemd export", job.Schedule.Kind)
	}

	if len(exprs) == 0 {
		return nil, errors.New("no OnCalendar expressions generated")
	}

	// EB-11 / EB-12: Re-parse generated OnCalendar expressions through the core
	// engine using machine-local fallback (matching systemd's own evaluation) and
	// prove exact 91-day UTC occurrence equivalence.
	parsed, calWarns, err := NewCalendarSchedule(exprs, nil)
	if err != nil {
		return nil, fmt.Errorf("generated OnCalendar expression invalid: %w", err)
	}
	if len(calWarns) > 0 {
		return nil, fmt.Errorf("generated OnCalendar expression invalid: %s", SanitizeText(calWarns[0]))
	}
	if err := VerifyScheduleEquivalence(job.Schedule, job.TimeZone, parsed, "", now); err != nil {
		return nil, fmt.Errorf("systemd schedule cannot faithfully represent job schedule (EB-11/EB-12): %w", err)
	}
	return exprs, nil
}

// cronExprToSystemdCalendars translates a 5-field Vixie cron expression (or @shorthand)
// into exact systemd OnCalendar expression(s), preserving Vixie DOM/DOW OR semantics.
func cronExprToSystemdCalendars(rawExpr, explicitTZ string) ([]string, error) {
	expr := strings.TrimSpace(rawExpr)
	if err := rejectCommandControlOrSpoof("cron expression", expr); err != nil {
		return nil, err
	}
	if expr == "" {
		return nil, errors.New("empty cron expression")
	}
	// Expand standard Vixie shorthands into 5-field equivalents.
	switch strings.ToLower(expr) {
	case "@yearly", "@annually":
		expr = "0 0 1 1 *"
	case "@monthly":
		expr = "0 0 1 * *"
	case "@weekly":
		expr = "0 0 * * 0"
	case "@daily", "@midnight":
		expr = "0 0 * * *"
	case "@hourly":
		expr = "0 * * * *"
	case "@every_minute":
		expr = "* * * * *"
	case "@every_second":
		return nil, errors.New("@every_second cannot be exported to a minute-resolution OnCalendar timer")
	case "@reboot":
		return nil, errors.New("@reboot cannot be represented as a calendar OnCalendar timer")
	}

	rule, err := parseCronRule(expr, "")
	if err != nil {
		return nil, fmt.Errorf("invalid cron expression: %w", err)
	}

	minStr := formatSystemdNumField(rule.minute, 0, 59, 2)
	hourStr := formatSystemdNumField(uint64(rule.hour), 0, 23, 2)
	monStr := formatSystemdNumField(uint64(rule.month), 1, 12, 2)
	domStr := formatSystemdNumField(uint64(rule.dom), 1, 31, 2)
	dowStr := formatSystemdDOWField(uint64(rule.dow))

	tzSuffix := ""
	if explicitTZ != "" {
		tzSuffix = " " + explicitTZ
	}

	buildLine := func(dowPart, domPart string) string {
		datePart := fmt.Sprintf("*-%s-%s %s:%s:00", monStr, domPart, hourStr, minStr)
		if dowPart != "" {
			return dowPart + " " + datePart + tzSuffix
		}
		return datePart + tzSuffix
	}

	// Vixie cron semantics:
	// - If both DOM and DOW are wildcard, match every day.
	// - If only one is restricted, restrict that one.
	// - If BOTH are restricted (neither is domWild/dowWild), Vixie ORs them -> emit two OnCalendar lines.
	if !rule.domWild && !rule.dowWild {
		return []string{
			buildLine("", domStr),
			buildLine(dowStr, "*"),
		}, nil
	}
	if !rule.dowWild {
		return []string{buildLine(dowStr, "*")}, nil
	}
	return []string{buildLine("", domStr)}, nil
}

func formatSystemdNumField(mask uint64, minVal, maxVal, width int) string {
	all := true
	var vals []int
	for v := minVal; v <= maxVal; v++ {
		if mask&(1<<uint(v)) != 0 {
			vals = append(vals, v)
		} else {
			all = false
		}
	}
	if all {
		return "*"
	}
	if len(vals) == 0 {
		return fmt.Sprintf("%0*d", width, minVal)
	}
	// Group contiguous runs into a..b ranges for clean, compact OnCalendar syntax.
	var parts []string
	for i := 0; i < len(vals); {
		j := i
		for j+1 < len(vals) && vals[j+1] == vals[j]+1 {
			j++
		}
		if j-i >= 2 {
			parts = append(parts, fmt.Sprintf("%0*d..%0*d", width, vals[i], width, vals[j]))
		} else if j == i+1 {
			parts = append(parts, fmt.Sprintf("%0*d", width, vals[i]), fmt.Sprintf("%0*d", width, vals[j]))
		} else {
			parts = append(parts, fmt.Sprintf("%0*d", width, vals[i]))
		}
		i = j + 1
	}
	return strings.Join(parts, ",")
}

func formatSystemdDOWField(mask uint64) string {
	all := true
	var vals []int
	for d := 0; d < 7; d++ {
		if mask&(1<<uint(d)) != 0 {
			vals = append(vals, d)
		} else {
			all = false
		}
	}
	if all || len(vals) == 0 {
		return ""
	}
	var parts []string
	for _, d := range vals {
		parts = append(parts, cronDOWToSystemd[d])
	}
	return strings.Join(parts, ",")
}

// TranslateScheduleToCron translates a JobSpec's Schedule into a 5-field cron
// expression plus optional explicit IANA timezone, proving 91-day occurrence
// equivalence against the core engine (EB-11, EB-12).
func TranslateScheduleToCron(job JobSpec, now time.Time) (cronExpr string, explicitTZ string, err error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	explicitTZ, err = validateExportTimeZone(effectiveJobTimeZone(job))
	if err != nil {
		return "", "", fmt.Errorf("invalid timezone for cron export: %w", err)
	}

	switch job.Schedule.Kind {
	case ScheduleNone:
		return "", "", errors.New("cannot export unscheduled (none) job to cron/Kubernetes")
	case ScheduleOnce:
		return "", "", errors.New("one-shot schedules cannot be faithfully represented as recurring 5-field cron expressions (EB-11)")
	case ScheduleCron:
		expr := strings.TrimSpace(job.Schedule.CronExpr)
		if err := rejectCommandControlOrSpoof("cron expression", expr); err != nil {
			return "", "", err
		}
		if strings.EqualFold(expr, "@reboot") {
			return "", "", errors.New("@reboot is not a calendar schedule")
		}
		// Normalize shorthands to explicit 5-field cron so both crontab and Kubernetes accept it identically.
		switch strings.ToLower(expr) {
		case "@yearly", "@annually":
			expr = "0 0 1 1 *"
		case "@monthly":
			expr = "0 0 1 * *"
		case "@weekly":
			expr = "0 0 * * 0"
		case "@daily", "@midnight":
			expr = "0 0 * * *"
		case "@hourly":
			expr = "0 * * * *"
		case "@every_minute":
			expr = "* * * * *"
		case "@every_second":
			return "", "", errors.New("@every_second cannot be represented as a 5-field cron expression")
		}
		fields := strings.Fields(expr)
		if len(fields) != 5 {
			return "", "", fmt.Errorf("cron expression must have 5 fields, got %d", len(fields))
		}
		cronExpr = strings.Join(fields, " ")
	case ScheduleCalendar:
		if len(job.Schedule.Calendars) != 1 {
			return "", "", errors.New("multi-rule systemd OnCalendar schedules cannot be represented as a single 5-field cron expression (EB-11)")
		}
		cExpr, tzFromCal, convErr := systemdCalendarToCron(job.Schedule.Calendars[0], explicitTZ)
		if convErr != nil {
			return "", "", convErr
		}
		cronExpr = cExpr
		if tzFromCal != "" {
			normCalTZ, tzErr := validateExportTimeZone(tzFromCal)
			if tzErr != nil {
				return "", "", fmt.Errorf("invalid timezone in OnCalendar expression for cron export: %w", tzErr)
			}
			explicitTZ = normCalTZ
		}
	default:
		return "", "", fmt.Errorf("unsupported schedule kind %q for cron export", job.Schedule.Kind)
	}

	parsed, err := NewCronSchedule(cronExpr, explicitTZ)
	if err != nil {
		return "", "", fmt.Errorf("generated cron expression invalid: %w", err)
	}
	if err := VerifyScheduleEquivalence(job.Schedule, job.TimeZone, parsed, explicitTZ, now); err != nil {
		return "", "", fmt.Errorf("cron schedule cannot faithfully represent job schedule (EB-11): %w", err)
	}
	return cronExpr, explicitTZ, nil
}

// systemdCalendarToCron converts a single simple systemd OnCalendar rule to a
// 5-field cron expression ONLY when it can be represented without loss (no sub-minute
// seconds, no year restrictions, no reverse '~' month-end days, no combined DOM+DOW AND).
func systemdCalendarToCron(raw, explicitTZ string) (string, string, error) {
	clean := strings.TrimSpace(raw)
	if err := rejectCommandControlOrSpoof("calendar expression", clean); err != nil {
		return "", "", err
	}
	rule, warn, err := parseSystemdCalendarRule(clean)
	if err != nil {
		return "", "", fmt.Errorf("invalid OnCalendar expression: %w", err)
	}
	if warn != "" {
		return "", "", fmt.Errorf("invalid OnCalendar expression: %s", SanitizeText(warn))
	}
	if rule.tzName == "" && explicitTZ == "" && rule.hasExplicitLocal {
		suggested := DetectLocalTimeZone()
		if suggested == "" {
			suggested = "UTC"
		}
		return "", "", fmt.Errorf("invalid OnCalendar expression: literal \"Local\" timezone is not a concrete IANA timezone; omit \"Local\" for machine local time or specify a concrete IANA zone such as %q", suggested)
	}
	if rule.hasYearFilter {
		return "", "", errors.New("year-restricted OnCalendar schedule cannot be represented in 5-field cron (EB-11)")
	}
	if rule.domRev != 0 {
		return "", "", errors.New("reverse month-end (~) OnCalendar schedule cannot be represented in 5-field cron (EB-11)")
	}
	if rule.second != (1<<0) || len(rule.secFrac) > 0 {
		return "", "", errors.New("sub-minute or non-zero-second OnCalendar schedule cannot be represented in 5-field cron (EB-11)")
	}
	// Systemd ANDs DOM and DOW when both are restricted; Vixie cron ORs them -> unrepresentable.
	domWild := uint64(rule.dom) == fullRangeMask(1, 31)
	dowWild := uint64(rule.dow) == fullRangeMask(0, 6)
	if !domWild && !dowWild {
		return "", "", errors.New("OnCalendar restricting both day-of-month and day-of-week uses AND semantics, which 5-field cron cannot represent (EB-11)")
	}

	minField := formatCronMask(rule.minute, 0, 59)
	hourField := formatCronMask(uint64(rule.hour), 0, 23)
	domField := formatCronMask(uint64(rule.dom), 1, 31)
	monField := formatCronMask(uint64(rule.month), 1, 12)
	dowField := formatCronMask(uint64(rule.dow), 0, 6)
	return fmt.Sprintf("%s %s %s %s %s", minField, hourField, domField, monField, dowField), rule.tzName, nil
}

func fullRangeMask(minVal, maxVal int) uint64 {
	var m uint64
	for v := minVal; v <= maxVal; v++ {
		m |= 1 << uint(v)
	}
	return m
}

func formatCronMask(mask uint64, minVal, maxVal int) string {
	if mask == fullRangeMask(minVal, maxVal) {
		return "*"
	}
	var vals []int
	for v := minVal; v <= maxVal; v++ {
		if mask&(1<<uint(v)) != 0 {
			vals = append(vals, v)
		}
	}
	if len(vals) == 0 {
		return fmt.Sprintf("%d", minVal)
	}
	var parts []string
	for i := 0; i < len(vals); {
		j := i
		for j+1 < len(vals) && vals[j+1] == vals[j]+1 {
			j++
		}
		if j-i >= 2 {
			parts = append(parts, fmt.Sprintf("%d-%d", vals[i], vals[j]))
		} else if j == i+1 {
			parts = append(parts, fmt.Sprintf("%d", vals[i]), fmt.Sprintf("%d", vals[j]))
		} else {
			parts = append(parts, fmt.Sprintf("%d", vals[i]))
		}
		i = j + 1
	}
	return strings.Join(parts, ",")
}

// HumanScheduleSummary returns a concise human-readable description of a
// JobSpec's schedule for the approval screen alongside its raw expression.
func HumanScheduleSummary(job JobSpec) string {
	tz := effectiveJobTimeZone(job)
	tzNote := "machine local time"
	if tz != "" {
		tzNote = tz
	}
	switch job.Schedule.Kind {
	case ScheduleCron:
		return fmt.Sprintf("Cron %s (%s)", SanitizeText(job.Schedule.CronExpr), SanitizeText(tzNote))
	case ScheduleCalendar:
		if JobSchedulerKind(job) == launchdProviderSource && strings.TrimSpace(job.ScheduleLabel) != "" {
			return SanitizeText(job.ScheduleLabel)
		}
		return fmt.Sprintf("systemd OnCalendar %s (%s)", SanitizeText(strings.Join(job.Schedule.Calendars, "; ")), SanitizeText(tzNote))
	case ScheduleOnce:
		if kind := JobSchedulerKind(job); (kind == anacronProviderSource || kind == atProviderSource) && strings.TrimSpace(job.ScheduleLabel) != "" {
			return SanitizeText(job.ScheduleLabel)
		}
		return fmt.Sprintf("One-shot (%d instant(s), %s)", len(job.Schedule.Instants), SanitizeText(tzNote))
	default:
		if kind := JobSchedulerKind(job); (kind == launchdProviderSource || kind == periodicProviderSource || kind == atProviderSource) && strings.TrimSpace(job.ScheduleLabel) != "" {
			return SanitizeText(job.ScheduleLabel)
		}
		return "Unscheduled (none)"
	}
}

// NextProposalRuns computes up to count upcoming occurrences (within 366 days)
// and reports whether a one-shot schedule has an occurrence already in the past (EB-14).
func NextProposalRuns(job JobSpec, now time.Time, count int) (runs []time.Time, firstInPast bool) {
	if now.IsZero() {
		now = time.Now()
	}
	if count <= 0 {
		count = 3
	}
	if job.Schedule.Kind == ScheduleOnce {
		for _, inst := range job.Schedule.Instants {
			if inst.Before(now) {
				firstInPast = true
				break
			}
		}
	}
	fallbackLoc := resolveFallbackLocation(job.TimeZone)
	end := now.AddDate(1, 0, 1)
	runs, _ = job.Schedule.NextNOccurrences(now, end, count, fallbackLoc)
	return runs, firstInPast
}
