package core

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestParseSystemdCalendarExpressionsAndSemantics(t *testing.T) {
	// 1. Shorthands (standalone and with explicit timezones, including hyphenated IANA zones).
	daily, warn, err := parseSystemdCalendarRule("daily")
	if err != nil || warn != "" {
		t.Fatalf("expected daily valid, got warn=%q err=%v", warn, err)
	}
	day := time.Date(2026, 5, 10, 0, 0, 0, 0, time.UTC)
	daily.loc = time.UTC
	occs := daily.occurrences(day, day.Add(48*time.Hour), nil)
	if len(occs) != 2 || !occs[0].Equal(day) || !occs[1].Equal(day.Add(24*time.Hour)) {
		t.Fatalf("unexpected daily occurrences: %v", occs)
	}

	dailyUTC, warn, err := parseSystemdCalendarRule("daily UTC")
	if err != nil || warn != "" || dailyUTC.loc != time.UTC || dailyUTC.tzName != "UTC" {
		t.Fatalf("expected daily UTC valid, got loc=%v tz=%q warn=%q err=%v", dailyUTC.loc, dailyUTC.tzName, warn, err)
	}
	if _, err := time.LoadLocation("America/Port-au-Prince"); err == nil {
		dailyPAP, warn, err := parseSystemdCalendarRule("daily America/Port-au-Prince")
		if err != nil || warn != "" || dailyPAP.tzName != "America/Port-au-Prince" {
			t.Fatalf("expected daily America/Port-au-Prince valid, got tz=%q warn=%q err=%v", dailyPAP.tzName, warn, err)
		}
		monPAP, warn, err := parseSystemdCalendarRule("Mon America/Port-au-Prince")
		if err != nil || warn != "" || monPAP.tzName != "America/Port-au-Prince" {
			t.Fatalf("expected Mon America/Port-au-Prince valid (hyphenated TZ not misparsed as date), got tz=%q warn=%q err=%v", monPAP.tzName, warn, err)
		}
	}

	// 2. Systemd DOW + DOM is strictly AND (unlike Vixie cron's OR), and Mon..Sun weekday-only works.
	mon13, _, err := parseSystemdCalendarRule("Mon *-*-13 00:00:00 UTC")
	if err != nil {
		t.Fatalf("parse Mon *-*-13 failed: %v", err)
	}
	fri13, _, err := parseSystemdCalendarRule("Fri *-*-13 00:00:00 UTC")
	if err != nil {
		t.Fatalf("parse Fri *-*-13 failed: %v", err)
	}
	febStart := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	febEnd := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	if got := mon13.occurrences(febStart, febEnd, nil); len(got) != 0 {
		t.Fatalf("expected 0 occurrences for Mon *-*-13 in Feb 2026 (AND semantics), got %v", got)
	}
	if got := fri13.occurrences(febStart, febEnd, nil); len(got) != 1 || got[0].Day() != 13 {
		t.Fatalf("expected 1 occurrence on Fri Feb 13 2026, got %v", got)
	}
	allWeek, _, err := parseSystemdCalendarRule("Mon..Sun")
	if err != nil {
		t.Fatalf("expected Mon..Sun valid, got %v", err)
	}
	allWeek.loc = time.UTC
	if got := allWeek.occurrences(day, day.Add(7*24*time.Hour), nil); len(got) != 7 {
		t.Fatalf("expected 7 daily occurrences for Mon..Sun, got %d", len(got))
	}

	// 3. Real systemd.time(7) tilde reverse day-of-month syntax: `~` replaces `-` before day.
	lastDay, _, err := parseSystemdCalendarRule("*-*~01 23:30:00 UTC")
	if err != nil {
		t.Fatalf("parse *-*~01 failed: %v", err)
	}
	if got := lastDay.occurrences(time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC), nil); len(got) != 1 || got[0].Day() != 28 {
		t.Fatalf("expected Feb 28 2026 for *-*~01, got %v", got)
	}
	if got := lastDay.occurrences(time.Date(2028, 2, 1, 0, 0, 0, 0, time.UTC), time.Date(2028, 3, 1, 0, 0, 0, 0, time.UTC), nil); len(got) != 1 || got[0].Day() != 29 {
		t.Fatalf("expected Feb 29 2028 for *-*~01, got %v", got)
	}
	// MM~DD shorthand (`02~01` -> last day of February).
	mmTilde, _, err := parseSystemdCalendarRule("02~01 UTC")
	if err != nil {
		t.Fatalf("parse 02~01 UTC failed: %v", err)
	}
	if got := mmTilde.occurrences(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC), nil); len(got) != 2 || got[0].Day() != 28 || got[1].Day() != 29 {
		t.Fatalf("expected Feb 28 2027 and Feb 29 2028 for 02~01, got %v", got)
	}
	// Last Monday of Nov 2026 is Nov 30 (`Mon *-*~01..07`).
	lastMon, _, err := parseSystemdCalendarRule("Mon *-*~01..07 09:00:00 UTC")
	if err != nil {
		t.Fatalf("parse Mon *-*~01..07 failed: %v", err)
	}
	if got := lastMon.occurrences(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), nil); len(got) != 1 || got[0].Day() != 30 {
		t.Fatalf("expected Nov 30 2026 as last Monday, got %v", got)
	}
	// Reverse step direction: `*-02~07/2` in Feb 2027 (28 days) -> Feb 22, 24, 26, 28 (offsets 7, 5, 3, 1).
	revStep, _, err := parseSystemdCalendarRule("*-02~07/2 00:00:00 UTC")
	if err != nil {
		t.Fatalf("parse *-02~07/2 failed: %v", err)
	}
	feb27Start := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	feb27End := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	gotRev := revStep.occurrences(feb27Start, feb27End, nil)
	wantDays := []int{22, 24, 26, 28}
	if len(gotRev) != len(wantDays) {
		t.Fatalf("expected %v for *-02~07/2 in Feb 2027, got %v", wantDays, gotRev)
	}
	for i, wd := range wantDays {
		if gotRev[i].Day() != wd {
			t.Fatalf("expected day %d at index %d for *-02~07/2, got %v", wd, i, gotRev[i])
		}
	}
	// `*-02~07/1` in Feb 2027 -> last 7 days (Feb 22..28), NOT days 1..22.
	revStep1, _, err := parseSystemdCalendarRule("*-02~07/1 00:00:00 UTC")
	if err != nil {
		t.Fatalf("parse *-02~07/1 failed: %v", err)
	}
	gotRev1 := revStep1.occurrences(feb27Start, feb27End, nil)
	if len(gotRev1) != 7 || gotRev1[0].Day() != 22 || gotRev1[6].Day() != 28 {
		t.Fatalf("expected Feb 22..28 for *-02~07/1, got %v", gotRev1)
	}
	// `*-02~01..04/2` in Feb 2027 -> offsets 1, 3 -> Feb 26 and Feb 28 (verified against systemd 262).
	revRangeStep, _, err := parseSystemdCalendarRule("*-02~01..04/2 00:00:00 UTC")
	if err != nil {
		t.Fatalf("parse *-02~01..04/2 failed: %v", err)
	}
	gotRangeRev := revRangeStep.occurrences(feb27Start, feb27End, nil)
	if len(gotRangeRev) != 2 || gotRangeRev[0].Day() != 26 || gotRangeRev[1].Day() != 28 {
		t.Fatalf("expected Feb 26 & 28 for *-02~01..04/2, got %v", gotRangeRev)
	}

	// 4. Two-digit years, exact 1970..2199 bounds, and O(1) sparse year jumping beyond 10 years.
	y26, _, err := parseSystemdCalendarRule("26-01-01 00:00:00 UTC")
	if err != nil || !y26.matchesYear(2026) || y26.matchesYear(1926) {
		t.Fatalf("expected 26-01-01 -> 2026, err=%v", err)
	}
	y70, _, err := parseSystemdCalendarRule("70-01-01 00:00:00 UTC")
	if err != nil || !y70.matchesYear(1970) {
		t.Fatalf("expected 70-01-01 -> 1970, err=%v", err)
	}
	farFuture, _, err := parseSystemdCalendarRule("2050-01-01 00:00:00 UTC")
	if err != nil {
		t.Fatalf("parse 2050-01-01 failed: %v", err)
	}
	qStart := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	qEnd := time.Date(2051, 1, 1, 0, 0, 0, 0, time.UTC)
	farOccs := farFuture.occurrences(qStart, qEnd, nil)
	if len(farOccs) != 1 || farOccs[0].Year() != 2050 || !farFuture.hasOccurrenceIn(qStart, qEnd, nil) {
		t.Fatalf("expected sparse year jump to find 2050-01-01, got %v", farOccs)
	}

	// 5. Fractional seconds and fractional steps (microsecond exactness).
	fracSingle, _, err := parseSystemdCalendarRule("2026..2028/2-01-01 00:00:00.500 UTC")
	if err != nil {
		t.Fatalf("parse fractional single failed: %v", err)
	}
	yrOccs := fracSingle.occurrences(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), nil)
	if len(yrOccs) != 2 || yrOccs[0].Year() != 2026 || yrOccs[0].Nanosecond() != 500_000_000 || yrOccs[1].Year() != 2028 {
		t.Fatalf("expected 2026.500 and 2028.500, got %v", yrOccs)
	}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if fracSingle.hasOccurrenceIn(t0, t0.Add(250*time.Millisecond), nil) {
		t.Fatalf("expected [00.000, 00.250) NOT to match 00.500")
	}
	if !fracSingle.hasOccurrenceIn(t0.Add(250*time.Millisecond), t0.Add(750*time.Millisecond), nil) {
		t.Fatalf("expected [00.250, 00.750) to match 00.500")
	}

	// Verified against systemd 262: `00:00:23.5/3.2` -> 23.5, 26.7, 29.9, 33.1, ...
	fracStep, _, err := parseSystemdCalendarRule("2026-05-01 00:00:23.5/3.2 UTC")
	if err != nil {
		t.Fatalf("parse 23.5/3.2 failed: %v", err)
	}
	mStart := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	fOccs := fracStep.occurrences(mStart, mStart.Add(35*time.Second), nil)
	wantOffsets := []time.Duration{
		23500 * time.Millisecond,
		26700 * time.Millisecond,
		29900 * time.Millisecond,
		33100 * time.Millisecond,
	}
	if len(fOccs) != len(wantOffsets) {
		t.Fatalf("expected 4 occurrences for 23.5/3.2 in [0,35s), got %v", fOccs)
	}
	for i, d := range wantOffsets {
		if !fOccs[i].Equal(mStart.Add(d)) {
			t.Fatalf("mismatch at index %d: got %v want %v", i, fOccs[i], mStart.Add(d))
		}
	}

	// Verified against systemd 262: 7-digit fraction `.1234567` rounds half-up to `.123457`.
	fracRound, _, err := parseSystemdCalendarRule("2026-05-01 00:00:00.1234567 UTC")
	if err != nil {
		t.Fatalf("parse .1234567 failed: %v", err)
	}
	rOccs := fracRound.occurrences(mStart, mStart.Add(time.Second), nil)
	if len(rOccs) != 1 || rOccs[0].Nanosecond() != 123_457_000 {
		t.Fatalf("expected .1234567 to round half-up to 123457us, got %v", rOccs)
	}

	// 6. Unknown plausible TZ falls back to Local with warning; invalid trailing tokens fail.
	badTZ, tzWarn, err := parseSystemdCalendarRule("*-*-* 00:00:00 Mars/Olympus")
	if err != nil || !strings.Contains(tzWarn, "unknown timezone") || badTZ.loc != time.Local {
		t.Fatalf("expected invalid TZ fallback to Local with warning, got warn=%q loc=%v err=%v", tzWarn, badTZ.loc, err)
	}

	// 7. Reject malformed specs, non-systemd tilde placement, reversed DOW/DOM, oversized DoS inputs.
	manyYears := strings.Repeat("2026,", maxCalendarFieldParts+1) + "2027-01-01 00:00:00"
	hugeExpr := "*-*-* " + strings.Repeat("00,", 200) + "00:00:00"
	for _, bad := range []string{
		"",
		"not-a-calendar",
		"daily 12:00",
		"daily Mon",
		"*-*-~01 00:00:00",
		"*-02~07..01 00:00:00",
		"*-02~00 00:00:00",
		"*-*~29 00:00:00",
		"*-*~01/2 00:00:00",
		"Sun..Mon *-*-* 00:00:00",
		"Fri..Mon *-*-* 00:00:00",
		"1969-12-31 00:00:00",
		"2200-01-01 00:00:00",
		"*-*-* 25:00:00",
		"*-*-* 00:60:00",
		"*-*-* 00:00:00.abc",
		"*-*-* 00:00:.500",
		"*/2-01-01 00:00:00",
		"*-*/2-01 00:00:00",
		"*-*-*/2 00:00:00",
		"*-*-* */4:30:00",
		"*-*-* *:*/15:00",
		"*-*-* *:*:*/30",
		"*-*-* *:*:*/0.5",
		"*-*-* 00:00:00/999999999999999999999",
		"2028..2026-01-01 00:00:00",
		"*-*-* 00:00:00 UTC extra",
		manyYears,
		hugeExpr,
	} {
		if _, _, err := parseSystemdCalendarRule(bad); err == nil {
			t.Fatalf("expected parseSystemdCalendarRule(%q) to fail", bad)
		}
	}
}

func TestSystemdDSTEarlierFoldAndEquivalenceMatrix(t *testing.T) {
	// Explicit earlier-fold DST checks for 60m (Denver) and 30m (Lord Howe).
	if denver, err := time.LoadLocation("America/Denver"); err == nil {
		spec, _, err := parseSystemdCalendarRule("*-*-* 01:30:00 America/Denver")
		if err != nil {
			t.Fatalf("parse Denver spec failed: %v", err)
		}
		fStart := time.Date(2026, 11, 1, 0, 0, 0, 0, denver)
		fEnd := time.Date(2026, 11, 2, 0, 0, 0, 0, denver)
		occs := spec.occurrences(fStart, fEnd, nil)
		if len(occs) != 1 {
			t.Fatalf("expected 1 fall-back occurrence, got %v", occs)
		}
		if _, off := occs[0].Zone(); off != -6*3600 {
			t.Fatalf("expected earlier fold offset -21600 (MDT), got %d", off)
		}
		firstFold := time.Date(2026, 11, 1, 7, 0, 0, 0, time.UTC)
		secondFold := time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)
		afterFold := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
		if !spec.hasOccurrenceIn(firstFold, secondFold, nil) {
			t.Fatalf("expected hasOccurrenceIn true for earlier fold")
		}
		if spec.hasOccurrenceIn(secondFold, afterFold, nil) {
			t.Fatalf("expected hasOccurrenceIn false for later fold")
		}
	}

	if lh, err := time.LoadLocation("Australia/Lord_Howe"); err == nil {
		spec, _, err := parseSystemdCalendarRule("*-*-* 01:45:00 Australia/Lord_Howe")
		if err != nil {
			t.Fatalf("parse Lord Howe spec failed: %v", err)
		}
		occs := spec.occurrences(time.Date(2026, 4, 5, 0, 0, 0, 0, lh), time.Date(2026, 4, 6, 0, 0, 0, 0, lh), nil)
		if len(occs) != 1 {
			t.Fatalf("expected 1 Lord Howe fall-back occurrence, got %v", occs)
		}
		if _, off := occs[0].Zone(); off != 11*3600 {
			t.Fatalf("expected earlier Lord Howe offset +39600 (+11:00), got %d", off)
		}
	}

	// Zero-allocation check on hasOccurrenceIn fast path.
	everyMin, _, _ := parseSystemdCalendarRule("*-*-* *:*:00 UTC")
	d0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d1 := d0.Add(24 * time.Hour)
	if allocs := testing.AllocsPerRun(20, func() {
		if !everyMin.hasOccurrenceIn(d0, d1, nil) {
			t.Fatal("expected match")
		}
	}); allocs != 0 {
		t.Fatalf("expected systemd hasOccurrenceIn to perform 0 allocations, got %v", allocs)
	}

	// Permanent equivalence matrix: hasOccurrenceIn == (len(occurrences) > 0)
	// across DST transitions, real tilde reverse days, and fractional second steps.
	exprs := []string{
		"*-*-* 00:00:00",
		"*-*-* 01:30:00",
		"*-*-* 02:15:00",
		"*-*-* 02:30:00",
		"*-*-* 01:45:00",
		"Mon..Fri *-*-* 09:05/20:00",
		"Mon *-*~01..07 00:00:00",
		"*-02-29 00:00:00",
		"*-*-* *:00/15:00",
		"*-*-* 01:30:23.5/10.5",
	}
	zones := []string{"UTC", "America/Denver", "America/New_York", "Australia/Lord_Howe", "Pacific/Kiritimati"}
	anchors := [][3]int{
		{2026, 1, 15},
		{2026, 3, 8},
		{2026, 4, 5},
		{2026, 10, 4},
		{2026, 11, 1},
		{2026, 12, 31},
		{2028, 2, 29},
	}
	offsets := []time.Duration{0, 30 * time.Minute, time.Hour, 90 * time.Minute, 2 * time.Hour, 9*time.Hour + 5*time.Minute}
	spans := []time.Duration{0, time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 24 * time.Hour, 25 * time.Hour}

	for _, expr := range exprs {
		for _, z := range zones {
			loc, err := time.LoadLocation(z)
			if err != nil {
				continue
			}
			spec, _, err := parseSystemdCalendarRule(expr + " " + z)
			if err != nil {
				t.Fatalf("parse %q %s failed: %v", expr, z, err)
			}
			for _, a := range anchors {
				base := time.Date(a[0], time.Month(a[1]), a[2], 0, 0, 0, 0, loc)
				for _, off := range offsets {
					start := base.Add(off)
					for _, sp := range spans {
						end := start.Add(sp)
						want := len(spec.occurrences(start, end, nil)) > 0
						got := spec.hasOccurrenceIn(start, end, nil)
						if got != want {
							t.Fatalf("mismatch expr=%q zone=%s range=[%v,%v): has=%v want=%v", expr, z, start, end, got, want)
						}
					}
				}
			}
		}
	}
}

func TestSystemdProviderScopesGracefulSkipSecurityAndBatchShow(t *testing.T) {
	// 1. Auto mode on non-systemd distro (systemctl missing / not booted with systemd):
	// returns 0 jobs and NIL error (zero scary error banner on Alpine/Void/containers).
	autoMissing := NewSystemdProvider(SystemdScopeAuto, false)
	autoMissing.runCmd = func(ctx context.Context, args ...string) (string, string, error) {
		return "", "", exec.ErrNotFound
	}
	if res, err := autoMissing.ListJobs(nil); err != nil || len(res.Jobs) != 0 || len(res.Warnings) != 0 {
		t.Fatalf("expected silent skip in auto mode when systemctl missing, got items=%d warns=%v err=%v", len(res.Jobs), res.Warnings, err)
	}

	autoNoBoot := NewSystemdProvider(SystemdScopeAuto, false)
	autoNoBoot.runCmd = func(ctx context.Context, args ...string) (string, string, error) {
		return "", "System has not been booted with systemd as init system (PID 1). Can't operate.", errors.New("exit status 1")
	}
	if res, err := autoNoBoot.ListJobs(context.Background()); err != nil || len(res.Jobs) != 0 {
		t.Fatalf("expected silent skip when not booted with systemd, got items=%d err=%v", len(res.Jobs), err)
	}

	// 2. Narrowed unavailable classifier: D-Bus AccessDenied / PermissionDenied is NEVER silently skipped!
	autoAccessDenied := NewSystemdProvider(SystemdScopeAuto, false)
	autoAccessDenied.runCmd = func(ctx context.Context, args ...string) (string, string, error) {
		return "", "org.freedesktop.DBus.Error.AccessDenied: Rejected send message", errors.New("exit status 1")
	}
	if _, err := autoAccessDenied.ListJobs(context.Background()); err == nil || !strings.Contains(err.Error(), "accessdenied") {
		t.Fatalf("expected D-Bus AccessDenied to surface as real error even in auto mode, got %v", err)
	}

	// Partial real error in auto mode (user works, system fails with AccessDenied) MUST surface as warning.
	partialAutoErr := NewSystemdProvider(SystemdScopeAuto, false)
	partialAutoErr.runCmd = func(ctx context.Context, args ...string) (string, string, error) {
		if args[0] == "--user" {
			return "[]", "", nil
		}
		return "", "org.freedesktop.DBus.Error.AccessDenied: policy blocked", errors.New("exit status 1")
	}
	if res, err := partialAutoErr.ListJobs(context.Background()); err != nil || len(res.Warnings) == 0 {
		t.Fatalf("expected real system-scope error in auto mode to surface as warning, got warns=%v err=%v", res.Warnings, err)
	}

	// 3. Explicit mode surfaces clear error when systemctl missing.
	explicitMissing := NewSystemdProvider(SystemdScopeUser, true)
	explicitMissing.runCmd = autoMissing.runCmd
	if _, err := explicitMissing.ListJobs(context.Background()); err == nil || !strings.Contains(err.Error(), "systemctl command not found") {
		t.Fatalf("expected explicit mode to surface missing systemctl error, got %v", err)
	}

	// 4. Full user + system scope load covering:
	//    - colliding unit name in user & system scopes (`systemd-tmpfiles-clean.timer`) -> distinct IDs
	//    - calendar timer (multiple OnCalendar lines)
	//    - combined OnCalendar + OnBootSec monotonic timer (includes monotonic next elapse!)
	//    - inactive calendar timer (`next: null`) -> Settings-only, ZERO occurrences!
	//    - truncated >32 OnCalendar entries -> explicit warning
	//    - 255-byte unit name -> systemdJobID stays <= maxJobKeyBytes (256)
	//    - hostile unit names (`--evil-flag`, slash) rejected before reaching `systemctl show`
	//    - unparseable OnCalendar falls back to `next` with warning
	nextTS := time.Date(2026, 12, 1, 14, 30, 0, 0, time.UTC)
	nextMicros := nextTS.UnixMicro()
	monoExtraTS := time.Date(2026, 12, 2, 15, 45, 0, 0, time.UTC)
	longUnit := strings.Repeat("a", 249) + ".timer" // 255 bytes ("system:" + 255 = 262 > 256!)

	var showArgsSeen [][]string
	p := NewSystemdProvider(SystemdScopeAuto, false)
	p.runCmd = func(ctx context.Context, args ...string) (string, string, error) {
		if len(args) >= 2 && args[1] == "list-timers" {
			if args[0] == "--user" {
				return fmt.Sprintf(`[
					{"next":%d,"unit":"backup.timer","activates":"backup.service"},
					{"next":%d,"unit":"systemd-tmpfiles-clean.timer","activates":"systemd-tmpfiles-clean.service"},
					{"next":null,"unit":"stopped-cal.timer","activates":"stopped-cal.service"},
					{"next":%d,"unit":"combo.timer","activates":"combo.service"},
					{"next":%d,"unit":"--flag-injection.timer","activates":"evil.service"},
					{"next":%d,"unit":"bad/path.timer","activates":"evil.service"}
				]`, nextMicros, nextMicros, monoExtraTS.UnixMicro(), nextMicros, nextMicros), "", nil
			}
			return fmt.Sprintf(`[
				{"next":%d,"unit":"systemd-tmpfiles-clean.timer","activates":"systemd-tmpfiles-clean.service"},
				{"next":%d,"unit":"weird-spec.timer","activates":"weird-spec.service"},
				{"next":%d,"unit":"many-cal.timer","activates":"many-cal.service"},
				{"next":%d,"unit":%q,"activates":"long.service"}
			]`, nextMicros, nextMicros, nextMicros, nextMicros, longUnit), "", nil
		}
		if len(args) >= 2 && args[1] == "show" {
			showArgsSeen = append(showArgsSeen, append([]string(nil), args...))
			if args[0] == "--user" {
				return strings.Join([]string{
					"Id=backup.timer",
					"Description=User Backup",
					"ActiveState=active",
					"TimersCalendar={ OnCalendar=Mon..Fri *-*-* 09:00:00 UTC ; next_elapse=Mon }",
					"TimersCalendar={ OnCalendar=Sat *-*-* 12:00:00 UTC ; next_elapse=Sat }",
					"",
					"Id=systemd-tmpfiles-clean.timer",
					"ActiveState=active",
					"TimersMonotonic={ OnUnitActiveUSec=1d ; next_elapse=1d }",
					"",
					"Id=stopped-cal.timer",
					"ActiveState=inactive",
					"TimersCalendar={ OnCalendar=*-*-* 08:00:00 UTC ; next_elapse=n/a }",
					"",
					"Id=combo.timer",
					"ActiveState=active",
					"TimersCalendar={ OnCalendar=*-*-* 04:00:00 UTC ; next_elapse=04:00 }",
					"TimersMonotonic={ OnBootUSec=15min ; next_elapse=15min }",
				}, "\n"), "", nil
			}
			var manyLines []string
			manyLines = append(manyLines, "Id=many-cal.timer", "ActiveState=active")
			for i := 0; i < maxCalendarExprsPerTimer+3; i++ {
				manyLines = append(manyLines, fmt.Sprintf("TimersCalendar={ OnCalendar=*-*-* 00:%02d:00 UTC ; next_elapse=00:00 }", i%60))
			}
			return strings.Join([]string{
				"Id=systemd-tmpfiles-clean.timer",
				"ActiveState=active",
				"TimersCalendar={ OnCalendar=*-*-* 03:00:00 UTC ; next_elapse=03:00 }",
				"",
				"Id=weird-spec.timer",
				"ActiveState=active",
				"TimersCalendar={ OnCalendar=not-valid-syntax ; next_elapse=n/a }",
				"",
				strings.Join(manyLines, "\n"),
				"",
				"Id=" + longUnit,
				"ActiveState=active",
				"TimersCalendar={ OnCalendar=daily UTC ; next_elapse=00:00 }",
			}, "\n"), "", nil
		}
		return "", "", fmt.Errorf("unexpected args: %v", args)
	}

	res := LoadProviders(context.Background(), []JobProvider{p})
	if len(res.Statuses) != 1 || res.Statuses[0].Err != nil {
		t.Fatalf("expected clean systemd load, got statuses=%+v", res.Statuses)
	}
	if len(res.Jobs) != 8 {
		t.Fatalf("expected 8 valid timers across user+system (2 hostile rejected), got %d", len(res.Jobs))
	}

	hasTruncWarn := false
	for _, w := range res.Statuses[0].Warnings {
		if strings.Contains(w, "truncated 3 additional OnCalendar") {
			hasTruncWarn = true
		}
	}
	if !hasTruncWarn {
		t.Fatalf("expected explicit truncation warning for >32 OnCalendar entries, got %v", res.Statuses[0].Warnings)
	}

	// Verify NO hostile unit name reached `systemctl show` and `--` separator was always passed.
	for _, argv := range showArgsSeen {
		hasSep := false
		for _, a := range argv {
			if a == "--" {
				hasSep = true
			}
			if strings.Contains(a, "flag-injection") || strings.Contains(a, "bad/path") {
				t.Fatalf("hostile unit name leaked to systemctl show args: %v", argv)
			}
		}
		if !hasSep {
			t.Fatalf("expected '--' separator before unit names in systemctl show: %v", argv)
		}
	}

	byID := make(map[string]JobSpec)
	for _, j := range res.Jobs {
		if j.Source != "systemd" {
			t.Fatalf("expected source systemd, got %q", j.Source)
		}
		if !validateJobKeyComponent(j.ID) {
			t.Fatalf("job ID %q (len=%d) failed config.go validateJobKeyComponent", j.ID, len(j.ID))
		}
		byID[j.ID] = j
	}
	if _, ok := byID["user:systemd-tmpfiles-clean.timer"]; !ok {
		t.Fatalf("missing user:systemd-tmpfiles-clean.timer")
	}
	if _, ok := byID["system:systemd-tmpfiles-clean.timer"]; !ok {
		t.Fatalf("missing system:systemd-tmpfiles-clean.timer")
	}

	// Multi-OnCalendar backup.timer fires Mon..Fri 09:00 UTC AND Sat 12:00 UTC.
	bJob := byID["user:backup.timer"]
	satStart := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if !bJob.HasOccurrenceInRange(satStart, satStart.Add(time.Hour)) {
		t.Fatalf("expected backup.timer secondary OnCalendar (Sat 12:00 UTC) to match")
	}

	// Combined OnCalendar + OnBootSec timer matches BOTH calendar 04:00 UTC AND monotonic next elapse 15:45 UTC.
	cJob := byID["user:combo.timer"]
	calWin := time.Date(2026, 12, 2, 4, 0, 0, 0, time.UTC)
	if !cJob.HasOccurrenceInRange(calWin, calWin.Add(time.Minute)) {
		t.Fatalf("expected combo.timer calendar occurrence at 04:00 UTC")
	}
	if !cJob.HasOccurrenceInRange(monoExtraTS, monoExtraTS.Add(time.Minute)) {
		t.Fatalf("expected combo.timer monotonic next elapse at 15:45 UTC")
	}
	comboDayOccs := cJob.OccurrencesInRange(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC))
	if len(comboDayOccs) != 2 || !comboDayOccs[0].Equal(calWin) || !comboDayOccs[1].Equal(monoExtraTS) {
		t.Fatalf("expected combo.timer to yield both calendar and monotonic occurrences in order, got %v", comboDayOccs)
	}

	// Inactive calendar timer (`next: null`) MUST have zero occurrences and `(inactive)` label!
	inactCal := byID["user:stopped-cal.timer"]
	if !strings.Contains(inactCal.ScheduleLabel, "(inactive)") {
		t.Fatalf("expected stopped-cal.timer label to indicate inactive, got %q", inactCal.ScheduleLabel)
	}
	if inactCal.HasOccurrenceInRange(nextTS.Add(-48*time.Hour), nextTS.Add(48*time.Hour)) || len(inactCal.OccurrencesInRange(nextTS.Add(-48*time.Hour), nextTS.Add(48*time.Hour))) != 0 {
		t.Fatalf("expected inactive calendar timer to produce 0 occurrences")
	}

	// Monotonic timer projects its exact `next` timestamp.
	mJob := byID["user:systemd-tmpfiles-clean.timer"]
	if !mJob.HasOccurrenceInRange(nextTS, nextTS.Add(time.Minute)) || mJob.HasOccurrenceInRange(nextTS.Add(time.Hour), nextTS.Add(2*time.Hour)) {
		t.Fatalf("expected monotonic timer to match only its exact next timestamp")
	}

	// Unparseable calendar spec falls back to `next` timestamp.
	wJob := byID["system:weird-spec.timer"]
	if !wJob.HasOccurrenceInRange(nextTS, nextTS.Add(time.Minute)) {
		t.Fatalf("expected unparseable calendar timer to fall back to next timestamp")
	}

	// 5. Pre-v245 old-systemd fallback when `list-timers --output=json` is unsupported.
	legacyP := NewSystemdProvider(SystemdScopeSystem, false)
	legacyP.runCmd = func(ctx context.Context, args ...string) (string, string, error) {
		if len(args) >= 2 && args[1] == "list-timers" {
			return "", "systemctl: unrecognized option '--output=json'", errors.New("exit status 1")
		}
		if len(args) >= 2 && args[1] == "list-units" {
			return "logrotate.timer loaded active waiting Daily rotation\ndisabled.timer loaded inactive dead Disabled timer\n", "", nil
		}
		if len(args) >= 2 && args[1] == "show" {
			return strings.Join([]string{
				"Id=logrotate.timer",
				"ActiveState=active",
				"TimersCalendar={ OnCalendar=daily UTC ; next_elapse=n/a }",
				"",
				"Id=disabled.timer",
				"ActiveState=inactive",
				"NextElapseUSecRealtime=Tue 2026-12-01 05:00:00 UTC",
				"TimersCalendar={ OnCalendar=daily UTC ; next_elapse=n/a }",
			}, "\n"), "", nil
		}
		return "", "", fmt.Errorf("unexpected legacy args: %v", args)
	}
	legRes, legErr := legacyP.ListJobs(context.Background())
	legItems, legWarns := legRes.Jobs, legRes.Warnings
	if legErr != nil || len(legWarns) != 0 || len(legItems) != 2 {
		t.Fatalf("expected clean legacy fallback load of 2 timers, got items=%d warns=%v err=%v", len(legItems), legWarns, legErr)
	}
	dStart := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if !legItems[0].HasOccurrenceInRange(dStart, dStart.Add(24*time.Hour)) {
		t.Fatalf("expected active legacy timer logrotate.timer to produce occurrences")
	}
	if legItems[1].HasOccurrenceInRange(dStart, dStart.Add(24*time.Hour)) {
		t.Fatalf("expected inactive legacy timer disabled.timer to produce 0 occurrences")
	}

	// 6. Memory-bounded streaming merge across 32 high-frequency specs stops strictly at maxOccurrencesPerQuery.
	specEverySec, _, err := parseSystemdCalendarRule("*-*-* *:*:* UTC")
	if err != nil {
		t.Fatalf("parse *:*:* failed: %v", err)
	}
	specs32 := make([]calendarRule, maxCalendarExprsPerTimer)
	for i := range specs32 {
		specs32[i] = specEverySec
	}
	merged := mergeRuleOccurrences(specs32, nil, dStart, dStart.Add(48*time.Hour), nil)
	if len(merged) != maxOccurrencesPerQuery {
		t.Fatalf("expected merged occurrences capped at %d, got %d", maxOccurrencesPerQuery, len(merged))
	}
	for i := 1; i < len(merged); i++ {
		if !merged[i-1].Before(merged[i]) {
			t.Fatalf("expected strictly increasing deduplicated merged timestamps at %d", i)
		}
	}

	// 7. CLI BuildProviders scope matrix.
	if _, err := BuildProviders("", "bogus"); err == nil {
		t.Fatalf("expected invalid --systemd scope to fail")
	}
	if ps, err := BuildProviders("", ""); err != nil || len(ps) != 2 {
		t.Fatalf("expected default run to include cron + systemd auto, got len=%d err=%v", len(ps), err)
	}
	if ps, err := BuildProviders("/tmp/app.cron", ""); err != nil || len(ps) != 1 {
		t.Fatalf("expected --crontab alone to focus on cron only, got len=%d err=%v", len(ps), err)
	}
	if ps, err := BuildProviders("/tmp/app.cron", "user"); err != nil || len(ps) != 2 {
		t.Fatalf("expected --crontab + explicit --systemd=user to include both, got len=%d err=%v", len(ps), err)
	}
	if ps, err := BuildProviders("", "off"); err != nil || len(ps) != 1 {
		t.Fatalf("expected --systemd=off to disable systemd, got len=%d err=%v", len(ps), err)
	}
}

func TestSystemdPartialScopeReloadArmedLabelAndStrictUnitNames(t *testing.T) {
	// 1. Strict systemd.unit(5) unit-name charset validation.
	for _, valid := range []string{
		"logrotate.timer",
		"backup@daily.timer",
		`mnt-data\x2d1.timer`,
		"a_b:c-1.timer",
		strings.Repeat("a", 249) + ".timer", // 255 bytes
	} {
		if !isValidSystemdUnitName(valid) {
			t.Fatalf("expected valid unit name %q", valid)
		}
	}
	for _, invalid := range []string{
		"",
		".",
		"..",
		"-leading.timer",
		"bad/slash.timer",
		"has space.timer",
		"semi;colon.timer",
		"quote\"unit.timer",
		"unicode-é.timer",
		strings.Repeat("a", 256), // > 255
	} {
		if isValidSystemdUnitName(invalid) {
			t.Fatalf("expected invalid unit name %q to be rejected", invalid)
		}
	}

	// 2. Armed-but-never-run monotonic timer (`ActiveState=active`, `next: null`)
	// gets "no next run yet" label (not "inactive") and zero occurrences.
	armedItem, _ := buildSystemdJobSpec(
		"system",
		systemdListTimerEntry{Unit: "armed-mono.timer", Next: nil},
		systemdUnitProps{
			ID:              "armed-mono.timer",
			ActiveState:     "active",
			TimersMonotonic: []string{"UnitActive 1h"},
		},
		false,
	)
	if !strings.Contains(armedItem.ScheduleLabel, "no next run yet") {
		t.Fatalf("expected armed monotonic timer label 'no next run yet', got %q", armedItem.ScheduleLabel)
	}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if armedItem.HasOccurrenceInRange(now, now.Add(24*time.Hour)) {
		t.Fatalf("expected armed monotonic timer with next:null to have 0 occurrences")
	}

	// 3. Partial scope reload & total transient outage after initial success preserve last-known jobs.
	phase := 1
	nextMicros := now.Add(2 * time.Hour).UnixMicro()
	p := NewSystemdProvider(SystemdScopeAuto, false)
	p.runCmd = func(ctx context.Context, args ...string) (string, string, error) {
		scope := args[0]
		verb := args[1]
		switch phase {
		case 1:
			if verb == "list-timers" {
				if scope == "--user" {
					return fmt.Sprintf(`[{"next":%d,"unit":"user-a.timer"}]`, nextMicros), "", nil
				}
				return fmt.Sprintf(`[{"next":%d,"unit":"sys-a.timer"}]`, nextMicros), "", nil
			}
			if scope == "--user" {
				return "Id=user-a.timer\nActiveState=active\nTimersCalendar={ OnCalendar=daily UTC ; next_elapse=00:00 }\n", "", nil
			}
			return "Id=sys-a.timer\nActiveState=active\nTimersCalendar={ OnCalendar=daily UTC ; next_elapse=00:00 }\n", "", nil
		case 2:
			// User scope updates cleanly; system scope transiently fails.
			if scope == "--system" {
				return "", "Failed to connect to system scope bus: transport endpoint is not connected", errors.New("exit status 1")
			}
			if verb == "list-timers" {
				return fmt.Sprintf(`[{"next":%d,"unit":"user-b.timer"}]`, nextMicros), "", nil
			}
			return "Id=user-b.timer\nActiveState=active\nTimersCalendar={ OnCalendar=daily UTC ; next_elapse=00:00 }\n", "", nil
		default:
			// Both scopes transiently unavailable after previously succeeding.
			return "", "Failed to connect to bus: no medium found", errors.New("exit status 1")
		}
	}

	// Phase 1: healthy user + system load.
	res1, err1 := p.ListJobs(context.Background())
	items1, warns1 := res1.Jobs, res1.Warnings
	if err1 != nil || len(warns1) != 0 || len(items1) != 2 {
		t.Fatalf("phase 1 failed: items=%d warns=%v err=%v", len(items1), warns1, err1)
	}

	// Phase 2: user updates to user-b.timer, system fails -> must preserve sys-a.timer + emit warning!
	phase = 2
	res2, err2 := p.ListJobs(context.Background())
	items2, warns2 := res2.Jobs, res2.Warnings
	if err2 != nil {
		t.Fatalf("phase 2 unexpected error: %v", err2)
	}
	if len(items2) != 2 {
		t.Fatalf("expected 2 timers (fresh user-b + preserved sys-a), got %d (%+v)", len(items2), items2)
	}
	foundUserB, foundSysA := false, false
	for _, it := range items2 {
		if it.ID == "user:user-b.timer" {
			foundUserB = true
		}
		if it.ID == "system:sys-a.timer" {
			foundSysA = true
		}
	}
	if !foundUserB || !foundSysA {
		t.Fatalf("expected user-b and preserved sys-a, got %+v", items2)
	}
	if len(warns2) == 0 || !strings.Contains(warns2[0], "showing last known timers") {
		t.Fatalf("expected reload warning for failed system scope, got %v", warns2)
	}

	// Phase 3: both scopes transiently unavailable after prior success -> must return err so mergeReloadJobs retains jobs.
	phase = 3
	_, err3 := p.ListJobs(context.Background())
	if err3 == nil {
		t.Fatalf("expected non-nil error when previously working auto systemd becomes transiently unavailable")
	}
}

func TestAuditR2_K2_SystemdInlineWarningCapAndCtxCancel(t *testing.T) {
	// (a) 200 invalid unit names MUST cap warnings inline with suppressed-count summary.
	var entries []string
	for i := 0; i < 200; i++ {
		entries = append(entries, fmt.Sprintf(`{"unit":"-bad-%d.timer"}`, i))
	}
	raw := "[" + strings.Join(entries, ",") + "]"
	_, _, warns, skipped, err := decodeSystemdListTimersJSON(context.Background(), []byte(raw), "user", 500)
	if err != nil {
		t.Fatalf("unexpected decode error: %v", err)
	}
	if skipped != 200 {
		t.Fatalf("expected 200 skipped invalid units, got %d", skipped)
	}
	if len(warns) > maxSystemdWarningsInline+1 {
		t.Fatalf("K2: systemd warnings unbounded: got %d (limit %d+1)", len(warns), maxSystemdWarningsInline)
	}
	if !strings.Contains(strings.Join(warns, "\n"), "suppressed") {
		t.Fatalf("K2: expected suppressed warning count summary, got %v", warns)
	}

	// (b) Streaming JSON decode stops at budget without decoding malformed trailing items.
	truncatedJSON := `[{"unit":"a.timer"},{"unit":"b.timer"},{INVALID_JSON`
	valid, _, _, _, err := decodeSystemdListTimersJSON(context.Background(), []byte(truncatedJSON), "user", 2)
	if err != nil || len(valid) != 2 {
		t.Fatalf("K2: expected systemd JSON decode to stop at budget=2 before invalid trailing entry, got len=%d err=%v", len(valid), err)
	}

	// (c) Already-canceled context aborts both JSON and legacy decoders immediately.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, _, err := decodeSystemdListTimersJSON(cctx, []byte(raw), "user", 500); !errors.Is(err, context.Canceled) {
		t.Fatalf("K2: expected context.Canceled from decodeSystemdListTimersJSON, got: %v", err)
	}
	if _, _, _, _, err := parseLegacyTimerUnitList(cctx, "a.timer loaded active waiting\n", "user", 500); !errors.Is(err, context.Canceled) {
		t.Fatalf("K2: expected context.Canceled from parseLegacyTimerUnitList, got: %v", err)
	}
}
