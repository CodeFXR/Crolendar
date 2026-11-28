package main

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
	// 1. Shorthands and canonical expressions.
	daily, warn, err := parseSystemdCalendar("daily")
	if err != nil || warn != "" {
		t.Fatalf("expected daily valid, got warn=%q err=%v", warn, err)
	}
	day := time.Date(2026, 5, 10, 0, 0, 0, 0, time.UTC)
	daily.loc = time.UTC
	occs := daily.occurrences(day, day.Add(48*time.Hour))
	if len(occs) != 2 || !occs[0].Equal(day) || !occs[1].Equal(day.Add(24*time.Hour)) {
		t.Fatalf("unexpected daily occurrences: %v", occs)
	}

	// 2. Systemd DOW + DOM is strictly AND (unlike Vixie cron's OR).
	// Feb 2026: 13th is a Friday; Mon *-*-13 must have 0 matches in Feb 2026, Fri *-*-13 has 1.
	mon13, _, err := parseSystemdCalendar("Mon *-*-13 00:00:00 UTC")
	if err != nil {
		t.Fatalf("parse Mon *-*-13 failed: %v", err)
	}
	fri13, _, err := parseSystemdCalendar("Fri *-*-13 00:00:00 UTC")
	if err != nil {
		t.Fatalf("parse Fri *-*-13 failed: %v", err)
	}
	febStart := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	febEnd := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	if got := mon13.occurrences(febStart, febEnd); len(got) != 0 {
		t.Fatalf("expected 0 occurrences for Mon *-*-13 in Feb 2026 (AND semantics), got %v", got)
	}
	if got := fri13.occurrences(febStart, febEnd); len(got) != 1 || got[0].Day() != 13 {
		t.Fatalf("expected 1 occurrence on Fri Feb 13 2026, got %v", got)
	}

	// 3. Tilde reverse day-of-month (~01 = last day of month; Mon *-*-~07..~01 = last Monday).
	lastDay, _, err := parseSystemdCalendar("*-*-~01 23:30:00 UTC")
	if err != nil {
		t.Fatalf("parse *-*-~01 failed: %v", err)
	}
	// Feb 2028 is a leap year (29 days); Feb 2026 has 28 days.
	if got := lastDay.occurrences(time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)); len(got) != 1 || got[0].Day() != 28 {
		t.Fatalf("expected Feb 28 2026 for *-*-~01, got %v", got)
	}
	if got := lastDay.occurrences(time.Date(2028, 2, 1, 0, 0, 0, 0, time.UTC), time.Date(2028, 3, 1, 0, 0, 0, 0, time.UTC)); len(got) != 1 || got[0].Day() != 29 {
		t.Fatalf("expected Feb 29 2028 for *-*-~01, got %v", got)
	}
	lastMon, _, err := parseSystemdCalendar("Mon *-*-~07..~01 09:00:00 UTC")
	if err != nil {
		t.Fatalf("parse last Monday failed: %v", err)
	}
	// Last Monday of Nov 2026 is Nov 30.
	if got := lastMon.occurrences(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)); len(got) != 1 || got[0].Day() != 30 {
		t.Fatalf("expected Nov 30 2026 as last Monday, got %v", got)
	}

	// 4. Explicit year range + step, DOW wrap (Fri..Mon), fractional seconds, and timezone warning.
	yrSpec, _, err := parseSystemdCalendar("2026..2028/2-01-01 00:00:00.500 UTC")
	if err != nil {
		t.Fatalf("parse year range failed: %v", err)
	}
	yrOccs := yrSpec.occurrences(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	if len(yrOccs) != 2 || yrOccs[0].Year() != 2026 || yrOccs[1].Year() != 2028 {
		t.Fatalf("expected 2026 and 2028 only, got %v", yrOccs)
	}

	wrapDOW, _, err := parseSystemdCalendar("Fri..Mon *-*-* 08:00:00 UTC")
	if err != nil {
		t.Fatalf("parse Fri..Mon failed: %v", err)
	}
	// Week starting Sun 2026-11-29..Sat 2026-12-05: Sun, Mon, Fri, Sat = 4 days.
	if got := wrapDOW.occurrences(time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)); len(got) != 4 {
		t.Fatalf("expected 4 days for Fri..Mon in a week, got %d (%v)", len(got), got)
	}

	badTZ, tzWarn, err := parseSystemdCalendar("*-*-* 00:00:00 Mars/Olympus")
	if err != nil || !strings.Contains(tzWarn, "unknown timezone") || badTZ.loc != time.Local {
		t.Fatalf("expected invalid TZ fallback to Local with warning, got warn=%q loc=%v err=%v", tzWarn, badTZ.loc, err)
	}

	// 5. Reject impossible/malformed specs and step overflow cleanly.
	for _, bad := range []string{
		"",
		"not-a-calendar",
		"*-*-* 25:00:00",
		"*-*-* 00:60:00",
		"*-*-* 00:00:00/999999999999999999999",
		"2028..2026-01-01 00:00:00",
		"*-*-~00 00:00:00",
		"*-*-* 00:00:00 UTC extra",
	} {
		if _, _, err := parseSystemdCalendar(bad); err == nil {
			t.Fatalf("expected parseSystemdCalendar(%q) to fail", bad)
		}
	}
}

func TestSystemdDSTEarlierFoldAndEquivalenceMatrix(t *testing.T) {
	// Explicit earlier-fold DST checks for 60m (Denver) and 30m (Lord Howe).
	if denver, err := time.LoadLocation("America/Denver"); err == nil {
		spec, _, err := parseSystemdCalendar("*-*-* 01:30:00 America/Denver")
		if err != nil {
			t.Fatalf("parse Denver spec failed: %v", err)
		}
		fStart := time.Date(2026, 11, 1, 0, 0, 0, 0, denver)
		fEnd := time.Date(2026, 11, 2, 0, 0, 0, 0, denver)
		occs := spec.occurrences(fStart, fEnd)
		if len(occs) != 1 {
			t.Fatalf("expected 1 fall-back occurrence, got %v", occs)
		}
		if _, off := occs[0].Zone(); off != -6*3600 {
			t.Fatalf("expected earlier fold offset -21600 (MDT), got %d", off)
		}
		firstFold := time.Date(2026, 11, 1, 7, 0, 0, 0, time.UTC)
		secondFold := time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)
		afterFold := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
		if !spec.hasOccurrenceIn(firstFold, secondFold) {
			t.Fatalf("expected hasOccurrenceIn true for earlier fold")
		}
		if spec.hasOccurrenceIn(secondFold, afterFold) {
			t.Fatalf("expected hasOccurrenceIn false for later fold")
		}
	}

	if lh, err := time.LoadLocation("Australia/Lord_Howe"); err == nil {
		spec, _, err := parseSystemdCalendar("*-*-* 01:45:00 Australia/Lord_Howe")
		if err != nil {
			t.Fatalf("parse Lord Howe spec failed: %v", err)
		}
		occs := spec.occurrences(time.Date(2026, 4, 5, 0, 0, 0, 0, lh), time.Date(2026, 4, 6, 0, 0, 0, 0, lh))
		if len(occs) != 1 {
			t.Fatalf("expected 1 Lord Howe fall-back occurrence, got %v", occs)
		}
		if _, off := occs[0].Zone(); off != 11*3600 {
			t.Fatalf("expected earlier Lord Howe offset +39600 (+11:00), got %d", off)
		}
	}

	// Zero-allocation check on hasOccurrenceIn fast path.
	everyMin, _, _ := parseSystemdCalendar("*-*-* *:*:00 UTC")
	d0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d1 := d0.Add(24 * time.Hour)
	if allocs := testing.AllocsPerRun(20, func() {
		if !everyMin.hasOccurrenceIn(d0, d1) {
			t.Fatal("expected match")
		}
	}); allocs != 0 {
		t.Fatalf("expected systemd hasOccurrenceIn to perform 0 allocations, got %v", allocs)
	}

	// Permanent equivalence matrix (Muse Q-2 pattern): hasOccurrenceIn == (len(occurrences) > 0).
	exprs := []string{
		"*-*-* 00:00:00",
		"*-*-* 01:30:00",
		"*-*-* 02:15:00",
		"*-*-* 02:30:00",
		"*-*-* 01:45:00",
		"Mon..Fri *-*-* 09:05/20:00",
		"Mon *-*-~07..~01 00:00:00",
		"*-02-29 00:00:00",
		"*-*-* *:00/15:00",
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
			spec, _, err := parseSystemdCalendar(expr + " " + z)
			if err != nil {
				t.Fatalf("parse %q %s failed: %v", expr, z, err)
			}
			for _, a := range anchors {
				base := time.Date(a[0], time.Month(a[1]), a[2], 0, 0, 0, 0, loc)
				for _, off := range offsets {
					start := base.Add(off)
					for _, sp := range spans {
						end := start.Add(sp)
						want := len(spec.occurrences(start, end)) > 0
						got := spec.hasOccurrenceIn(start, end)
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
	if items, warns, err := autoMissing.LoadWithWarnings(nil); err != nil || len(items) != 0 || len(warns) != 0 {
		t.Fatalf("expected silent skip in auto mode when systemctl missing, got items=%d warns=%v err=%v", len(items), warns, err)
	}

	autoNoBoot := NewSystemdProvider(SystemdScopeAuto, false)
	autoNoBoot.runCmd = func(ctx context.Context, args ...string) (string, string, error) {
		return "", "System has not been booted with systemd as init system (PID 1). Can't operate.", errors.New("exit status 1")
	}
	if items, _, err := autoNoBoot.LoadWithWarnings(context.Background()); err != nil || len(items) != 0 {
		t.Fatalf("expected silent skip when not booted with systemd, got items=%d err=%v", len(items), err)
	}

	// 2. Explicit mode surfaces clear error when systemctl missing.
	explicitMissing := NewSystemdProvider(SystemdScopeUser, true)
	explicitMissing.runCmd = autoMissing.runCmd
	if _, _, err := explicitMissing.LoadWithWarnings(context.Background()); err == nil || !strings.Contains(err.Error(), "systemctl command not found") {
		t.Fatalf("expected explicit mode to surface missing systemctl error, got %v", err)
	}

	// 3. Full user + system scope load with:
	//    - colliding unit name in user & system scopes (`systemd-tmpfiles-clean.timer`) -> distinct IDs!
	//    - calendar timer (multiple OnCalendar lines)
	//    - monotonic timer with `next` microsecond timestamp
	//    - inactive timer with `next: null` (Settings-only)
	//    - hostile unit name (`--evil-flag`, ANSI/slash) rejected before reaching `systemctl show`
	//    - unparseable OnCalendar falls back to `next` with warning
	nextTS := time.Date(2026, 12, 1, 14, 30, 0, 0, time.UTC)
	nextMicros := nextTS.UnixMicro()

	var showArgsSeen [][]string
	p := NewSystemdProvider(SystemdScopeAuto, false)
	p.runCmd = func(ctx context.Context, args ...string) (string, string, error) {
		if len(args) >= 2 && args[1] == "list-timers" {
			if args[0] == "--user" {
				return fmt.Sprintf(`[
					{"next":%d,"unit":"backup.timer","activates":"backup.service"},
					{"next":%d,"unit":"systemd-tmpfiles-clean.timer","activates":"systemd-tmpfiles-clean.service"},
					{"next":null,"unit":"boot-once.timer","activates":"boot-once.service"},
					{"next":%d,"unit":"--flag-injection.timer","activates":"evil.service"},
					{"next":%d,"unit":"bad/path.timer","activates":"evil.service"}
				]`, nextMicros, nextMicros, nextMicros, nextMicros), "", nil
			}
			return fmt.Sprintf(`[
				{"next":%d,"unit":"systemd-tmpfiles-clean.timer","activates":"systemd-tmpfiles-clean.service"},
				{"next":%d,"unit":"weird-spec.timer","activates":"weird-spec.service"}
			]`, nextMicros, nextMicros), "", nil
		}
		if len(args) >= 2 && args[1] == "show" {
			showArgsSeen = append(showArgsSeen, append([]string(nil), args...))
			if args[0] == "--user" {
				return strings.Join([]string{
					"Id=backup.timer",
					"Description=User Backup",
					"TimersCalendar={ OnCalendar=Mon..Fri *-*-* 09:00:00 UTC ; next_elapse=Mon }",
					"TimersCalendar={ OnCalendar=Sat *-*-* 12:00:00 UTC ; next_elapse=Sat }",
					"",
					"Id=systemd-tmpfiles-clean.timer",
					"TimersMonotonic={ OnUnitActiveUSec=1d ; next_elapse=1d }",
					"",
					"Id=boot-once.timer",
					"TimersMonotonic={ OnBootUSec=1min ; next_elapse=n/a }",
				}, "\n"), "", nil
			}
			return strings.Join([]string{
				"Id=systemd-tmpfiles-clean.timer",
				"TimersCalendar={ OnCalendar=*-*-* 03:00:00 UTC ; next_elapse=03:00 }",
				"",
				"Id=weird-spec.timer",
				"TimersCalendar={ OnCalendar=not-valid-syntax ; next_elapse=n/a }",
			}, "\n"), "", nil
		}
		return "", "", fmt.Errorf("unexpected args: %v", args)
	}

	res := LoadProviders(context.Background(), []JobProvider{p})
	if len(res.Statuses) != 1 || res.Statuses[0].Err != nil {
		t.Fatalf("expected clean systemd load, got statuses=%+v", res.Statuses)
	}
	if len(res.Jobs) != 5 {
		t.Fatalf("expected 5 valid timers across user+system (2 hostile rejected), got %d (%+v)", len(res.Jobs), res.Jobs)
	}
	if len(res.Statuses[0].Warnings) < 3 {
		t.Fatalf("expected warnings for 2 invalid unit names + 1 unparseable OnCalendar, got %v", res.Statuses[0].Warnings)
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

	byID := make(map[string]JobItem)
	for _, j := range res.Jobs {
		if j.Source != "systemd" {
			t.Fatalf("expected source systemd, got %q", j.Source)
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
	// Inactive timer has no occurrences.
	inact := byID["user:boot-once.timer"]
	if inact.HasOccurrenceInRange(nextTS.Add(-24*time.Hour), nextTS.Add(24*time.Hour)) {
		t.Fatalf("expected inactive timer to have zero occurrences")
	}

	// 4. CLI buildProviders scope matrix.
	if _, err := buildProviders("", "bogus"); err == nil {
		t.Fatalf("expected invalid --systemd scope to fail")
	}
	if ps, err := buildProviders("", ""); err != nil || len(ps) != 2 {
		t.Fatalf("expected default run to include cron + systemd auto, got len=%d err=%v", len(ps), err)
	}
	if ps, err := buildProviders("/tmp/app.cron", ""); err != nil || len(ps) != 1 {
		t.Fatalf("expected --crontab alone to focus on cron only, got len=%d err=%v", len(ps), err)
	}
	if ps, err := buildProviders("/tmp/app.cron", "user"); err != nil || len(ps) != 2 {
		t.Fatalf("expected --crontab + explicit --systemd=user to include both, got len=%d err=%v", len(ps), err)
	}
	if ps, err := buildProviders("", "off"); err != nil || len(ps) != 1 {
		t.Fatalf("expected --systemd=off to disable systemd, got len=%d err=%v", len(ps), err)
	}
}
