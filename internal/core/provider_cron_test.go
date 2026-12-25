package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseCronExpressionsAndVixieSemantics(t *testing.T) {
	// Standard 5-field expressions and macros.
	sched, err := parseCronRule("5/20 9 * * MON-FRI", "")
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if (sched.minute&(1<<5)) == 0 || (sched.minute&(1<<25)) == 0 || (sched.minute&(1<<45)) == 0 || (sched.minute&(1<<0)) != 0 {
		t.Fatalf("unexpected 5/20 minute mask: %064b", sched.minute)
	}

	// DOW Sunday as 7 and FRI-SUN wrap plus 7/2 step.
	friSun, err := parseCronRule("0 0 * * FRI-SUN", "")
	if err != nil {
		t.Fatalf("expected FRI-SUN valid, got %v", err)
	}
	if (friSun.dow&(1<<5)) == 0 || (friSun.dow&(1<<6)) == 0 || (friSun.dow&(1<<0)) == 0 || (friSun.dow&(1<<1)) != 0 {
		t.Fatalf("unexpected FRI-SUN dow mask: %08b", friSun.dow)
	}
	stepSun, err := parseCronRule("0 0 * * 7/2", "")
	if err != nil {
		t.Fatalf("expected 7/2 valid, got %v", err)
	}
	if (stepSun.dow&(1<<0)) == 0 || (stepSun.dow&(1<<2)) == 0 || (stepSun.dow&(1<<4)) == 0 || (stepSun.dow&(1<<6)) == 0 {
		t.Fatalf("unexpected 7/2 dow mask: %08b", stepSun.dow)
	}

	// Vixie OR semantics: explicit DOM=15 AND explicit DOW=1 (Mon) -> matches either 15th OR Mondays.
	orSched, err := parseCronRule("0 9 15 * 1", "")
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	monJan12 := time.Date(2026, 1, 12, 0, 0, 0, 0, time.UTC) // Monday
	tueJan13 := time.Date(2026, 1, 13, 0, 0, 0, 0, time.UTC) // Tuesday
	thuJan15 := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC) // Thursday 15th
	if !orSched.matchesDate(monJan12) || orSched.matchesDate(tueJan13) || !orSched.matchesDate(thuJan15) {
		t.Fatalf("Vixie DOM+DOW OR mismatch: mon12=%v tue13=%v thu15=%v",
			orSched.matchesDate(monJan12), orSched.matchesDate(tueJan13), orSched.matchesDate(thuJan15))
	}

	// Stepped star AND semantics: */2 DOM with DOW=1 -> odd-day Mondays only.
	andSched, err := parseCronRule("0 9 */2 * 1", "")
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	monJan5 := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC) // odd Monday
	if !andSched.matchesDate(monJan5) || andSched.matchesDate(monJan12) || andSched.matchesDate(thuJan15) {
		t.Fatalf("stepped DOM+DOW AND mismatch: mon5=%v mon12=%v thu15=%v",
			andSched.matchesDate(monJan5), andSched.matchesDate(monJan12), andSched.matchesDate(thuJan15))
	}

	// Invalid expressions must fail cleanly.
	bad := []string{
		"60 * * * *",
		"* 24 * * *",
		"* * 0 * *",
		"* * 32 * *",
		"* * * 13 *",
		"* * * * 8",
		"*/0 * * * *",
		"*/61 * * * *",
		"1/9223372036854775807 * * * *",
		"2/9223372036854775807 * * * *",
		"5-2 * * * *",
		"1,,2 * * * *",
		"1/2/3 * * * *",
		"* * * *",
		"bad * * * *",
	}
	for _, expr := range bad {
		if _, err := parseCronRule(expr, ""); err == nil {
			t.Fatalf("expected parseCronRule(%q) to fail", expr)
		}
	}
}

func TestParseCrontabMacrosEnvTZAndSanitization(t *testing.T) {
	raw := strings.Join([]string{
		"# Header comment",
		"SHELL=/bin/bash",
		`MAILTO=""`,
		"TZ=UTC",
		"0 8 * * * /usr/bin/mail -s \"100\\% done\" admin%stdin line 1%line 2",
		"CRON_TZ=UTC",
		"0 0 * * * /usr/local/bin/backup --full\r",
		"0 0 * * * /usr/local/bin/backup --full",
		`CRON_TZ="Invalid/Zone"`,
		"@hourly \x1b[31m\u202Eecho hello\x1b[0m",
		"@reboot /usr/bin/init-cache",
		"@bogus /bin/true",
		"invalid cron line here",
		"0 9 * * *",
	}, "\n")

	jobs, warnings := ParseCrontabWithWarnings(raw)
	if len(jobs) != 5 {
		t.Fatalf("expected 5 valid jobs, got %d (%+v)", len(jobs), jobs)
	}
	if len(warnings) != 4 {
		t.Fatalf("expected 4 warnings (invalid CRON_TZ + 3 malformed lines), got %d (%v)", len(warnings), warnings)
	}

	// Plain TZ=UTC must NOT shift cron schedule timezone, and % stdin must be stripped while \% unescapes.
	if jobs[0].TimeZone != "" {
		t.Fatalf("expected plain TZ=UTC not to set schedule TimeZone, got %q", jobs[0].TimeZone)
	}
	if jobs[0].DisplayName() != `/usr/bin/mail -s "100% done" admin` {
		t.Fatalf("unexpected cron %% command split: %q", jobs[0].DisplayName())
	}

	// Duplicate lines must receive distinct stable IDs.
	if jobs[1].ID == "" || jobs[2].ID == "" || jobs[1].ID == jobs[2].ID {
		t.Fatalf("expected distinct non-empty IDs for duplicate lines, got %q and %q", jobs[1].ID, jobs[2].ID)
	}
	if jobs[1].TimeZone != "UTC" {
		t.Fatalf("expected CRON_TZ job TimeZone=UTC, got %q", jobs[1].TimeZone)
	}

	// UTC 00:00 job must land at 17:00 MST when viewed in America/Denver.
	denver, err := time.LoadLocation("America/Denver")
	if err == nil {
		grid := IndexDayHourJobs([]JobSpec{jobs[1]}, time.Date(2026, 1, 15, 0, 0, 0, 0, denver))
		if len(grid[17]) != 1 || len(grid[0]) != 0 {
			t.Fatalf("expected CRON_TZ=UTC 00:00 job at 17:00 Denver, got h17=%d h0=%d", len(grid[17]), len(grid[0]))
		}
	}

	// Invalid CRON_TZ must reset back to local (empty TimeZone), not inherit UTC.
	if jobs[3].TimeZone != "" {
		t.Fatalf("expected invalid CRON_TZ to reset TimeZone to empty, got %q", jobs[3].TimeZone)
	}
	if jobs[3].DisplayName() != "echo hello" {
		t.Fatalf("expected ANSI/BiDi scrubbed from cron command, got %q", jobs[3].DisplayName())
	}

	// @reboot job must surface with ScheduleLabel="@reboot", ScheduleNone, and zero calendar occurrences.
	if jobs[4].ScheduleLabel != "@reboot" || jobs[4].Schedule.Kind != ScheduleNone || jobs[4].HasOccurrenceInRange(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("expected @reboot job unscheduled on calendar, got label=%q kind=%q", jobs[4].ScheduleLabel, jobs[4].Schedule.Kind)
	}

	// Entry cap must bound massive crontabs cleanly with a truncation warning.
	var many strings.Builder
	for i := 0; i < maxCrontabJobs+25; i++ {
		many.WriteString("0 1 * * * /bin/true\n")
	}
	capped, capWarn := ParseCrontabWithWarnings(many.String())
	if len(capped) != maxCrontabJobs || len(capWarn) == 0 {
		t.Fatalf("expected cap at %d jobs with warning, got len=%d warnings=%v", maxCrontabJobs, len(capped), capWarn)
	}
}

func TestCronOccurrencesDSTSpringForwardFallBackAndBounds(t *testing.T) {
	denver, err := time.LoadLocation("America/Denver")
	if err == nil {
		// Spring-forward 2026-03-08: 02:30 does not exist in Denver.
		sched, err := parseCronRule("30 2 * * *", "")
		if err != nil {
			t.Fatalf("parse failed: %v", err)
		}
		start := time.Date(2026, 3, 8, 0, 0, 0, 0, denver)
		end := time.Date(2026, 3, 10, 0, 0, 0, 0, denver)
		occs := sched.occurrences(start, end, denver)
		if len(occs) != 1 || occs[0].Day() != 9 || occs[0].Hour() != 2 || occs[0].Minute() != 30 {
			t.Fatalf("expected spring-forward 02:30 skipped on Mar 8 and fired Mar 9, got %v", occs)
		}

		// Fall-back 2026-11-01: 01:30 fires once on the earlier fold (MDT, -06:00 = 07:30 UTC),
		// never on the repeated later fold (MST, -07:00 = 08:30 UTC).
		fallSched, _ := parseCronRule("30 1 * * *", "")
		fStart := time.Date(2026, 11, 1, 0, 0, 0, 0, denver)
		fEnd := time.Date(2026, 11, 2, 0, 0, 0, 0, denver)
		fOccs := fallSched.occurrences(fStart, fEnd, denver)
		if len(fOccs) != 1 || fOccs[0].Hour() != 1 || fOccs[0].Minute() != 30 {
			t.Fatalf("expected single 01:30 fall-back occurrence, got %v", fOccs)
		}
		if _, off := fOccs[0].Zone(); off != -6*3600 {
			t.Fatalf("expected earlier fall-back fold offset -21600 (MDT), got %d (%v)", off, fOccs[0])
		}
		firstFoldStart := time.Date(2026, 11, 1, 7, 0, 0, 0, time.UTC)  // 01:00 MDT
		secondFoldStart := time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC) // 01:00 MST
		secondFoldEnd := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)   // 02:00 MST
		if !fallSched.hasOccurrenceIn(firstFoldStart, secondFoldStart, denver) {
			t.Fatalf("expected hasOccurrenceIn true for earlier fall-back fold [01:00 MDT, 01:00 MST)")
		}
		if fallSched.hasOccurrenceIn(secondFoldStart, secondFoldEnd, denver) {
			t.Fatalf("expected hasOccurrenceIn false for later fall-back fold [01:00 MST, 02:00 MST)")
		}
	}

	// Lord Howe 30m spring-forward (2026-10-04 02:00 -> 02:30): 02:15 skipped, 02:45 fires.
	// Also test 30m fall-back (2026-04-05 02:00 +11:00 -> 01:30 +10:30): 01:45 fires once on +11:00.
	lordHowe, err := time.LoadLocation("Australia/Lord_Howe")
	if err == nil {
		skipSched, _ := parseCronRule("15 2 * * *", "")
		keepSched, _ := parseCronRule("45 2 * * *", "")
		lhStart := time.Date(2026, 10, 4, 0, 0, 0, 0, lordHowe)
		lhEnd := time.Date(2026, 10, 5, 0, 0, 0, 0, lordHowe)
		if got := skipSched.occurrences(lhStart, lhEnd, lordHowe); len(got) != 0 {
			t.Fatalf("expected Lord Howe nonexistent 02:15 skipped, got %v", got)
		}
		if got := keepSched.occurrences(lhStart, lhEnd, lordHowe); len(got) != 1 || got[0].Minute() != 45 {
			t.Fatalf("expected Lord Howe 02:45 to fire, got %v", got)
		}

		lhFallSched, _ := parseCronRule("45 1 * * *", "")
		lhFallStart := time.Date(2026, 4, 5, 0, 0, 0, 0, lordHowe)
		lhFallEnd := time.Date(2026, 4, 6, 0, 0, 0, 0, lordHowe)
		lhFallOccs := lhFallSched.occurrences(lhFallStart, lhFallEnd, lordHowe)
		if len(lhFallOccs) != 1 {
			t.Fatalf("expected single Lord Howe 01:45 fall-back occurrence, got %v", lhFallOccs)
		}
		if _, off := lhFallOccs[0].Zone(); off != 11*3600 {
			t.Fatalf("expected earlier Lord Howe fold offset +39600 (+11:00), got %d (%v)", off, lhFallOccs[0])
		}
		lhFirstStart := time.Date(2026, 4, 4, 14, 30, 0, 0, time.UTC) // 01:30 +11:00
		lhSecondStart := time.Date(2026, 4, 4, 15, 0, 0, 0, time.UTC) // 01:30 +10:30
		lhSecondEnd := time.Date(2026, 4, 4, 15, 30, 0, 0, time.UTC)  // 02:00 +10:30
		if !lhFallSched.hasOccurrenceIn(lhFirstStart, lhSecondStart, lordHowe) {
			t.Fatalf("expected hasOccurrenceIn true for Lord Howe earlier 30m fold")
		}
		if lhFallSched.hasOccurrenceIn(lhSecondStart, lhSecondEnd, lordHowe) {
			t.Fatalf("expected hasOccurrenceIn false for Lord Howe later 30m fold")
		}
	}

	// Bounded cap at provider boundary + strict chronological order.
	everyMin, _ := parseCronRule("* * * * *", "")
	s := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	occs := everyMin.occurrences(s, s.AddDate(0, 0, 100), time.UTC)
	if len(occs) != maxOccurrencesPerQuery {
		t.Fatalf("expected provider-capped %d occurrences, got %d", maxOccurrencesPerQuery, len(occs))
	}
	for i := 1; i < len(occs); i++ {
		if !occs[i].After(occs[i-1]) {
			t.Fatalf("occurrences not strictly chronological at %d: %v <= %v", i, occs[i], occs[i-1])
		}
	}
}

func TestCronProviderFileSecurityAndErrors(t *testing.T) {
	dir := t.TempDir()

	// Directory rejected.
	if _, err := NewCronProvider(dir).ListJobs(context.Background()); err == nil {
		t.Fatalf("expected directory path to fail")
	}

	// Control chars in path rejected.
	if _, err := NewCronProvider(dir + "/bad\nfile").ListJobs(context.Background()); err == nil {
		t.Fatalf("expected newline path to fail")
	}

	// Valid file loads cleanly.
	goodPath := filepath.Join(dir, "sample.cron")
	if err := os.WriteFile(goodPath, []byte("15 4 * * * /usr/bin/vacuum\n"), 0600); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	res, err := NewCronProvider(goodPath).ListJobs(context.Background())
	if err != nil || len(res.Jobs) != 1 || res.Jobs[0].ScheduleLabel != "15 4 * * *" {
		t.Fatalf("unexpected file load result: res=%+v err=%v", res, err)
	}

	// Cancelled context must abort file load cleanly.
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewCronProvider(goodPath).ListJobs(cancelledCtx); err == nil {
		t.Fatalf("expected cancelled context to fail file load")
	}

	// Oversized (>1 MiB) file rejected.
	bigPath := filepath.Join(dir, "huge.cron")
	big := strings.Repeat("# padding\n", (maxCrontabBytes/10)+20)
	if err := os.WriteFile(bigPath, []byte(big), 0600); err != nil {
		t.Fatalf("write big failed: %v", err)
	}
	if _, err := NewCronProvider(bigPath).ListJobs(context.Background()); err == nil {
		t.Fatalf("expected >1 MiB crontab file to be rejected")
	}
}

type stubProvider struct {
	name      string
	items     []JobSpec
	warnings  []string
	err       error
	panicLoad bool
	panicName bool
}

func (s stubProvider) Name() string {
	if s.panicName {
		panic("name boom")
	}
	return s.name
}
func (s stubProvider) ListJobs(ctx context.Context) (ProviderResult, error) {
	if s.panicLoad {
		panic("boom")
	}
	return ProviderResult{Jobs: s.items, Warnings: s.warnings}, s.err
}

func TestLoadProvidersDedupeAndIsolation(t *testing.T) {
	providers := []JobProvider{
		stubProvider{
			name:     "cron",
			warnings: []string{"line 4: skipped malformed cron entry"},
			items: []JobSpec{
				{ID: "", Title: "DropEmptyID"},
				{ID: "a#2", Source: "spoofed", Title: "ExistingHash2"},
				{ID: "a", Title: "FirstA"},
				{ID: "a", Title: "SecondA"},
			},
		},
		stubProvider{
			name: "k8s",
			err:  errors.New("cluster unreachable"),
		},
		stubProvider{
			name:      "broken",
			panicLoad: true,
		},
		stubProvider{
			panicName: true,
		},
	}

	res := LoadProviders(context.Background(), providers)
	if len(res.Jobs) != 3 {
		t.Fatalf("expected 3 valid deduplicated jobs, got %d (%+v)", len(res.Jobs), res.Jobs)
	}
	seen := make(map[JobKey]bool)
	for _, j := range res.Jobs {
		if j.Source != "cron" {
			t.Fatalf("expected Source unconditionally enforced to cron, got %q", j.Source)
		}
		if seen[j.Key()] {
			t.Fatalf("duplicate key leaked from LoadProviders: %+v", j.Key())
		}
		seen[j.Key()] = true
	}
	if len(res.Statuses) != 4 || res.Statuses[0].SkippedCount != 1 || len(res.Statuses[0].Warnings) != 2 || res.Statuses[1].Err == nil || res.Statuses[2].Err == nil || res.Statuses[3].Err == nil {
		t.Fatalf("expected isolated warning/error/panic statuses, got %+v", res.Statuses)
	}
}

type blockingProvider struct {
	unblock chan struct{}
}

func (b blockingProvider) Name() string { return "stuck" }
func (b blockingProvider) ListJobs(ctx context.Context) (ProviderResult, error) {
	<-b.unblock
	return ProviderResult{}, nil
}

func TestHardeningTimeoutWarningCapNilCtxAndDense2000Render(t *testing.T) {
	// 1. Non-cooperative provider that ignores ctx must NOT block LoadProviders past ctx deadline.
	unblock := make(chan struct{})
	defer close(unblock)
	shortCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	res := LoadProviders(shortCtx, []JobProvider{blockingProvider{unblock: unblock}})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("LoadProviders blocked on non-cooperative provider: %v", elapsed)
	}
	if len(res.Statuses) != 1 || res.Statuses[0].Err == nil {
		t.Fatalf("expected timeout error status for stuck provider, got %+v", res.Statuses)
	}

	// 2. Warning cap: 500 malformed lines must be capped at maxCrontabWarnings+1 with suppressed summary.
	badMany := strings.Repeat("not a valid cron line\n", 500)
	_, warns := ParseCrontabWithWarnings(badMany)
	if len(warns) != maxCrontabWarnings+1 || !strings.Contains(warns[len(warns)-1], "suppressed") {
		t.Fatalf("expected capped %d warnings with suppressed notice, got %d (%v)", maxCrontabWarnings+1, len(warns), warns)
	}

	// 3. CronProvider.Load(nil) must never panic (file path and nil ctx normalization).
	dir := t.TempDir()
	p := filepath.Join(dir, "ok.cron")
	if err := os.WriteFile(p, []byte("0 5 * * * /bin/echo ok\n"), 0600); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	var nilCtx context.Context
	if res, err := NewCronProvider(p).ListJobs(nilCtx); err != nil || len(res.Jobs) != 1 {
		t.Fatalf("expected nil ctx file load to succeed cleanly, got jobs=%d err=%v", len(res.Jobs), err)
	}
	// Also test readSystemCrontab(nil) does not panic even if crontab binary missing/empty.
	_, _, _ = readSystemCrontab(nilCtx)

	// 4. Dense 2,000 * * * * * jobs over 42-day Agenda and 7-day Week must use the
	// zero-allocation HasOccurrenceInRange fast path cleanly without wall-clock flakiness.
	var dense strings.Builder
	for i := 0; i < maxCrontabJobs; i++ {
		dense.WriteString("* * * * * /bin/true\n")
	}
	denseJobs := ParseCrontab(dense.String())
	if len(denseJobs) != maxCrontabJobs {
		t.Fatalf("expected %d dense jobs, got %d", maxCrontabJobs, len(denseJobs))
	}
	if denseJobs[0].Schedule.Kind != ScheduleCron {
		t.Fatalf("expected parsed cron job to carry declarative ScheduleCron")
	}
	dStart := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	dGrid := indexDayJobs(denseJobs, dStart, 42)
	wSlots := indexWeekHourSlots(denseJobs, dStart)
	dSlots := indexDayHourSlots(denseJobs, dStart)
	if len(dGrid[41]) != maxCrontabJobs || wSlots[6][23].Count != maxCrontabJobs || dSlots[23].Count != maxCrontabJobs {
		t.Fatalf("expected all %d dense jobs indexed on day 42, week day 6 h23, and day h23", maxCrontabJobs)
	}
	if wSlots[0][0].First[0].ID != denseJobs[0].ID || wSlots[0][0].First[1].ID != denseJobs[1].ID {
		t.Fatalf("expected bounded HourSlotSummary to keep first two matching jobs in order")
	}

	// 5. Empty crontab stderr detection covers Vixie/cronie and BusyBox/Alpine without masking real errors.
	if !isNoCrontabStderr("no crontab for testuser") {
		t.Fatalf("expected Vixie/cronie empty crontab stderr recognized")
	}
	if !isNoCrontabStderr("crontab: can't open 'root': no such file or directory") {
		t.Fatalf("expected BusyBox/Alpine empty crontab stderr recognized")
	}
	for _, realErr := range []string{
		"crontab: must be suid to work properly",
		"crontab: can't open 'root': permission denied",
		"crontab: can't open '/etc/cron.allow': no such file or directory",
		"can't open '/var/spool/cron': no such file or directory",
		"crontab: can't open '': no such file or directory",
		"crontab: unknown error",
	} {
		if isNoCrontabStderr(realErr) {
			t.Fatalf("expected %q NOT to be masked as empty crontab", realErr)
		}
	}
	everyMinSched, err := parseCronRule("* * * * *", "")
	if err != nil {
		t.Fatalf("parse * * * * * failed: %v", err)
	}
	dEnd := dStart.Add(24 * time.Hour)
	if allocs := testing.AllocsPerRun(20, func() {
		if !everyMinSched.hasOccurrenceIn(dStart, dEnd, time.UTC) {
			t.Fatal("expected match")
		}
	}); allocs != 0 {
		t.Fatalf("expected hasOccurrenceIn fast path to perform 0 allocations, got %v", allocs)
	}
}

func BenchmarkDense2000AgendaAndWeek(b *testing.B) {
	var dense strings.Builder
	for i := 0; i < maxCrontabJobs; i++ {
		dense.WriteString("* * * * * /bin/true\n")
	}
	denseJobs := ParseCrontab(dense.String())
	dStart := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = indexDayJobs(denseJobs, dStart, 42)
		_ = indexWeekHourSlots(denseJobs, dStart)
	}
}

func TestCronHasOccurrenceInMatchesOccurrences(t *testing.T) {
	exprs := []string{
		"* * * * *",
		"0 0 * * *",
		"30 1 * * *",
		"30 2 * * *",
		"15 2 * * *",
		"45 1 * * *",
		"0 0 13 * 5",
		"0 0 */2 * 5",
		"5/20 9-17 * * MON-FRI",
		"0 0 29 2 *",
	}
	zoneNames := []string{
		"UTC",
		"America/Denver",
		"America/New_York",
		"Australia/Lord_Howe",
		"Pacific/Kiritimati",
	}
	anchors := [][3]int{
		{2026, 1, 15},
		{2026, 3, 8},  // US spring-forward
		{2026, 4, 5},  // Lord Howe fall-back (30m)
		{2026, 10, 4}, // Lord Howe spring-forward (30m)
		{2026, 11, 1}, // US fall-back (1h)
		{2026, 12, 31},
		{2028, 2, 29}, // leap day
	}
	offsets := []time.Duration{
		0,
		30 * time.Minute,
		1 * time.Hour,
		90 * time.Minute,
		2 * time.Hour,
		2*time.Hour + 15*time.Minute,
		9*time.Hour + 5*time.Minute,
		23*time.Hour + 30*time.Minute,
	}
	spans := []time.Duration{
		0,
		1 * time.Minute,
		15 * time.Minute,
		30 * time.Minute,
		1 * time.Hour,
		2 * time.Hour,
		24 * time.Hour,
		25 * time.Hour,
		42 * 24 * time.Hour,
	}

	var locs []*time.Location
	for _, z := range zoneNames {
		if loc, err := time.LoadLocation(z); err == nil {
			locs = append(locs, loc)
		}
	}

	for _, expr := range exprs {
		sched, err := parseCronRule(expr, "")
		if err != nil {
			t.Fatalf("parse %q failed: %v", expr, err)
		}
		for _, loc := range locs {
			for _, a := range anchors {
				base := time.Date(a[0], time.Month(a[1]), a[2], 0, 0, 0, 0, loc)
				for _, off := range offsets {
					start := base.Add(off)
					for _, sp := range spans {
						if expr == "* * * * *" && sp > 25*time.Hour && off != 0 {
							continue
						}
						end := start.Add(sp)
						want := len(sched.occurrences(start, end, loc)) > 0
						got := sched.hasOccurrenceIn(start, end, loc)
						if got != want {
							t.Fatalf("mismatch expr=%q loc=%s range=[%v, %v): hasOccurrenceIn=%v want=%v",
								expr, loc, start, end, got, want)
						}
					}
				}
			}
		}
	}
}

type blockingNameProvider struct {
	unblock <-chan struct{}
}

func (b blockingNameProvider) Name() string {
	<-b.unblock
	return "blocked-name"
}

func (b blockingNameProvider) ListJobs(ctx context.Context) (ProviderResult, error) {
	return ProviderResult{}, nil
}

type countingHungProvider struct {
	calls   *atomic.Int32
	unblock <-chan struct{}
}

func (c countingHungProvider) Name() string { return "hung-adapter" }
func (c countingHungProvider) ListJobs(ctx context.Context) (ProviderResult, error) {
	c.calls.Add(1)
	<-c.unblock
	return ProviderResult{}, nil
}

type noisyWarningProvider struct {
	count int
}

func (n noisyWarningProvider) Name() string { return "noisy" }
func (n noisyWarningProvider) ListJobs(ctx context.Context) (ProviderResult, error) {
	warns := make([]string, n.count)
	for i := range warns {
		warns[i] = "\x1b[31mwarning\x1b[0m line"
	}
	return ProviderResult{
		Jobs:     []JobSpec{{ID: "j1", Title: "ok"}},
		Warnings: warns,
	}, nil
}

func TestProviderLoaderHardeningBlockingNameNoAccumulationAndWarningCap(t *testing.T) {
	// 1. A provider whose Name() blocks must not defeat the deadline or hang wg.Wait().
	unblockName := make(chan struct{})
	defer close(unblockName)
	ctx1, cancel1 := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel1()
	t0 := time.Now()
	res1 := LoadProviders(ctx1, []JobProvider{blockingNameProvider{unblock: unblockName}})
	if time.Since(t0) > time.Second {
		t.Fatalf("blocking Name() defeated deadline: took %v", time.Since(t0))
	}
	if len(res1.Statuses) != 1 || res1.Statuses[0].Err == nil || res1.Statuses[0].Name != "provider-1" {
		t.Fatalf("expected timed-out fallback provider-1 status, got %+v", res1.Statuses)
	}

	// 2. ProviderLoader must not spawn extra goroutines on retry while a non-cooperative
	// provider is still hung, while healthy sibling providers still reload normally.
	var hungCalls atomic.Int32
	unblockHung := make(chan struct{})
	defer close(unblockHung)
	loader := NewProviderLoader([]JobProvider{
		countingHungProvider{calls: &hungCalls, unblock: unblockHung},
		stubProvider{name: "healthy", items: []JobSpec{{ID: "h1", Title: "ok"}}},
	})
	for attempt := 0; attempt < 3; attempt++ {
		c, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		out := loader.Load(c)
		cancel()
		if len(out.Jobs) != 1 || out.Jobs[0].Source != "healthy" {
			t.Fatalf("attempt %d: expected healthy sibling job, got %+v", attempt, out.Jobs)
		}
		if len(out.Statuses) != 2 || out.Statuses[0].Err == nil || out.Statuses[1].Err != nil {
			t.Fatalf("attempt %d: unexpected statuses %+v", attempt, out.Statuses)
		}
	}
	if got := hungCalls.Load(); got != 1 {
		t.Fatalf("expected hung provider Load to be invoked only once across 3 reloads, got %d", got)
	}

	// 3. Any WarningProvider's warnings are capped and ANSI-sanitized by ProviderLoader,
	// including the exact 21-raw-warning boundary and an ordinary 21st warning ending in "suppressed".
	resWarn21 := LoadProviders(context.Background(), []JobProvider{noisyWarningProvider{count: maxProviderWarnings + 1}})
	if got := resWarn21.Statuses[0].Warnings; len(got) != maxProviderWarnings+1 || !strings.Contains(got[maxProviderWarnings], "1 more warning(s) suppressed") {
		t.Fatalf("expected 21 raw warnings capped with 1 suppressed summary, got %+v", got)
	}
	ordinary21 := make([]string, maxProviderWarnings+1)
	for i := 0; i < maxProviderWarnings; i++ {
		ordinary21[i] = "ordinary warning"
	}
	ordinary21[maxProviderWarnings] = "line 21: directive was suppressed"
	resOrdinary21 := LoadProviders(context.Background(), []JobProvider{stubProvider{name: "custom", warnings: ordinary21}})
	if got := resOrdinary21.Statuses[0].Warnings; len(got) != maxProviderWarnings+1 || got[maxProviderWarnings] != formatSuppressedWarnings(1) {
		t.Fatalf("expected ordinary 21st warning ending in 'suppressed' to be capped, got %+v", got)
	}
	resWarn := LoadProviders(context.Background(), []JobProvider{noisyWarningProvider{count: 500}})
	if len(resWarn.Statuses) != 1 {
		t.Fatalf("expected 1 status, got %d", len(resWarn.Statuses))
	}
	warns := resWarn.Statuses[0].Warnings
	if len(warns) != maxProviderWarnings+1 {
		t.Fatalf("expected %d capped warnings, got %d", maxProviderWarnings+1, len(warns))
	}
	if strings.Contains(warns[0], "\x1b") || warns[0] != "warning line" {
		t.Fatalf("expected sanitized warning, got %q", warns[0])
	}
	if !strings.Contains(warns[len(warns)-1], "480 more warning(s) suppressed") {
		t.Fatalf("expected suppressed warning summary, got %q", warns[len(warns)-1])
	}

	// 4. mergeReloadJobs deduplicates JobKeys even when two providers share a Source name.
	prev := []JobSpec{
		{Source: "dup", ID: "k1", Title: "old-k1"},
		{Source: "dup", ID: "k2", Title: "old-k2"},
	}
	partial := ProviderLoadResult{
		Jobs: []JobSpec{
			{Source: "dup", ID: "k1", Title: "new-k1"},
		},
		Statuses: []ProviderStatus{
			{Name: "dup", Count: 1},
			{Name: "dup", Err: errors.New("secondary failed")},
		},
	}
	merged := MergeReloadJobs(prev, partial)
	if len(merged) != 2 {
		t.Fatalf("expected 2 deduplicated merged jobs, got %d (%+v)", len(merged), merged)
	}
	if merged[0].Title != "new-k1" || merged[1].ID != "k2" {
		t.Fatalf("expected fresh k1 plus retained k2, got %+v", merged)
	}
}

func TestCronProviderMissingBinaryAutoSkipsCleanly(t *testing.T) {
	// Point PATH to an empty directory so `crontab` is not found (matching a systemd-only Linux host).
	emptyBin := t.TempDir()
	t.Setenv("PATH", emptyBin)

	res, err := NewCronProvider("").ListJobs(context.Background())
	if err != nil {
		t.Fatalf("expected missing crontab binary in auto mode to skip without error, got: %v", err)
	}
	if !res.Unavailable || len(res.Jobs) != 0 || len(res.Warnings) != 0 {
		t.Fatalf("expected Unavailable=true with 0 jobs and 0 warnings, got %+v", res)
	}

	// Verify ProviderLoader propagates Unavailable cleanly onto ProviderStatus.
	loaded := LoadProviders(context.Background(), []JobProvider{NewCronProvider("")})
	if len(loaded.Statuses) != 1 || loaded.Statuses[0].Err != nil || !loaded.Statuses[0].Unavailable {
		t.Fatalf("expected ProviderStatus.Unavailable=true and Err=nil, got %+v", loaded.Statuses)
	}

	// Explicit --crontab file path MUST still fail when missing.
	if _, err := NewCronProvider(filepath.Join(emptyBin, "missing.cron")).ListJobs(context.Background()); err == nil {
		t.Fatal("expected explicit missing --crontab file to return an error")
	}
}

func TestPreV030_CronAutoSkipEverSucceededGuardAndDumpPropagation(t *testing.T) {
	// (a) Ever-succeeded guard: after crontab succeeds once (even with 0 jobs),
	// subsequent disappearance MUST return an error, NOT silent Unavailable.
	p := NewCronProvider("")
	call := 0
	p.runCmd = func(ctx context.Context) (string, bool, error) {
		call++
		if call == 1 {
			return "", false, nil // succeeded cleanly with empty crontab
		}
		return "", true, nil // crontab disappeared on reload
	}
	res1, err := p.ListJobs(context.Background())
	if err != nil || res1.Unavailable {
		t.Fatalf("expected initial empty crontab load to succeed cleanly, res=%+v err=%v", res1, err)
	}
	res2, err := p.ListJobs(context.Background())
	if err == nil || res2.Unavailable || !strings.Contains(err.Error(), "previously available") {
		t.Fatalf("expected disappearance after prior success to fail loudly, res=%+v err=%v", res2, err)
	}

	// (b) DumpEnvelope round-trips DumpProviderStatus.Unavailable=true.
	env, err := BuildDumpEnvelope(ProviderLoadResult{
		Statuses: []ProviderStatus{
			{Name: "cron", Kind: SourceKindLocal, Count: 0, Unavailable: true},
			{Name: "systemd", Kind: SourceKindLocal, Count: 0},
		},
	}, "UTC", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wire, err := EncodeDumpEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeDumpEnvelope(wire)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded.Statuses) != 2 || !decoded.Statuses[0].Unavailable || decoded.Statuses[1].Unavailable {
		t.Fatalf("expected DumpProviderStatus.Unavailable preserved across wire, got %+v", decoded.Statuses)
	}

	// (c) SSHProvider surfaces remote unavailable sub-schedulers on UnavailableSources,
	// distinguishes all-unavailable from clean-zero, and fails when all active schedulers fail.
	sshPartial, err := NewSSHProvider("node-a")
	if err != nil {
		t.Fatal(err)
	}
	sshPartial.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		return wire, false, "", 0, nil
	}
	sshRes, err := sshPartial.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("unexpected SSHProvider error: %v", err)
	}
	if sshRes.Unavailable || len(sshRes.UnavailableSources) != 1 || sshRes.UnavailableSources[0] != "cron" {
		t.Fatalf("expected Unavailable=false and UnavailableSources=[cron], got %+v", sshRes)
	}

	// All remote schedulers unavailable -> SSHProvider marks Unavailable=true.
	allUnavailWire, err := EncodeDumpEnvelope(DumpEnvelope{
		SchemaVersion: CurrentDumpSchemaVersion,
		HostTimeZone:  "UTC",
		Jobs:          []JobSpec{},
		Statuses: []DumpProviderStatus{
			{Name: "cron", Kind: SourceKindLocal, Unavailable: true},
			{Name: "systemd", Kind: SourceKindLocal, Unavailable: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sshAllUnavail, _ := NewSSHProvider("node-b")
	sshAllUnavail.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		return allUnavailWire, false, "", 0, nil
	}
	allRes, err := sshAllUnavail.ListJobs(context.Background())
	if err != nil || !allRes.Unavailable || len(allRes.UnavailableSources) != 2 {
		t.Fatalf("expected all-unavailable remote host to surface Unavailable=true, res=%+v err=%v", allRes, err)
	}

	// Remote cron unavailable + remote systemd failed -> must return an error, NOT silent ok.
	unavailPlusErrWire, err := EncodeDumpEnvelope(DumpEnvelope{
		SchemaVersion: CurrentDumpSchemaVersion,
		HostTimeZone:  "UTC",
		Jobs:          []JobSpec{},
		Statuses: []DumpProviderStatus{
			{Name: "cron", Kind: SourceKindLocal, Unavailable: true},
			{Name: "systemd", Kind: SourceKindLocal, Error: "systemctl failed"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sshErr, _ := NewSSHProvider("node-c")
	sshErr.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		return unavailPlusErrWire, false, "", 0, nil
	}
	if _, err := sshErr.ListJobs(context.Background()); err == nil {
		t.Fatal("expected remote host with cron unavailable + systemd errored to return an error")
	}

	// (d) BuildSSHArgs & BuildSSHFallbackArgs enforce PermitLocalCommand=no.
	for _, argsFn := range []func(string) ([]string, error){BuildSSHArgs, BuildSSHFallbackArgs} {
		args, err := argsFn("prod-1")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(args, " "), "PermitLocalCommand=no") {
			t.Fatalf("expected PermitLocalCommand=no in SSH argv, got %v", args)
		}
	}
}

func TestRC2_Item3_HostileEmptyRemoteWarningAndTestSSHHostUnavailable(t *testing.T) {
	// Hostile remote sending statuses:[] and jobs:[] must emit a warning, never clean zero.
	emptyWire, err := EncodeDumpEnvelope(DumpEnvelope{
		SchemaVersion: CurrentDumpSchemaVersion,
		HostTimeZone:  "UTC",
		Jobs:          []JobSpec{},
		Statuses:      []DumpProviderStatus{},
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewSSHProvider("hostile-1")
	if err != nil {
		t.Fatal(err)
	}
	p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		return emptyWire, false, "", 0, nil
	}
	res, err := p.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("unexpected error on empty statuses dump: %v", err)
	}
	if !res.Unavailable || len(res.Warnings) == 0 || !strings.Contains(strings.ToLower(strings.Join(res.Warnings, " ")), "zero provider statuses") {
		t.Fatalf("RC Item 3 / Probe ride-along: expected Unavailable=true + warning on hostile empty statuses:[]+jobs:[], got %+v", res)
	}
	hostileProbe := testSSHHostWithRunner(context.Background(), "hostile-1", func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		return emptyWire, false, "", 0, nil
	})
	if hostileProbe.Kind != SSHTestUnavailable || strings.HasPrefix(hostileProbe.Summary, "ok") {
		t.Fatalf("RC Probe ride-along: hostile empty remote must classify SSHTestUnavailable (never SSHTestOK), got %+v", hostileProbe)
	}

	// TestSSHHost must classify unavailable / partial remote hosts as non-ok.
	allUnavailWire, err := EncodeDumpEnvelope(DumpEnvelope{
		SchemaVersion: CurrentDumpSchemaVersion,
		HostTimeZone:  "UTC",
		Jobs:          []JobSpec{},
		Statuses: []DumpProviderStatus{
			{Name: "cron", Kind: SourceKindLocal, Unavailable: true},
			{Name: "systemd", Kind: SourceKindLocal, Unavailable: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	probe := testSSHHostWithRunner(context.Background(), "unavail-1", func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		return allUnavailWire, false, "", 0, nil
	})
	if probe.Kind != SSHTestUnavailable || strings.HasPrefix(probe.Summary, "ok") {
		t.Fatalf("RC Item 3: expected SSHTestUnavailable, got %+v", probe)
	}

	partialWire, err := EncodeDumpEnvelope(DumpEnvelope{
		SchemaVersion: CurrentDumpSchemaVersion,
		HostTimeZone:  "UTC",
		Jobs:          []JobSpec{},
		Statuses: []DumpProviderStatus{
			{Name: "cron", Kind: SourceKindLocal, Unavailable: true},
			{Name: "systemd", Kind: SourceKindLocal, Count: 0},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	partialProbe := testSSHHostWithRunner(context.Background(), "partial-1", func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		return partialWire, false, "", 0, nil
	})
	if partialProbe.Kind != SSHTestPartial || !strings.Contains(partialProbe.Summary, "partial") || !strings.Contains(partialProbe.Summary, "cron") {
		t.Fatalf("RC Item 3: expected SSHTestPartial naming cron, got %+v", partialProbe)
	}
}

func TestRC2_Item4_RebuildProvidersPreservesEverSucceeded(t *testing.T) {
	app := NewAppState(nil, nil)
	app.LocalSystemdScope = string(SystemdScopeOff)
	if err := app.RebuildProviders(); err != nil {
		t.Fatalf("initial RebuildProviders failed: %v", err)
	}
	var firstCron *CronProvider
	for _, p := range app.Providers {
		if cp, ok := p.(*CronProvider); ok {
			firstCron = cp
			break
		}
	}
	if firstCron == nil {
		t.Fatal("expected CronProvider in initial AppState.Providers")
	}
	firstCron.runCmd = func(ctx context.Context) (string, bool, error) {
		return "0 2 * * * /usr/bin/backup\n", false, nil
	}
	if res, err := firstCron.ListJobs(context.Background()); err != nil || len(res.Jobs) != 1 {
		t.Fatalf("expected initial cron load to succeed with 1 job, res=%+v err=%v", res, err)
	}

	// Simulate editing a host label / adding a host -> calls RebuildProviders().
	app.ConfigHosts = []HostConfig{{Target: "prod-1", Label: "Production"}}
	if err := app.RebuildProviders(); err != nil {
		t.Fatalf("post-edit RebuildProviders failed: %v", err)
	}
	var rebuiltCron *CronProvider
	for _, p := range app.Providers {
		if cp, ok := p.(*CronProvider); ok {
			rebuiltCron = cp
			break
		}
	}
	if rebuiltCron == nil || rebuiltCron == firstCron {
		t.Fatal("expected fresh CronProvider instance after RebuildProviders")
	}

	// Now simulate crontab disappearing after RebuildProviders: guard MUST still fail loudly.
	rebuiltCron.runCmd = func(ctx context.Context) (string, bool, error) {
		return "", true, nil
	}
	if res, err := rebuiltCron.ListJobs(context.Background()); err == nil {
		t.Fatalf("RC Item 4: everSucceeded reset across RebuildProviders; disappearance went silent (res=%+v)", res)
	}
}

func TestFreeBSD_CronExtensionsWhoFieldFlagsAndAutoDiscovery(t *testing.T) {
	// 1. FreeBSD crontab(5) extensions: @every_minute, @every_second, @<seconds>, -n/-q flags, @reboot.
	userRaw := strings.Join([]string{
		"@every_minute /usr/local/bin/poll-metrics",
		"@every_second -q /usr/local/bin/fast-check",
		"@300 -n /usr/local/bin/sync-repo",
		"@60 -n -q /usr/local/bin/both-flags",
		"@reboot -q /usr/local/bin/boot-hook",
		"*/5 * * * * -q -n /usr/bin/ping -c 1 freebsd.org",
		// Invalid forms must be skipped cleanly:
		"@0 /bin/false",
		"@007 /bin/false",
		"@999999999 /bin/false",
		"@every_minute -n -n /bin/false",
		"@every_minute -q -q /bin/false",
		"* * * * * -n",
	}, "\n")

	jobs, warns := ParseCrontabWithWarnings(userRaw)
	if len(jobs) != 6 {
		t.Fatalf("expected 6 valid FreeBSD user cron jobs, got %d (warns=%v, jobs=%+v)", len(jobs), warns, jobs)
	}
	if len(warns) != 6 {
		t.Fatalf("expected 6 warnings for invalid FreeBSD cron entries, got %d (%v)", len(warns), warns)
	}

	// @every_minute fires every minute (:00 seconds).
	start := time.Date(2026, time.December, 25, 12, 0, 0, 0, time.UTC)
	minRuns, _ := jobs[0].Schedule.NextNOccurrences(start, start.Add(5*time.Minute), 10, time.UTC)
	if len(minRuns) != 5 || !minRuns[0].Equal(start) || !minRuns[1].Equal(start.Add(time.Minute)) {
		t.Fatalf("@every_minute unexpected runs: %v", minRuns)
	}

	// @every_second fires every second and strips -q cleanly.
	if jobs[1].Title != "/usr/local/bin/fast-check" || jobs[1].RawSchedule != "@every_second" {
		t.Fatalf("@every_second unexpected job: %+v", jobs[1])
	}
	secRuns, _ := jobs[1].Schedule.NextNOccurrences(start, start.Add(5*time.Second), 10, time.UTC)
	if len(secRuns) != 5 || !secRuns[0].Equal(start) || !secRuns[1].Equal(start.Add(time.Second)) {
		t.Fatalf("@every_second unexpected runs: %v", secRuns)
	}

	// @300 is a post-completion monotonic interval -> ScheduleNone, never faked wall-clock.
	if jobs[2].Schedule.Kind != ScheduleNone || jobs[2].RawSchedule != "@300" || jobs[2].ScheduleLabel != "@300 (after completion)" {
		t.Fatalf("@300 unexpected schedule: %+v", jobs[2])
	}
	if jobs[2].Title != "/usr/local/bin/sync-repo" {
		t.Fatalf("@300 failed to strip -n flag: %q", jobs[2].Title)
	}
	if jobs[3].Title != "/usr/local/bin/both-flags" {
		t.Fatalf("@60 failed to strip -n -q flags: %q", jobs[3].Title)
	}
	if jobs[4].Schedule.Kind != ScheduleNone || jobs[4].RawSchedule != "@reboot" || jobs[4].Title != "/usr/local/bin/boot-hook" {
		t.Fatalf("@reboot -q unexpected job: %+v", jobs[4])
	}
	if jobs[5].Title != "/usr/bin/ping -c 1 freebsd.org" {
		t.Fatalf("5-field -q -n failed to strip flags: %q", jobs[5].Title)
	}

	// 2. System crontab who-field variants (user, user:group, user/class, user:group/class) + secret who hashing.
	const canary1 = "ghp_FreeBSDWhoCanary123456"
	const canary2 = "sk-FreeBSDGrpCanary123456"
	sysRaw := strings.Join([]string{
		"SHELL=/bin/sh",
		"*/11\t*\t*\t*\t*\toperator /usr/libexec/save-entropy",
		"0\t*\t*\t*\t*\troot\tnewsyslog",
		"1\t3\t*\t*\t*\troot:wheel/daemon\t-n periodic daily",
		"15\t4\t*\t*\t6\twww:www\t/usr/local/bin/site-sync",
		"30\t5\t1\t*\t*\troot/default\t-q periodic monthly",
		"0\t6\t*\t*\t*\tcom.example." + canary1 + "\t/usr/bin/true",
		"5\t6\t*\t*\t*\troot:" + canary2 + "/daemon\t/usr/bin/true",
		// Invalid who fields must be rejected:
		"0\t7\t*\t*\t*\t-baduser\t/usr/bin/true",
		"0\t8\t*\t*\t*\troot/../escape\t/usr/bin/true",
		"0\t9\t*\t*\t*\troot:",
	}, "\n")
	sysJobs, sysWarns := ParseSystemCrontabWithWarnings(sysRaw, "/etc/crontab")
	if len(sysJobs) != 7 {
		t.Fatalf("expected 7 valid system crontab jobs, got %d (warns=%v)", len(sysJobs), sysWarns)
	}
	if len(sysWarns) != 3 {
		t.Fatalf("expected 3 warnings for invalid who fields, got %d (%v)", len(sysWarns), sysWarns)
	}
	if sysJobs[0].Owner != "operator" || sysJobs[2].Owner != "root:wheel/daemon" || sysJobs[3].Owner != "www:www" || sysJobs[4].Owner != "root/default" {
		t.Fatalf("unexpected who-field owners: %q, %q, %q, %q", sysJobs[0].Owner, sysJobs[2].Owner, sysJobs[3].Owner, sysJobs[4].Owner)
	}
	if !strings.HasPrefix(sysJobs[5].Owner, "who#") || !strings.HasPrefix(sysJobs[6].Owner, "who#") {
		t.Fatalf("expected secret-shaped who fields to be hashed, got %q and %q", sysJobs[5].Owner, sysJobs[6].Owner)
	}
	for _, j := range sysJobs {
		if strings.Contains(j.Owner, canary1) || strings.Contains(j.Owner, canary2) {
			t.Fatalf("secret canary leaked in system crontab Owner: %+v", j)
		}
	}

	// 3. FreeBSD auto-discovery across user crontab -l, /etc/crontab, /etc/cron.d,
	// /usr/local/etc/cron.d, and /var/cron/tabs with O_NOFOLLOW symlink refusal and
	// secret-filename hashing in warnings/RawSourceRef.
	tmp := t.TempDir()
	etcCrontab := filepath.Join(tmp, "etc", "crontab")
	etcCronD := filepath.Join(tmp, "etc", "cron.d")
	localCronD := filepath.Join(tmp, "usr", "local", "etc", "cron.d")
	userTabs := filepath.Join(tmp, "var", "cron", "tabs")
	for _, d := range []string{filepath.Dir(etcCrontab), etcCronD, localCronD, userTabs} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(etcCrontab, []byte("1 3 * * * root periodic daily\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etcCronD, "at"), []byte("*/5 * * * * root /usr/libexec/atrun\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const fileCanary = "ghp_FreeBSDFileCanary987654"
	if err := os.WriteFile(filepath.Join(localCronD, "pkg."+fileCanary), []byte("bad line here\n0 2 * * * root /usr/local/bin/pkg-task\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Symlink inside /etc/cron.d must be refused via O_NOFOLLOW.
	outsideTarget := filepath.Join(tmp, "outside.cron")
	if err := os.WriteFile(outsideTarget, []byte("0 1 * * * root /usr/bin/from-symlink\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(outsideTarget, filepath.Join(etcCronD, "evil-link"))
	// User tabs: current user "alice" already from crontab -l (must not duplicate),
	// plus "bob" from /var/cron/tabs/bob.
	if err := os.WriteFile(filepath.Join(userTabs, "alice"), []byte("10 * * * * /usr/local/bin/alice-job\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userTabs, "bob"), []byte("20 * * * * /usr/local/bin/bob-job\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	enableFBSD := true
	p := NewCronProvider("")
	p.freebsdAuto = &enableFBSD
	p.sysCrontabPath = etcCrontab
	p.sysCronDirs = []string{etcCronD, localCronD}
	p.userTabsDir = userTabs
	p.currentUserFn = func() string { return "alice" }
	p.runCmd = func(ctx context.Context) (string, bool, error) {
		return "10 * * * * /usr/local/bin/alice-job\n", false, nil
	}

	res, err := p.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("FreeBSD auto ListJobs failed: %v", err)
	}
	if len(res.Jobs) != 5 {
		t.Fatalf("expected 5 jobs (alice once + /etc/crontab + /etc/cron.d/at + local cron.d + bob), got %d: %+v (warns=%v)", len(res.Jobs), res.Jobs, res.Warnings)
	}
	for _, j := range res.Jobs {
		if strings.Contains(j.Title, "from-symlink") {
			t.Fatalf("symlink inside /etc/cron.d was followed: %+v", j)
		}
		if strings.Contains(j.RawSourceRef, fileCanary) || strings.Contains(j.ID, fileCanary) {
			t.Fatalf("secret filename canary leaked in JobSpec: %+v", j)
		}
	}
	joinedWarns := strings.Join(res.Warnings, "\n")
	if strings.Contains(joinedWarns, fileCanary) {
		t.Fatalf("secret filename canary leaked in warnings: %s", joinedWarns)
	}
	if !strings.Contains(joinedWarns, "cron#") {
		t.Fatalf("expected hashed cron# filename in warning for malformed secret-named file, got %v", res.Warnings)
	}
}
