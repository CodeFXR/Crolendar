package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPhase5_3A_AnacronProviderParsingSpoolProjectionAndMonthlyClamp(t *testing.T) {
	tmp := t.TempDir()
	tabPath := filepath.Join(tmp, "anacrontab")
	spoolDir := filepath.Join(tmp, "spool")
	if err := os.MkdirAll(spoolDir, 0o755); err != nil {
		t.Fatal(err)
	}

	content := strings.Join([]string{
		"# /etc/anacrontab sample",
		"SHELL=/bin/sh",
		"PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin",
		"START_HOURS_RANGE=3-22",
		"RANDOM_DELAY=45",
		"",
		"1\t5\tcron.daily\trun-parts --report /etc/cron.daily",
		"@weekly\t10\tcron.weekly\trun-parts \\",
		"  --report /etc/cron.weekly",
		"@monthly\t25\tcron.monthly\t/usr/local/bin/monthly-report --token=secret",
		"7\t15\tno.spool\t/usr/local/bin/fresh-job",
		"1\t5\t../etc/passwd\t/bin/evil",
		"0\t5\tbad.zero\t/bin/nope",
		"bad line without fields",
		"",
	}, "\n")
	if err := os.WriteFile(tabPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	// Fixed local reference time: 2026-02-15 10:00 UTC.
	now := time.Date(2026, time.February, 15, 10, 0, 0, 0, time.UTC)

	// cron.daily last ran 2026-02-14 -> due 2026-02-15 03:05 UTC (today, not overdue).
	if err := os.WriteFile(filepath.Join(spoolDir, "cron.daily"), []byte("20260214\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// cron.weekly last ran 2026-02-01 -> due 2026-02-08 (< 2026-02-15 -> overdue since 2026-02-08, projected today 03:10 UTC).
	if err := os.WriteFile(filepath.Join(spoolDir, "cron.weekly"), []byte("20260201\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// cron.monthly last ran 2026-01-31 -> +1 calendar month clamped to 2026-02-28 03:25 UTC (not Mar 3!).
	if err := os.WriteFile(filepath.Join(spoolDir, "cron.monthly"), []byte("20260131\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// no.spool intentionally missing -> projected today 03:15 UTC with honest label.

	p := NewAnacronProvider(tabPath, spoolDir)
	p.nowFn = func() time.Time { return now }

	res, err := p.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("AnacronProvider.ListJobs failed: %v", err)
	}
	if res.Unavailable {
		t.Fatalf("expected Unavailable=false for existing anacrontab")
	}
	if len(res.Jobs) != 4 {
		t.Fatalf("expected 4 valid anacron jobs, got %d: %+v", len(res.Jobs), res.Jobs)
	}
	if res.SkippedCount != 3 {
		t.Fatalf("expected SkippedCount=3 (path traversal + zero period + malformed), got %d (warnings=%v)", res.SkippedCount, res.Warnings)
	}

	byID := make(map[string]JobSpec, len(res.Jobs))
	for _, j := range res.Jobs {
		byID[j.ID] = j
	}

	daily := byID["anacron:cron.daily"]
	// P5-3A-F1: now is 10:00 inside window 03-22 (window start 03:05 already passed) ->
	// clamped to now (10:00) so NextRun, NextNOccurrences, and ExplainJob all agree!
	if daily.NextRun == nil || !daily.NextRun.Equal(now) {
		t.Fatalf("cron.daily NextRun=%v want %v", daily.NextRun, now)
	}
	dailyOccs, _ := daily.Schedule.NextNOccurrences(now, now.Add(48*time.Hour), 3, time.UTC)
	if len(dailyOccs) != 1 || !dailyOccs[0].Equal(now) {
		t.Fatalf("cron.daily NextNOccurrences=%v want [%v]", dailyOccs, now)
	}
	dailyExpl := ExplainJob(daily, HistorySummary{Availability: HistoryUnavailable}, now, 14)
	if len(dailyExpl.NextRuns) != 1 || dailyExpl.NextRuns[0] != now.Format(time.RFC3339) {
		t.Fatalf("cron.daily ExplainJob.NextRuns=%v want [%s]", dailyExpl.NextRuns, now.Format(time.RFC3339))
	}
	if daily.Alias != "cron.daily" || daily.TargetUnit != "cron.daily" {
		t.Fatalf("cron.daily Alias=%q TargetUnit=%q want cron.daily", daily.Alias, daily.TargetUnit)
	}
	if daily.LastRun == nil || !daily.LastRun.Start.Equal(time.Date(2026, time.February, 14, 0, 0, 0, 0, time.UTC)) || daily.LastRun.Outcome != RunOutcomeUnknown || daily.LastRun.HasDuration {
		t.Fatalf("cron.daily unexpected spool LastRun: %+v", daily.LastRun)
	}
	if !strings.Contains(daily.ScheduleLabel, "every 1d, +5m delay, +0-45m rand (window 03-22)") {
		t.Fatalf("cron.daily unexpected ScheduleLabel: %q", daily.ScheduleLabel)
	}

	weekly := byID["anacron:cron.weekly"]
	if weekly.NextRun == nil || !weekly.NextRun.Equal(now) {
		t.Fatalf("cron.weekly overdue projected NextRun=%v want %v", weekly.NextRun, now)
	}
	if !strings.Contains(weekly.Title, "run-parts") || !strings.Contains(weekly.Title, "--report /etc/cron.weekly") {
		t.Fatalf("cron.weekly line continuation failed: Title=%q", weekly.Title)
	}
	if !strings.Contains(weekly.ScheduleLabel, "overdue since 2026-02-08") {
		t.Fatalf("cron.weekly expected overdue label, got %q", weekly.ScheduleLabel)
	}

	monthly := byID["anacron:cron.monthly"]
	wantMonthly := time.Date(2026, time.February, 28, 3, 25, 0, 0, time.UTC)
	if monthly.NextRun == nil || !monthly.NextRun.Equal(wantMonthly) {
		t.Fatalf("cron.monthly Jan 31 + 1 month clamp failed: NextRun=%v want %v", monthly.NextRun, wantMonthly)
	}
	if !strings.Contains(monthly.ScheduleLabel, "@monthly") {
		t.Fatalf("cron.monthly expected @monthly label, got %q", monthly.ScheduleLabel)
	}

	noSpool := byID["anacron:no.spool"]
	if noSpool.NextRun == nil || !noSpool.NextRun.Equal(now) {
		t.Fatalf("no.spool NextRun=%v want %v", noSpool.NextRun, now)
	}
	if noSpool.LastRun != nil {
		t.Fatalf("no.spool must have nil LastRun when spool file is absent, got %+v", noSpool.LastRun)
	}
	if !strings.Contains(noSpool.ScheduleLabel, "no spool; projected today") {
		t.Fatalf("no.spool expected honest no-spool label, got %q", noSpool.ScheduleLabel)
	}
}

func TestPhase5_3A_M1_FutureSpoolDatesAndDueCeiling(t *testing.T) {
	tmp := t.TempDir()
	tabPath := filepath.Join(tmp, "anacrontab")
	spoolDir := filepath.Join(tmp, "spool")
	if err := os.MkdirAll(spoolDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tab := strings.Join([]string{
		"START_HOURS_RANGE=3-22",
		"@daily 5 job.y9999 /usr/bin/true",
		"@daily 5 job.y2099 /usr/bin/true",
		"@daily 5 job.today /usr/bin/true",
		"@daily 5 job.skew1 /usr/bin/true",
		"@daily 5 job.skew2 /usr/bin/true",
		"3660 5 job.p3660 /usr/bin/true",
		"@monthly 5 job.monthly /usr/bin/true",
		"",
	}, "\n")
	if err := os.WriteFile(tabPath, []byte(tab), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.June, 10, 2, 0, 0, 0, time.UTC)

	// 1. Real spool files exercising M-1 poisoning + exact skew boundary (+1d allowed, +2d rejected).
	spools := map[string]string{
		"job.y9999":   "99991231\n", // year 10000 overflow at 81e061f!
		"job.y2099":   "20990101\n", // silent decades suppression at 81e061f!
		"job.today":   "20260610\n", // boundary: today -> accepted
		"job.skew1":   "20260611\n", // boundary: today+1d skew -> accepted
		"job.skew2":   "20260612\n", // boundary: today+2d -> rejected
		"job.p3660":   "20260610\n",
		"job.monthly": "20260610\n",
	}
	for name, body := range spools {
		if err := os.WriteFile(filepath.Join(spoolDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	p := NewAnacronProvider(tabPath, spoolDir)
	p.nowFn = func() time.Time { return now }
	res, err := p.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("M-1: AnacronProvider.ListJobs failed: %v", err)
	}
	if len(res.Jobs) != 7 {
		t.Fatalf("M-1: expected all 7 jobs listed despite hostile spool files, got %d", len(res.Jobs))
	}

	// Whole job list MUST JSON-marshal cleanly (fails at 81e061f with year 10000 error!).
	if _, mErr := json.Marshal(res.Jobs); mErr != nil {
		t.Fatalf("M-1: full job list failed JSON marshal: %v", mErr)
	}

	byID := make(map[string]JobSpec, len(res.Jobs))
	for _, j := range res.Jobs {
		byID[j.ID] = j
	}
	warnText := strings.Join(res.Warnings, "\n")

	// job.y9999: warning names job + 99991231, nil LastRun, malformed-spool projection.
	j9999 := byID["anacron:job.y9999"]
	if j9999.LastRun != nil || !strings.Contains(j9999.ScheduleLabel, "invalid spool") {
		t.Fatalf("M-1: job.y9999 must take malformed-spool path with nil LastRun, got %+v", j9999)
	}
	if !strings.Contains(warnText, "job.y9999") || !strings.Contains(warnText, "99991231") {
		t.Fatalf("M-1: warning must name job.y9999 and 99991231, got %v", res.Warnings)
	}

	// job.y2099: NOT suppressed for decades, nil LastRun, warning names job + 20990101.
	j2099 := byID["anacron:job.y2099"]
	if j2099.LastRun != nil || j2099.NextRun == nil || j2099.NextRun.Year() != 2026 || !strings.Contains(j2099.ScheduleLabel, "invalid spool") {
		t.Fatalf("M-1: job.y2099 must not suppress for decades, got %+v", j2099)
	}
	if !strings.Contains(warnText, "job.y2099") || !strings.Contains(warnText, "20990101") {
		t.Fatalf("M-1: warning must name job.y2099 and 20990101, got %v", res.Warnings)
	}

	// Boundary checks: today & today+1d accepted; today+2d rejected.
	if jToday := byID["anacron:job.today"]; jToday.LastRun == nil || jToday.NextRun == nil || !jToday.NextRun.Equal(time.Date(2026, time.June, 11, 3, 5, 0, 0, time.UTC)) {
		t.Fatalf("M-1: spool dated today should be accepted normally, got %+v", jToday)
	}
	if jSkew1 := byID["anacron:job.skew1"]; jSkew1.LastRun == nil || jSkew1.NextRun == nil || !jSkew1.NextRun.Equal(time.Date(2026, time.June, 12, 3, 5, 0, 0, time.UTC)) {
		t.Fatalf("M-1: spool dated today+1d skew should be accepted normally, got %+v", jSkew1)
	}
	if jSkew2 := byID["anacron:job.skew2"]; jSkew2.LastRun != nil || !strings.Contains(jSkew2.ScheduleLabel, "invalid spool") || !strings.Contains(warnText, "job.skew2") {
		t.Fatalf("M-1: spool dated today+2d must be rejected as future spool, got job=%+v warns=%v", jSkew2, res.Warnings)
	}

	// 2. Defense-in-depth ceiling: even if a future caller passes near-9999 dates directly
	//    into computeAnacronDue with period=3660 or @monthly, output stays JSON-marshalable!
	nearCeilingNow := time.Date(9995, time.December, 31, 10, 0, 0, 0, time.UTC)
	nearCeilingToday := time.Date(9995, time.December, 31, 0, 0, 0, 0, time.UTC)
	due3660, _, _, _ := computeAnacronDue(nearCeilingNow, nearCeilingToday, false, 0, 24, 5, maxAnacronPeriodDays, false, nearCeilingToday, anacronSpoolOK, time.UTC)
	if due3660.Year() > maxAnacronDueYear {
		t.Fatalf("M-1 defense-in-depth: period 3660 overflowed ceiling: %v", due3660)
	}
	if _, err := json.Marshal(due3660); err != nil {
		t.Fatalf("M-1 defense-in-depth: period 3660 due failed JSON marshal: %v", err)
	}
	dec9999 := time.Date(9999, time.December, 15, 0, 0, 0, 0, time.UTC)
	dueMonthly, _, _, _ := computeAnacronDue(nearCeilingNow, nearCeilingToday, false, 0, 24, 5, 0, true, dec9999, anacronSpoolOK, time.UTC)
	if dueMonthly.Year() > maxAnacronDueYear {
		t.Fatalf("M-1 defense-in-depth: @monthly overflowed ceiling: %v", dueMonthly)
	}
	if _, err := json.Marshal(dueMonthly); err != nil {
		t.Fatalf("M-1 defense-in-depth: @monthly due failed JSON marshal: %v", err)
	}
}

func TestPhase5_3A_AnacronLowsAfterWindowBigDelaySafeIDsAndEnvPreservation(t *testing.T) {
	tmp := t.TempDir()
	tabPath := filepath.Join(tmp, "anacrontab")
	spoolDir := filepath.Join(tmp, "spool")
	if err := os.MkdirAll(spoolDir, 0o755); err != nil {
		t.Fatal(err)
	}

	tab := strings.Join([]string{
		"START_HOURS_RANGE=3-22",
		"START_HOURS_RANGE=secret-bad-value-should-not-echo",
		"RANDOM_DELAY=15",
		"RANDOM_DELAY=secret-delay-should-not-echo",
		"1 5 backup@home /bin/true",
		"1 10080 a..b /bin/true",
		"1 5 .. /bin/evil",
		"1 5 . /bin/evil",
		"1 5 a/b /bin/evil",
		"",
	}, "\n")
	if err := os.WriteFile(tabPath, []byte(tab), 0o600); err != nil {
		t.Fatal(err)
	}

	// After window (23:00 > 22:00): backup@home must project tomorrow 03:05 and note after window.
	nowAfter := time.Date(2026, time.June, 10, 23, 0, 0, 0, time.UTC)
	p := NewAnacronProvider(tabPath, spoolDir)
	p.nowFn = func() time.Time { return nowAfter }
	res, err := p.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("ListJobs failed: %v", err)
	}
	if len(res.Jobs) != 2 {
		t.Fatalf("expected backup@home and a..b accepted (and ., .., a/b rejected), got %+v", res.Jobs)
	}
	warnText := strings.Join(res.Warnings, "\n")
	if strings.Contains(warnText, "secret-bad-value") || strings.Contains(warnText, "secret-delay") {
		t.Fatalf("invalid env warnings must not echo raw env values: %v", res.Warnings)
	}

	byID := make(map[string]JobSpec, len(res.Jobs))
	for _, j := range res.Jobs {
		byID[j.ID] = j
	}
	jHome := byID["anacron:backup@home"]
	wantTomorrow := time.Date(2026, time.June, 11, 3, 5, 0, 0, time.UTC)
	if jHome.NextRun == nil || !jHome.NextRun.Equal(wantTomorrow) {
		t.Fatalf("after-window job expected NextRun=%v, got %v", wantTomorrow, jHome.NextRun)
	}
	if !strings.Contains(jHome.ScheduleLabel, "window 03-22") || !strings.Contains(jHome.ScheduleLabel, "+0-15m rand") || !strings.Contains(jHome.ScheduleLabel, "after window; projected 2026-06-11") {
		t.Fatalf("expected preserved window/random_delay and honest after-window label, got %q", jHome.ScheduleLabel)
	}

	// delay=10080 (7 days) lands on 2026-06-17, NOT today -> must NOT say "projected today"!
	jBigDelay := byID["anacron:a..b"]
	if strings.Contains(jBigDelay.ScheduleLabel, "projected today") || !strings.Contains(jBigDelay.ScheduleLabel, "projected 2026-06-17") {
		t.Fatalf("delay=10080 must not claim 'projected today', got %q", jBigDelay.ScheduleLabel)
	}

	// CarryOverStateFrom normalizes empty SpoolDir vs defaultAnacronSpoolDir.
	prev := NewAnacronProvider("", "")
	prev.everSucceeded = true
	nextNorm := NewAnacronProvider("", defaultAnacronSpoolDir)
	nextNorm.CarryOverStateFrom(prev)
	if !nextNorm.everSucceeded {
		t.Fatalf("CarryOverStateFrom must treat empty SpoolDir and defaultAnacronSpoolDir as equivalent")
	}
}

func TestPhase5_3A_AnacronProviderAutoDiscoveryEverSucceededGuardAndCarryOver(t *testing.T) {
	tmp := t.TempDir()

	// 1. Missing explicit file must fail loudly (not Unavailable).
	missing := filepath.Join(tmp, "does-not-exist")
	res, err := NewAnacronProvider(missing, "").ListJobs(context.Background())
	if err == nil || res.Unavailable {
		t.Fatalf("explicit missing anacrontab must error loudly, got res=%+v err=%v", res, err)
	}

	// 2. Auto-discovery lifecycle: absent -> Unavailable=true; present -> ok; removed -> hard error.
	autoFile := filepath.Join(tmp, "auto-anacrontab")
	p := NewAnacronProvider("", tmp)
	p.autoPath = autoFile
	resAbsent, err := p.ListJobs(context.Background())
	if err != nil || !resAbsent.Unavailable || len(resAbsent.Jobs) != 0 {
		t.Fatalf("auto missing anacrontab expected Unavailable=true err=nil, got res=%+v err=%v", resAbsent, err)
	}

	if err := os.WriteFile(autoFile, []byte("1 5 dup /bin/true\n1 5 dup /bin/true\nSTART_HOURS_RANGE=25-99\nRANDOM_DELAY=-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resPresent, err := p.ListJobs(context.Background())
	if err != nil || resPresent.Unavailable || len(resPresent.Jobs) != 2 {
		t.Fatalf("auto present anacrontab expected 2 jobs, got res=%+v err=%v", resPresent, err)
	}
	if resPresent.Jobs[0].ID != "anacron:dup" || resPresent.Jobs[1].ID != "anacron:dup#2" {
		t.Fatalf("expected duplicate job ID disambiguation, got %q and %q", resPresent.Jobs[0].ID, resPresent.Jobs[1].ID)
	}
	if len(resPresent.Warnings) < 2 {
		t.Fatalf("expected warnings for invalid START_HOURS_RANGE and RANDOM_DELAY, got %v", resPresent.Warnings)
	}

	if err := os.Remove(autoFile); err != nil {
		t.Fatal(err)
	}
	resGone, err := p.ListJobs(context.Background())
	if err == nil || resGone.Unavailable || !strings.Contains(err.Error(), "previously available") {
		t.Fatalf("disappearance after success must error loudly, got res=%+v err=%v", resGone, err)
	}

	// 3. CarryOverStateFrom preserves everSucceeded across RebuildProviders.
	rebuilt := NewAnacronProvider("", tmp)
	rebuilt.autoPath = autoFile
	rebuilt.CarryOverStateFrom(p)
	if resRebuilt, err := rebuilt.ListJobs(context.Background()); err == nil || resRebuilt.Unavailable {
		t.Fatalf("rebuilt provider with carried everSucceeded must still error on disappearance, got res=%+v err=%v", resRebuilt, err)
	}
	diff := NewAnacronProvider("/custom/anacrontab", tmp)
	diff.CarryOverStateFrom(p)
	if diff.everSucceeded {
		t.Fatalf("expected CarryOverStateFrom to ignore mismatched FilePath")
	}

	// 4. Oversized anacrontab (>512 KiB) must be refused cleanly.
	bigTab := filepath.Join(tmp, "big.anacrontab")
	bigData := strings.Repeat("# comment line padding\n", (maxAnacrontabBytes/20)+100)
	if err := os.WriteFile(bigTab, []byte(bigData), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAnacronProvider(bigTab, tmp).ListJobs(context.Background()); err == nil || !strings.Contains(err.Error(), "512 KiB") {
		t.Fatalf("expected 512 KiB cap refusal, got err=%v", err)
	}
}

func FuzzParseAnacrontab(f *testing.F) {
	f.Add("START_HOURS_RANGE=3-22\nRANDOM_DELAY=45\n1 5 cron.daily run-parts /etc/cron.daily\n")
	f.Add("@monthly 10 job.1 echo hello \\\n world\n")
	f.Add("1 5 ../bad /bin/true\n")
	f.Add("START_HOURS_RANGE=99-100\nRANDOM_DELAY=-5\n")
	now := time.Date(2026, time.June, 1, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 64*1024 {
			return
		}
		jobs, _ := ParseAnacrontabWithWarnings(input, "", now)
		for _, j := range jobs {
			if _, err := j.MarshalJSON(); err != nil {
				t.Fatalf("anacron JobSpec failed MarshalJSON: %v (job=%+v)", err, j)
			}
		}
	})
}
