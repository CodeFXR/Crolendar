package core

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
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
	wantDaily := time.Date(2026, time.February, 15, 3, 5, 0, 0, time.UTC)
	if daily.NextRun == nil || !daily.NextRun.Equal(wantDaily) {
		t.Fatalf("cron.daily NextRun=%v want %v", daily.NextRun, wantDaily)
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
	wantWeekly := time.Date(2026, time.February, 15, 3, 10, 0, 0, time.UTC)
	if weekly.NextRun == nil || !weekly.NextRun.Equal(wantWeekly) {
		t.Fatalf("cron.weekly overdue projected NextRun=%v want %v", weekly.NextRun, wantWeekly)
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
	wantNoSpool := time.Date(2026, time.February, 15, 3, 15, 0, 0, time.UTC)
	if noSpool.NextRun == nil || !noSpool.NextRun.Equal(wantNoSpool) {
		t.Fatalf("no.spool NextRun=%v want %v", noSpool.NextRun, wantNoSpool)
	}
	if noSpool.LastRun != nil {
		t.Fatalf("no.spool must have nil LastRun when spool file is absent, got %+v", noSpool.LastRun)
	}
	if !strings.Contains(noSpool.ScheduleLabel, "no spool; projected today") {
		t.Fatalf("no.spool expected honest no-spool label, got %q", noSpool.ScheduleLabel)
	}
}

func TestPhase5_3A_AnacronProviderSecuritySymlinkFIFOUnreadableSpoolAndCapBeforeWork(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink/FIFO tests skipped on Windows")
	}
	tmp := t.TempDir()

	// 1. Symlinked anacrontab must be refused.
	realTab := filepath.Join(tmp, "real.anacrontab")
	if err := os.WriteFile(realTab, []byte("1 5 daily /bin/true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symTab := filepath.Join(tmp, "sym.anacrontab")
	if err := os.Symlink(realTab, symTab); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAnacronProvider(symTab, tmp).ListJobs(context.Background()); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected symlinked anacrontab refusal, got err=%v", err)
	}

	// 2. FIFO as anacrontab must be refused without blocking.
	fifoTab := filepath.Join(tmp, "fifo.anacrontab")
	if err := syscall.Mkfifo(fifoTab, 0o600); err != nil {
		t.Fatalf("mkfifo failed: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := NewAnacronProvider(fifoTab, tmp).ListJobs(ctx); err == nil || !strings.Contains(strings.ToLower(err.Error()), "non-regular") {
		t.Fatalf("expected non-regular refusal on FIFO anacrontab without hang, got err=%v", err)
	}

	// 3. Symlinked spool file and FIFO spool file must be refused cleanly with warning,
	//    without hanging or failing the whole load.
	spoolDir := filepath.Join(tmp, "spool")
	if err := os.MkdirAll(spoolDir, 0o755); err != nil {
		t.Fatal(err)
	}
	targetSpool := filepath.Join(tmp, "outside")
	if err := os.WriteFile(targetSpool, []byte("20260101\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetSpool, filepath.Join(spoolDir, "symjob")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(spoolDir, "fifojob"), 0o600); err != nil {
		t.Fatal(err)
	}
	tab2 := filepath.Join(tmp, "tab2")
	if err := os.WriteFile(tab2, []byte("1 5 symjob /bin/true\n1 5 fifojob /bin/true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p2 := NewAnacronProvider(tab2, spoolDir)
	p2.nowFn = func() time.Time { return time.Date(2026, 2, 15, 10, 0, 0, 0, time.UTC) }
	res2, err := p2.ListJobs(ctx)
	if err != nil {
		t.Fatalf("hostile spool files must warn non-fatally, got err=%v", err)
	}
	if len(res2.Jobs) != 2 {
		t.Fatalf("expected 2 jobs with hostile spool fallback, got %d", len(res2.Jobs))
	}
	for _, j := range res2.Jobs {
		if j.LastRun != nil {
			t.Fatalf("hostile spool for %s must not populate LastRun: %+v", j.ID, j.LastRun)
		}
		if !strings.Contains(j.ScheduleLabel, "spool unreadable") {
			t.Fatalf("expected spool unreadable label for %s, got %q", j.ID, j.ScheduleLabel)
		}
	}
	if len(res2.Warnings) < 2 {
		t.Fatalf("expected warnings for symlink + FIFO spool files, got %v", res2.Warnings)
	}

	// 4. Cap-before-work: >500 entries stops at 500 BEFORE touching entry #501's FIFO spool!
	capSpool := filepath.Join(tmp, "cap-spool")
	if err := os.MkdirAll(capSpool, 0o755); err != nil {
		t.Fatal(err)
	}
	// Plant a symlink spool on job501 so if the parser probed past cap, a symlink warning would appear.
	if err := os.Symlink(targetSpool, filepath.Join(capSpool, "job501")); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for i := 1; i <= maxAnacronJobs+5; i++ {
		fmt.Fprintf(&b, "1 5 job%03d /bin/true\n", i)
	}
	capTab := filepath.Join(tmp, "cap.anacrontab")
	if err := os.WriteFile(capTab, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	capRes, err := NewAnacronProvider(capTab, capSpool).ListJobs(ctx)
	if err != nil {
		t.Fatalf("cap test failed: %v", err)
	}
	if len(capRes.Jobs) != maxAnacronJobs {
		t.Fatalf("expected exactly %d jobs at cap, got %d", maxAnacronJobs, len(capRes.Jobs))
	}
	for _, w := range capRes.Warnings {
		if strings.Contains(w, "job501") {
			t.Fatalf("cap-before-work violated: probed spool for entry past cap: %v", capRes.Warnings)
		}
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
