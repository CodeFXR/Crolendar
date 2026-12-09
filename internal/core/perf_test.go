package core

import (
	"context"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoadLocationCachedBoundedAndInvalidNotCached(t *testing.T) {
	if loc, err := LoadLocationCached(""); err != nil || loc != time.UTC {
		t.Fatalf("empty tz: got (%v, %v), want (UTC, nil)", loc, err)
	}
	if loc, err := LoadLocationCached("UTC"); err != nil || loc != time.UTC {
		t.Fatalf("UTC tz: got (%v, %v), want (UTC, nil)", loc, err)
	}
	if loc, err := LoadLocationCached("Local"); err != nil || loc != time.Local {
		t.Fatalf("Local tz: got (%v, %v), want (Local, nil)", loc, err)
	}

	validZones := []string{"Etc/UTC", "America/Denver", "America/New_York", "Europe/London"}
	for _, z := range validZones {
		want, err := time.LoadLocation(z)
		if err != nil {
			t.Skipf("zone %q unavailable on host: %v", z, err)
		}
		got1, err := LoadLocationCached(z)
		if err != nil {
			t.Fatalf("LoadLocationCached(%q) error: %v", z, err)
		}
		got2, err := LoadLocationCached(z)
		if err != nil {
			t.Fatalf("LoadLocationCached(%q) second call error: %v", z, err)
		}
		if got1 != got2 {
			t.Fatalf("LoadLocationCached(%q) did not return cached pointer", z)
		}
		if got1.String() != want.String() {
			t.Fatalf("LoadLocationCached(%q) = %q, want %q", z, got1.String(), want.String())
		}
	}

	// Untrusted/invalid timezone names must error and never be cached.
	for i := 0; i < maxCachedLocations+50; i++ {
		bad := fmt.Sprintf("Bogus/Invalid_Zone_%d", i)
		if loc, err := LoadLocationCached(bad); err == nil || loc != nil {
			t.Fatalf("expected error for %q, got (%v, %v)", bad, loc, err)
		}
	}
	locationCacheMu.RLock()
	cacheLen := len(locationCache)
	_, hasBogus := locationCache["Bogus/Invalid_Zone_0"]
	locationCacheMu.RUnlock()
	if hasBogus {
		t.Fatalf("invalid timezone name was cached")
	}
	if cacheLen > maxCachedLocations {
		t.Fatalf("location cache exceeded cap %d: got %d", maxCachedLocations, cacheLen)
	}

	// Concurrent access under -race.
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				z := validZones[(id+i)%len(validZones)]
				if loc, err := LoadLocationCached(z); err != nil || loc == nil {
					t.Errorf("concurrent LoadLocationCached(%q) failed: %v", z, err)
				}
				_, _ = LoadLocationCached(fmt.Sprintf("Bogus/Race_%d_%d", id, i))
			}
		}(g)
	}
	wg.Wait()
}

func TestSanitizeTextASCIIFastPathEquivalence(t *testing.T) {
	cleanCases := []string{
		"cron",
		"ssh:ubuntu-lab",
		"America/Denver",
		"Daily Backup 02:30",
		"k8s:prod/batch/report-hourly",
	}
	for _, s := range cleanCases {
		if got := SanitizeText(s); got != s {
			t.Fatalf("SanitizeText(%q) = %q, want %q", s, got, s)
		}
	}
	// Clean ASCII strings must take the zero-allocation fast path.
	allocs := testing.AllocsPerRun(100, func() {
		_ = SanitizeText("ssh:rocky-lab/systemd:user:backup.timer")
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs for clean ASCII SanitizeText, got %v", allocs)
	}

	edgeCases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{" leading", "leading"},
		{"trailing ", "trailing"},
		{"two  spaces", "two spaces"},
		{"line1\nline2\tcol", "line1 line2 col"},
		{"\x1b[31mred\x1b[0m", "red"},
		{"\x1b]0;window title\x07ok", "ok"},
		{"\u009B31mc1\u009B0m", "c1"},
		{"del\x7fchar", "delchar"},
		{"bidi\u202Eoverride", "bidioverride"},
		{"\uFEFFbom", "bom"},
		{"join\u200Ckeep\u200Dhere", "join\u200Ckeep\u200Dhere"},
		{"日本語  job", "日本語 job"},
	}
	for _, tc := range edgeCases {
		if got := SanitizeText(tc.in); got != tc.want {
			t.Fatalf("SanitizeText(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestIndexRangePruningDSTAndDecisionBParity(t *testing.T) {
	denver, err := time.LoadLocation("America/Denver")
	if err != nil {
		t.Skipf("America/Denver unavailable: %v", err)
	}
	lordHowe, _ := time.LoadLocation("Australia/Lord_Howe")
	kiritimati, _ := time.LoadLocation("Pacific/Kiritimati")

	mustCron := func(id, expr, tz string, dur time.Duration, suspended bool) JobSpec {
		s, err := NewCronSchedule(expr, tz)
		if err != nil {
			t.Fatalf("NewCronSchedule(%q, %q): %v", expr, tz, err)
		}
		return JobSpec{
			ID:        id,
			Source:    "cron",
			Title:     id,
			Schedule:  s,
			TimeZone:  tz,
			Duration:  dur,
			Suspended: suspended,
		}
	}

	jobs := []JobSpec{
		mustCron("every-hour-utc", "15 * * * *", "Etc/UTC", 0, false),
		mustCron("ny-morning", "30 8 * * *", "America/New_York", 0, false),
		mustCron("denver-dst-230", "30 2 * * *", "America/Denver", 0, false),
		mustCron("denver-dst-130", "30 1 * * *", "America/Denver", 0, false),
		mustCron("weekly-wed", "0 14 * * 3", "Europe/London", 0, false),
		mustCron("monthly-15", "45 23 15 * *", "Etc/UTC", 0, false),
		mustCron("yearly-dec", "0 9 25 12 *", "Etc/UTC", 0, false),
		mustCron("suspended-min", "* * * * *", "Etc/UTC", 0, true),
		mustCron("duration-cross", "30 23 * * *", "America/Denver", 90*time.Minute, false),
	}

	// Verify IndexDayJobs against brute-force OccursOnDay across spring-forward and fall-back months.
	dayWindows := []struct {
		name    string
		start   time.Time
		numDays int
	}{
		{"denver-spring-forward", time.Date(2026, 3, 1, 0, 0, 0, 0, denver), 42},
		{"denver-fall-back", time.Date(2026, 10, 25, 0, 0, 0, 0, denver), 42},
	}
	for _, w := range dayWindows {
		gotGrid := IndexDayJobs(jobs, w.start, w.numDays)
		for d := 0; d < w.numDays; d++ {
			day := w.start.AddDate(0, 0, d)
			want := JobsForDay(jobs, day)
			if !reflect.DeepEqual(gotGrid[d], want) {
				t.Fatalf("%s day %s: IndexDayJobs len=%d != JobsForDay len=%d", w.name, day.Format("2006-01-02"), len(gotGrid[d]), len(want))
			}
		}
	}

	// Verify IndexHourGrid against brute-force OccursInHour across DST weeks (1h, 30m, skipped day).
	hourWindows := []struct {
		name    string
		start   time.Time
		numDays int
	}{
		{"denver-spring-week", time.Date(2026, 3, 8, 0, 0, 0, 0, denver), 7},
		{"denver-fall-week", time.Date(2026, 11, 1, 0, 0, 0, 0, denver), 7},
		{"denver-single-day", time.Date(2026, 3, 8, 0, 0, 0, 0, denver), 1},
	}
	if lordHowe != nil {
		hourWindows = append(hourWindows, struct {
			name    string
			start   time.Time
			numDays int
		}{"lord-howe-dst", time.Date(2026, 4, 4, 0, 0, 0, 0, lordHowe), 3})
	}
	if kiritimati != nil {
		hourWindows = append(hourWindows, struct {
			name    string
			start   time.Time
			numDays int
		}{"kiritimati-cross-dateline", time.Date(2026, 1, 14, 0, 0, 0, 0, kiritimati), 3})
		// Also verify zero-duration range pruning across Kiritimati's skipped 1994-12-31 day.
		zeroDurJobs := make([]JobSpec, 0, len(jobs))
		for _, j := range jobs {
			if j.Duration == 0 {
				zeroDurJobs = append(zeroDurJobs, j)
			}
		}
		skipStart := time.Date(1994, 12, 30, 0, 0, 0, 0, kiritimati)
		gotSkip := IndexHourGrid(zeroDurJobs, skipStart, 3)
		for d := 0; d < 3; d++ {
			day := skipStart.AddDate(0, 0, d)
			for h := 0; h < 24; h++ {
				wt, ok := WallHourTime(day, h)
				if !ok {
					continue
				}
				want := JobsForHour(zeroDurJobs, wt)
				if !reflect.DeepEqual(gotSkip[d][h], want) {
					t.Fatalf("kiritimati-skip-day d=%d day %s hour %d: IndexHourGrid=%v != JobsForHour=%v", d, day.Format("2006-01-02"), h, gotSkip[d][h], want)
				}
			}
		}
	}
	for _, w := range hourWindows {
		gotGrid := IndexHourGrid(jobs, w.start, w.numDays)
		for d := 0; d < w.numDays; d++ {
			day := w.start.AddDate(0, 0, d)
			for h := 0; h < 24; h++ {
				wt, ok := WallHourTime(day, h)
				if !ok {
					if len(gotGrid[d][h]) != 0 {
						t.Fatalf("%s day %d hour %d nonexistent wall hour had %d jobs", w.name, d, h, len(gotGrid[d][h]))
					}
					continue
				}
				want := JobsForHour(jobs, wt)
				if !reflect.DeepEqual(gotGrid[d][h], want) {
					t.Fatalf("%s day %s hour %d: IndexHourGrid=%v != JobsForHour=%v", w.name, day.Format("2006-01-02"), h, gotGrid[d][h], want)
				}
			}
		}
	}
}

type countingProvider struct {
	name  string
	jobs  []JobSpec
	gate  <-chan struct{}
	calls atomic.Int32
}

func (p *countingProvider) Name() string { return p.name }

func (p *countingProvider) ListJobs(ctx context.Context) (ProviderResult, error) {
	p.calls.Add(1)
	if p.gate != nil {
		select {
		case <-p.gate:
		case <-ctx.Done():
			return ProviderResult{}, ctx.Err()
		}
	}
	return ProviderResult{Jobs: p.jobs}, nil
}

type countingEnricher struct {
	calls atomic.Int32
}

func (e *countingEnricher) EnrichJobs(_ context.Context, jobs []JobSpec) ([]JobSpec, HistorySummary) {
	e.calls.Add(1)
	out := make([]JobSpec, len(jobs))
	copy(out, jobs)
	for i := range out {
		if out[i].Source == "cron" {
			out[i].Duration = 42 * time.Second
			out[i].LastRun = &RunRecord{
				Start:    time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
				Duration: 42 * time.Second,
				Outcome:  RunOutcomeSuccess,
			}
		}
	}
	return out, HistorySummary{Availability: HistoryAvailable}
}

func TestProviderLoaderLoadProgressive(t *testing.T) {
	sched, err := NewCronSchedule("0 * * * *", "Etc/UTC")
	if err != nil {
		t.Fatalf("NewCronSchedule: %v", err)
	}
	gate := make(chan struct{})
	localProv := &countingProvider{
		name: "cron",
		jobs: []JobSpec{{ID: "local-1", Title: "Local Job", Schedule: sched, TimeZone: "Etc/UTC"}},
	}
	remoteProv := &countingProvider{
		name: "ssh:rocky-lab",
		jobs: []JobSpec{{ID: "remote-1", Title: "Remote Job", Schedule: sched, TimeZone: "Etc/UTC"}},
		gate: gate,
	}
	enricher := &countingEnricher{}
	loader := NewProviderLoaderWithHistory([]JobProvider{localProv, remoteProv}, enricher)

	partialCh := make(chan ProviderLoadResult, 1)
	doneCh := make(chan ProviderLoadResult, 1)

	go func() {
		res := loader.LoadProgressive(context.Background(), func(partial ProviderLoadResult) {
			partialCh <- partial
		})
		doneCh <- res
	}()

	// Local partial result must arrive BEFORE remote gate is released.
	select {
	case partial := <-partialCh:
		if len(partial.Jobs) != 1 || partial.Jobs[0].ID != "local-1" {
			t.Fatalf("expected 1 local job in partial result, got %+v", partial.Jobs)
		}
		if partial.Jobs[0].LastRun == nil || partial.Jobs[0].Duration != 42*time.Second {
			t.Fatalf("expected local job in partial result to be enriched, got dur=%v lastRun=%+v", partial.Jobs[0].Duration, partial.Jobs[0].LastRun)
		}
		if partial.History.Availability != HistoryAvailable {
			t.Fatalf("expected HistoryAvailable in partial, got %q", partial.History.Availability)
		}
	case <-time.After(2 * time.Second):
		close(gate)
		t.Fatalf("timed out waiting for partial local result while remote was blocked")
	}

	// Release remote and verify full merged result without duplicate provider or enricher runs.
	close(gate)
	final := <-doneCh
	if len(final.Jobs) != 2 {
		t.Fatalf("expected 2 merged jobs in final result, got %d", len(final.Jobs))
	}
	if final.Jobs[0].ID != "local-1" || final.Jobs[0].Duration != 42*time.Second || final.Jobs[0].LastRun == nil {
		t.Fatalf("expected enriched local job preserved in final result, got %+v", final.Jobs[0])
	}
	if final.Jobs[1].ID != "remote-1" || final.Jobs[1].Source != "ssh:rocky-lab" {
		t.Fatalf("expected remote job in slot order, got %+v", final.Jobs[1])
	}
	if final.History.Availability != HistoryAvailable {
		t.Fatalf("expected HistoryAvailable in final, got %q", final.History.Availability)
	}
	if got := localProv.calls.Load(); got != 1 {
		t.Fatalf("expected local provider called once, got %d", got)
	}
	if got := remoteProv.calls.Load(); got != 1 {
		t.Fatalf("expected remote provider called once, got %d", got)
	}
	if got := enricher.calls.Load(); got != 1 {
		t.Fatalf("expected enricher called once (no double enrichment), got %d", got)
	}
}

func TestProviderLoaderLoadProgressiveCancelClean(t *testing.T) {
	gate := make(chan struct{})
	defer close(gate)
	localProv := &countingProvider{name: "cron"}
	remoteProv := &countingProvider{name: "ssh:hung-host", gate: gate}
	loader := NewProviderLoader([]JobProvider{localProv, remoteProv})

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()
	res := loader.LoadProgressive(ctx, func(ProviderLoadResult) {})
	if len(res.Statuses) != 2 || res.Statuses[1].Err == nil {
		t.Fatalf("expected remote provider error on cancel, got %+v", res.Statuses)
	}
}

func makeSoakBenchJobs(b *testing.B, count int) []JobSpec {
	b.Helper()
	tzs := []string{"Etc/UTC", "America/Denver", "Europe/London", "America/New_York"}
	jobs := make([]JobSpec, 0, count)
	for i := 0; i < count; i++ {
		tz := tzs[i%len(tzs)]
		var expr string
		switch i % 6 {
		case 0:
			expr = fmt.Sprintf("%d * * * *", i%60)
		case 1:
			expr = fmt.Sprintf("%d %d * * *", i%60, i%24)
		case 2:
			expr = fmt.Sprintf("%d %d * * %d", i%60, i%24, i%7)
		case 3:
			expr = fmt.Sprintf("*/%d * * * *", 5+(i%4)*5)
		case 4:
			expr = fmt.Sprintf("%d %d %d * *", i%60, i%24, 1+(i%28))
		default:
			expr = "* * * * *"
		}
		sched, err := NewCronSchedule(expr, tz)
		if err != nil {
			b.Fatalf("NewCronSchedule(%q, %q): %v", expr, tz, err)
		}
		jobs = append(jobs, JobSpec{
			ID:       fmt.Sprintf("job-%03d", i),
			Source:   "ssh:ubuntu-lab",
			Title:    fmt.Sprintf("soak-job-%03d", i),
			Schedule: sched,
			TimeZone: tz,
		})
	}
	return jobs
}

func BenchmarkIndexDayJobs550Jobs(b *testing.B) {
	jobs := makeSoakBenchJobs(b, 550)
	denver, err := time.LoadLocation("America/Denver")
	if err != nil {
		denver = time.UTC
	}
	start := time.Date(2026, 12, 6, 0, 0, 0, 0, denver)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = IndexDayJobs(jobs, start, 42)
	}
}

func BenchmarkIndexWeekHourSlots550Jobs(b *testing.B) {
	jobs := makeSoakBenchJobs(b, 550)
	denver, err := time.LoadLocation("America/Denver")
	if err != nil {
		denver = time.UTC
	}
	start := time.Date(2026, 12, 6, 0, 0, 0, 0, denver)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = IndexWeekHourSlots(jobs, start)
	}
}

func BenchmarkIndexDayHourSlots550Jobs(b *testing.B) {
	jobs := makeSoakBenchJobs(b, 550)
	denver, err := time.LoadLocation("America/Denver")
	if err != nil {
		denver = time.UTC
	}
	day := time.Date(2026, 12, 8, 0, 0, 0, 0, denver)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = IndexDayHourSlots(jobs, day)
	}
}
