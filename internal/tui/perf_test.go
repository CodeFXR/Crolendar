package tui

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"
	tea "github.com/charmbracelet/bubbletea"
)

func TestTUIRenderCacheInvalidationAndParity(t *testing.T) {
	denver, err := time.LoadLocation("America/Denver")
	if err != nil {
		denver = time.UTC
	}
	mustCron := func(id, source, owner, expr, tz string) core.JobSpec {
		s, err := core.NewCronSchedule(expr, tz)
		if err != nil {
			t.Fatalf("NewCronSchedule: %v", err)
		}
		return core.JobSpec{
			ID:       id,
			Source:   source,
			Owner:    owner,
			Title:    id,
			Schedule: s,
			TimeZone: tz,
		}
	}

	jobs := []core.JobSpec{
		mustCron("local-backup", "cron", "user", "0 9 * * *", "America/Denver"),
		mustCron("sys-maint", "systemd", "system", "0 4 * * *", "Etc/UTC"),
		mustCron("remote-web", "ssh:rocky-lab", "user", "30 14 * * *", "America/New_York"),
		mustCron("jan-only", "cron", "user", "0 10 15 1 *", "Etc/UTC"),
	}

	cursor := time.Date(2026, 12, 8, 10, 0, 0, 0, denver)
	makeReady := func(withCache bool) Model {
		m := newModel(jobs)
		if !withCache {
			m.view.cache = nil
		}
		m.view.cursor = cursor
		next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
		return next.(Model)
	}

	mCached := makeReady(true)
	mUncached := makeReady(false)

	// 1. Byte-identical output across Agenda, Month, Week, and Day (cold and warm cache).
	for _, st := range []sessionState{viewAgenda, viewMonth, viewWeek, viewDay} {
		mCached = mCached.switchView(st, false)
		mUncached = mUncached.switchView(st, false)
		v1 := mCached.View()
		v2 := mCached.View()
		vUncached := mUncached.View()
		if v1 != vUncached || v2 != vUncached {
			t.Fatalf("view %s mismatch between cached and uncached output", st)
		}
	}

	// 2. Moving cursor within same month hits agenda cache; paging to next month invalidates.
	mCached = mCached.switchView(viewAgenda, false)
	_ = mCached.View()
	mCached.view.focusGrid = true
	next, _ := mCached.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	mCached = next.(Model)
	mUncached = mUncached.switchView(viewAgenda, false)
	mUncached.view.focusGrid = true
	nextU, _ := mUncached.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	mUncached = nextU.(Model)
	if mCached.View() != mUncached.View() {
		t.Fatalf("agenda cursor move within month diverged from uncached output")
	}

	next, _ = mCached.Update(tea.KeyMsg{Type: tea.KeyPgDown})
	mCached = next.(Model)
	nextU, _ = mUncached.Update(tea.KeyMsg{Type: tea.KeyPgDown})
	mUncached = nextU.(Model)
	if mCached.View() != mUncached.View() {
		t.Fatalf("agenda month page-down diverged from uncached output")
	}

	// 3. Filter toggles (s, f, g, 0) invalidate cache immediately.
	for _, k := range []rune{'s', 'f', 'g', '0'} {
		next, _ = mCached.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{k}})
		mCached = next.(Model)
		nextU, _ = mUncached.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{k}})
		mUncached = nextU.(Model)
		if mCached.View() != mUncached.View() {
			t.Fatalf("after filter key %q cached output diverged from uncached", string(k))
		}
	}

	// 4. Reload invalidates cache (dataGen bump) even when job count is unchanged.
	mCached = mCached.switchView(viewWeek, false)
	_ = mCached.View()
	replaced := []core.JobSpec{
		mustCron("replaced-1", "cron", "user", "0 2 * * *", "America/Denver"),
		mustCron("replaced-2", "cron", "user", "0 3 * * *", "America/Denver"),
		mustCron("replaced-3", "cron", "user", "0 4 * * *", "America/Denver"),
		mustCron("replaced-4", "cron", "user", "0 5 * * *", "America/Denver"),
	}
	res := core.ProviderLoadResult{
		Jobs:     replaced,
		Statuses: []core.ProviderStatus{{Name: "cron", Kind: core.SourceKindLocal, Count: 4}},
	}
	next, _ = mCached.Update(providersLoadedMsg{gen: mCached.view.loadGen, result: res})
	mCached = next.(Model)
	if !strings.Contains(mCached.View(), "replaced-1") || strings.Contains(mCached.View(), "local-backup") {
		t.Fatalf("expected week view cache to invalidate after reload with same job count")
	}
}

type gatedStubProvider struct {
	name string
	jobs []core.JobSpec
	gate <-chan struct{}
}

func (p *gatedStubProvider) Name() string { return p.name }

func (p *gatedStubProvider) ListJobs(ctx context.Context) (core.ProviderResult, error) {
	if p.gate != nil {
		select {
		case <-p.gate:
		case <-ctx.Done():
			return core.ProviderResult{}, ctx.Err()
		}
	}
	return core.ProviderResult{Jobs: p.jobs}, nil
}

func TestTUIProgressiveStartupShowsLocalBeforeRemoteFinishes(t *testing.T) {
	sched, err := core.NewCronSchedule("0 9 * * *", "Etc/UTC")
	if err != nil {
		t.Fatalf("NewCronSchedule: %v", err)
	}
	gate := make(chan struct{})
	localProv := &gatedStubProvider{
		name: "cron",
		jobs: []core.JobSpec{{ID: "local-1", Title: "Local Canary", Schedule: sched, TimeZone: "Etc/UTC"}},
	}
	remoteProv := &gatedStubProvider{
		name: "ssh:rocky-lab",
		jobs: []core.JobSpec{{ID: "remote-1", Title: "Remote Rocky", Schedule: sched, TimeZone: "Etc/UTC"}},
		gate: gate,
	}

	m := newModelWithProviders(nil, []core.JobProvider{localProv, remoteProv})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = next.(Model)

	// Run cold progressive command: must deliver partial local result while remote is still blocked.
	cmd := loadProvidersProgressiveCmd(m.appCtx, m.app.ProviderLoader, m.view.loadGen)
	msg1 := cmd()
	pMsg, ok := msg1.(providersLoadedMsg)
	if !ok || !pMsg.partial || pMsg.nextCh == nil {
		close(gate)
		t.Fatalf("expected partial providersLoadedMsg while remote is blocked, got %+v", msg1)
	}

	next, followCmd := m.Update(pMsg)
	m = next.(Model)
	if !m.view.loading || !m.view.loadingRemote {
		close(gate)
		t.Fatalf("expected loading=true and loadingRemote=true after partial emit, got loading=%v remote=%v", m.view.loading, m.view.loadingRemote)
	}
	if len(m.app.Jobs) != 1 || m.app.Jobs[0].Title != "Local Canary" {
		close(gate)
		t.Fatalf("expected local job visible immediately, got %+v", m.app.Jobs)
	}
	if !strings.Contains(m.View(), "Loading remote sources...") {
		close(gate)
		t.Fatalf("expected footer to show 'Loading remote sources...' during progressive load")
	}
	if followCmd == nil {
		close(gate)
		t.Fatalf("expected follow-up cmd to await final provider result")
	}

	// Release remote and consume final message.
	close(gate)
	msg2 := followCmd()
	fMsg, ok := msg2.(providersLoadedMsg)
	if !ok || fMsg.partial {
		t.Fatalf("expected final non-partial providersLoadedMsg, got %+v", msg2)
	}
	next, endCmd := m.Update(fMsg)
	m = next.(Model)
	if endCmd != nil {
		t.Fatalf("expected nil follow-up cmd after final load")
	}
	if m.view.loading || m.view.loadingRemote {
		t.Fatalf("expected loading cleared after final load, got loading=%v remote=%v", m.view.loading, m.view.loadingRemote)
	}
	if len(m.app.Jobs) != 2 {
		t.Fatalf("expected 2 merged jobs after final load, got %d", len(m.app.Jobs))
	}
	if strings.Contains(m.View(), "Loading remote sources...") {
		t.Fatalf("expected loading banner cleared after final load")
	}
}

func makeSoakBenchModel(b *testing.B, withCache bool) Model {
	b.Helper()
	tzs := []string{"Etc/UTC", "America/Denver", "Europe/London", "America/New_York"}
	jobs := make([]core.JobSpec, 0, 550)
	for i := 0; i < 550; i++ {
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
		sched, err := core.NewCronSchedule(expr, tz)
		if err != nil {
			b.Fatalf("NewCronSchedule: %v", err)
		}
		src := "ssh:ubuntu-lab"
		if i < 120 {
			src = "systemd"
		} else if i < 200 {
			src = "ssh:rocky-lab"
		}
		jobs = append(jobs, core.JobSpec{
			ID:       fmt.Sprintf("job-%03d", i),
			Source:   src,
			Title:    fmt.Sprintf("soak-job-%03d", i),
			Schedule: sched,
			TimeZone: tz,
		})
	}
	m := newModel(jobs)
	if !withCache {
		m.view.cache = nil
	}
	denver, err := time.LoadLocation("America/Denver")
	if err != nil {
		denver = time.UTC
	}
	m.view.cursor = time.Date(2026, 12, 8, 10, 0, 0, 0, denver)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 140, Height: 44})
	return next.(Model)
}

func BenchmarkSoak550JobsViews(b *testing.B) {
	b.Run("AgendaView", func(b *testing.B) {
		m := makeSoakBenchModel(b, true)
		m = m.switchView(viewAgenda, false)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = m.View()
		}
	})
	b.Run("AgendaView_Uncached", func(b *testing.B) {
		m := makeSoakBenchModel(b, false)
		m = m.switchView(viewAgenda, false)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = m.View()
		}
	})
	b.Run("MonthView", func(b *testing.B) {
		m := makeSoakBenchModel(b, true)
		m = m.switchView(viewMonth, false)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = m.View()
		}
	})
	b.Run("SwitchToWeekView", func(b *testing.B) {
		m := makeSoakBenchModel(b, true)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			m = m.switchView(viewWeek, false)
			_ = m.View()
		}
	})
	b.Run("SwitchToWeekView_Uncached", func(b *testing.B) {
		m := makeSoakBenchModel(b, false)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			m = m.switchView(viewWeek, false)
			_ = m.View()
		}
	})
	b.Run("SwitchToDayView", func(b *testing.B) {
		m := makeSoakBenchModel(b, true)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			m = m.switchView(viewDay, false)
			_ = m.View()
		}
	})
	b.Run("RapidViewCycle_1_2_3_4", func(b *testing.B) {
		m := makeSoakBenchModel(b, true)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			m = m.switchView(viewAgenda, false)
			_ = m.View()
			m = m.switchView(viewMonth, false)
			_ = m.View()
			m = m.switchView(viewWeek, false)
			_ = m.View()
			m = m.switchView(viewDay, false)
			_ = m.View()
		}
	})
}
