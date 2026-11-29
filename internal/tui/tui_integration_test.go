package tui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"crolendar/internal/core"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

type stubTUIProvider struct {
	name      string
	items     []core.JobItem
	warnings  []string
	err       error
	panicLoad bool
	panicName bool
}

func (s stubTUIProvider) Name() string {
	if s.panicName {
		panic("boom in name")
	}
	return s.name
}

func (s stubTUIProvider) Load(ctx context.Context) ([]core.JobItem, error) {
	if s.panicLoad {
		panic("boom in load")
	}
	return s.items, s.err
}

func (s stubTUIProvider) LoadWithWarnings(ctx context.Context) ([]core.JobItem, []string, error) {
	items, err := s.Load(ctx)
	return items, s.warnings, err
}

func privateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatalf("chmod private temp dir: %v", err)
		}
	}
	return dir
}

func TestBubbleTeaSettingsPersistenceCorruptGuardAndReload(t *testing.T) {
	dir := privateTempDir(t)
	cfgPath := filepath.Join(dir, "crolendar", "config.json")
	store, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatalf("NewConfigStore failed: %v", err)
	}

	prov := stubTUIProvider{
		name: "cron",
		items: []core.JobItem{
			{ID: "cron-job1", Title: "/usr/local/bin/backup.sh", ScheduleLabel: "0 2 * * *", Color: "#0052D4"},
		},
	}

	// 1. Start model, load provider, edit Alias + Color in Settings, persist to disk.
	m := newModelWithProviders(nil, []core.JobProvider{prov})
	m.app.AttachConfigStore(store)
	m.view.width, m.view.height, m.view.ready = 100, 30, true

	loadedMsg := loadProvidersCmd(context.Background(), m.app.ProviderLoader, m.view.loadGen)()
	next, _ := m.Update(loadedMsg)
	m = next.(Model)

	m = m.switchView(viewSettings, false)
	m.view.focusGrid = true
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	m.view.input.SetValue("Nightly Backup")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	m.view.input.SetValue("#12ab34")
	next, saveCmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if saveCmd == nil {
		t.Fatalf("expected saveConfigCmd to be returned when ConfigStore is attached")
	}
	savedMsg := saveCmd()
	next, _ = m.Update(savedMsg)
	m = next.(Model)
	if m.view.settingsError != "" || m.view.settingsNotice != "Saved settings" || len(m.app.ConfigWarnings) != 0 {
		t.Fatalf("expected clean Saved settings notice and cleared warnings, got err=%q notice=%q warns=%v", m.view.settingsError, m.view.settingsNotice, m.app.ConfigWarnings)
	}

	// 1b. Quit-before-cmd-starts durability: save in Settings, skip saveCmd, CloseAndFlush persists.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	m.view.input.SetValue("Immediate Quit Save")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	m.view.input.SetValue("#654321")
	next, unrunCmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if unrunCmd == nil {
		t.Fatalf("expected save cmd")
	}
	if err := store.CloseAndFlush(); err != nil {
		t.Fatalf("CloseAndFlush failed: %v", err)
	}
	flushedData, _, err := store.Load()
	if err != nil {
		t.Fatalf("Load after CloseAndFlush failed: %v", err)
	}
	if got := flushedData[core.JobKey{Source: "cron", ID: "cron-job1"}]; got.Alias != "Immediate Quit Save" || got.Color != "#654321" {
		t.Fatalf("expected CloseAndFlush to persist unrun enqueued edit, got %+v", got)
	}

	// 2. Restart brand-new model pointing at same ConfigStore and reload provider.
	store2, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatalf("second NewConfigStore failed: %v", err)
	}
	m2 := newModelWithProviders(nil, []core.JobProvider{prov})
	m2.app.AttachConfigStore(store2)
	loadedMsg2 := loadProvidersCmd(context.Background(), m2.app.ProviderLoader, m2.view.loadGen)()
	next2, _ := m2.Update(loadedMsg2)
	m2 = next2.(Model)

	eff := m2.app.EffectiveJob(m2.app.Jobs[0])
	if eff.DisplayName() != "Immediate Quit Save" || eff.DisplayColor() != "#654321" {
		t.Fatalf("expected persisted Alias/Color after restart+reload, got name=%q color=%q", eff.DisplayName(), eff.DisplayColor())
	}

	// 3. Corrupt config on startup must NOT be overwritten when user saves in Settings.
	corruptPath := filepath.Join(dir, "corrupt.json")
	corruptContent := `{"version": 1, "overrides": [broken`
	if err := os.WriteFile(corruptPath, []byte(corruptContent), 0o600); err != nil {
		t.Fatalf("write corrupt.json failed: %v", err)
	}
	corruptStore, err := core.NewConfigStore(corruptPath)
	if err != nil {
		t.Fatalf("NewConfigStore corrupt failed: %v", err)
	}
	mc := newModelWithProviders(nil, []core.JobProvider{prov})
	mc.app.AttachConfigStore(corruptStore)
	if !mc.app.ConfigLoadFailed || mc.app.ConfigErr == "" {
		t.Fatalf("expected ConfigLoadFailed=true on corrupt JSON")
	}
	mc.view.width, mc.view.height, mc.view.ready = 100, 30, true
	loadedCorrupt := loadProvidersCmd(context.Background(), mc.app.ProviderLoader, mc.view.loadGen)()
	nextC, _ := mc.Update(loadedCorrupt)
	mc = nextC.(Model)
	mc = mc.switchView(viewSettings, false)
	mc.view.focusGrid = true
	if view := renderSettingsView(mc, 79, 28); !strings.Contains(view, "config error:") {
		t.Fatalf("expected Settings banner to show config error, got:\n%s", view)
	}
	if footer := mc.renderFooter(); !strings.Contains(footer, "config error:") {
		t.Fatalf("expected footer to show config error, got:\n%s", footer)
	}
	nextC, _ = mc.Update(tea.KeyMsg{Type: tea.KeyEnter})
	mc = nextC.(Model)
	mc.view.input.SetValue("Temp Edit")
	nextC, _ = mc.Update(tea.KeyMsg{Type: tea.KeyEnter})
	mc = nextC.(Model)
	mc.view.input.SetValue("#abcdef")
	nextC, cmdC := mc.Update(tea.KeyMsg{Type: tea.KeyEnter})
	mc = nextC.(Model)
	if cmdC != nil {
		t.Fatalf("expected nil saveCmd when ConfigLoadFailed is true")
	}
	afterCorrupt, _ := os.ReadFile(corruptPath)
	if string(afterCorrupt) != corruptContent {
		t.Fatalf("corrupt config file was overwritten: got %q", string(afterCorrupt))
	}
}

func TestBubbleTeaAsyncProviderRefreshAndBoundedErrorViews(t *testing.T) {
	providers := []core.JobProvider{
		stubTUIProvider{
			name:     "cron",
			warnings: []string{"line 4: skipped malformed cron entry"},
			items: []core.JobItem{
				{ID: "", Title: "DropEmptyID"},
				{ID: "a#2", Source: "spoofed", Title: "ExistingHash2"},
				{ID: "a", Title: "FirstA"},
				{ID: "a", Title: "SecondA"},
			},
		},
		stubTUIProvider{
			name: "k8s",
			err:  errors.New("cluster unreachable"),
		},
		stubTUIProvider{
			name:      "broken",
			panicLoad: true,
		},
		stubTUIProvider{
			panicName: true,
		},
	}

	res := core.LoadProviders(context.Background(), providers)
	m := newModelWithProviders(nil, providers)
	if !m.view.loading || m.Init() == nil {
		t.Fatalf("expected loading=true and non-nil Init batch with providers")
	}
	next, _ := m.Update(tea.WindowSizeMsg{Width: 44, Height: 14})
	m = next.(Model)

	next, _ = m.Update(providersLoadedMsg{gen: 1, result: res})
	m = next.(Model)
	if m.view.loading || len(m.app.Jobs) != 3 {
		t.Fatalf("expected 3 loaded jobs after gen 1, loading=%v len=%d", m.view.loading, len(m.app.Jobs))
	}

	firstKey := m.app.Jobs[1].Key()
	m.app.Overrides[firstKey] = core.JobOverride{Alias: "Pinned", HasAlias: true, Color: "#112233"}
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	m = next.(Model)
	if !m.view.loading || cmd == nil || m.view.loadGen != 2 {
		t.Fatalf("expected 'r' to start reload gen 2, loading=%v gen=%d cmd=%v", m.view.loading, m.view.loadGen, cmd != nil)
	}
	next, _ = m.Update(providersLoadedMsg{gen: 1, result: core.ProviderLoadResult{}})
	m = next.(Model)
	if !m.view.loading || len(m.app.Jobs) != 3 {
		t.Fatalf("expected stale gen 1 ignored during gen 2 load")
	}

	next, _ = m.Update(providersLoadedMsg{gen: 2, result: core.ProviderLoadResult{
		Jobs: []core.JobItem{{ID: "sys-1", Source: "systemd", Title: "Timer One"}},
		Statuses: []core.ProviderStatus{
			{Name: "cron", Err: errors.New("crontab unavailable")},
			{Name: "systemd", Count: 1},
		},
	}})
	m = next.(Model)
	if len(m.app.Jobs) != 4 {
		t.Fatalf("expected 1 new systemd job + 3 retained cron jobs on partial reload failure, got %d", len(m.app.Jobs))
	}
	foundPinned := false
	for _, j := range m.app.Jobs {
		if j.Key() == firstKey {
			eff := m.app.EffectiveJob(j)
			if eff.DisplayName() == "Pinned" && eff.Color == "#112233" {
				foundPinned = true
			}
		}
	}
	if !foundPinned {
		t.Fatalf("expected override preserved on retained cron job across partial reload error")
	}
	out := m.View()
	if lipgloss.Width(out) > 44 || lipgloss.Height(out) > 14 {
		t.Fatalf("provider error footer overflowed 44x14: got %dx%d", lipgloss.Width(out), lipgloss.Height(out))
	}
	if !strings.Contains(ansi.Strip(out), "cron") {
		t.Fatalf("expected provider error indicator in footer, got:\n%s", ansi.Strip(out))
	}

	next, _ = m.Update(providersLoadedMsg{gen: 2, result: core.ProviderLoadResult{
		Jobs:     res.Jobs,
		Statuses: res.Statuses[:1],
	}})
	m = next.(Model)
	m = m.switchView(viewSettings, false)
	outWarn := m.View()
	if lipgloss.Width(outWarn) > 44 || lipgloss.Height(outWarn) > 14 {
		t.Fatalf("warning Settings view overflowed 44x14: got %dx%d", lipgloss.Width(outWarn), lipgloss.Height(outWarn))
	}
	if !strings.Contains(ansi.Strip(outWarn), "warning") {
		t.Fatalf("expected warning surfaced in Settings/footer, got:\n%s", ansi.Strip(outWarn))
	}

	mEmptyErr := newModelWithProviders(nil, providers)
	next, _ = mEmptyErr.Update(tea.WindowSizeMsg{Width: 44, Height: 14})
	mEmptyErr = next.(Model)
	next, _ = mEmptyErr.Update(providersLoadedMsg{gen: 1, result: core.ProviderLoadResult{Statuses: res.Statuses[1:2]}})
	mEmptyErr = next.(Model)
	mEmptyErr = mEmptyErr.switchView(viewSettings, false)
	outSettings := mEmptyErr.View()
	if lipgloss.Width(outSettings) > 44 || lipgloss.Height(outSettings) > 14 {
		t.Fatalf("empty error Settings overflowed 44x14: got %dx%d", lipgloss.Width(outSettings), lipgloss.Height(outSettings))
	}
}
