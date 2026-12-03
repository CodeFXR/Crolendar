package tui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/CodeFXR/Crolendar/internal/core"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

type stubTUIProvider struct {
	name      string
	items     []core.JobSpec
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

func (s stubTUIProvider) ListJobs(ctx context.Context) (core.ProviderResult, error) {
	if s.panicLoad {
		panic("boom in load")
	}
	return core.ProviderResult{Jobs: s.items, Warnings: s.warnings}, s.err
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
		items: []core.JobSpec{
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
			items: []core.JobSpec{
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
		Jobs: []core.JobSpec{{ID: "sys-1", Source: "systemd", Title: "Timer One"}},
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

func TestBubbleTeaHostsAddRelabelRemovePersistAndFailedTestSave(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	store, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	app := core.NewAppState(nil, nil)
	app.LocalSystemdScope = "off"
	app.AttachConfigStore(store)
	// Seed a per-job override for the remote host to prove HM-4 preservation across remove/re-add.
	ovKey := core.JobKey{Source: "ssh:prod-eu", ID: "cron:b1"}
	app.Overrides[ovKey] = core.JobOverride{Alias: "EU Backup", HasAlias: true, Color: "#0052D4"}

	m := NewModel(context.Background(), app)
	// Inject a failing host-key probe to prove a host that fails its live test can STILL be saved (HM-5).
	m.hostTester = func(ctx context.Context, target string) core.SSHTestResult {
		return core.SSHTestResult{
			Target:  target,
			Kind:    core.SSHTestHostKey,
			Summary: "host-key: SSH host key verification failed (check known_hosts)",
			Err:     errors.New("host key verification failed"),
		}
	}
	next, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 34})
	m = next.(Model)

	// Jump to view 5 (Hosts) and start Add flow ('a').
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'5'}})
	m = next.(Model)
	if m.view.state != viewHosts {
		t.Fatalf("expected viewHosts after pressing 5, got %v", m.view.state)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	m = next.(Model)
	if m.view.hostsState != 1 {
		t.Fatalf("expected hostsState=1, got %d", m.view.hostsState)
	}
	// Reject hostile input inline (HM-3).
	m.view.input.SetValue("-oProxyCommand=evil")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.view.hostsState != 1 || m.view.hostsError == "" {
		t.Fatalf("expected inline rejection of hostile target, got state=%d err=%q", m.view.hostsState, m.view.hostsError)
	}

	// Enter valid target + label -> triggers async testSSHHostCmd.
	m.view.input.SetValue("prod-eu")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.view.hostsState != 2 {
		t.Fatalf("expected hostsState=2, got %d", m.view.hostsState)
	}
	m.view.input.SetValue("EU Web")
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.view.hostsState != 3 || !m.view.hostsTesting || cmd == nil {
		t.Fatalf("expected hostsState=3 with async test cmd, got state=%d testing=%v cmd=%v", m.view.hostsState, m.view.hostsTesting, cmd != nil)
	}
	// Deliver async test result (failed host-key probe) -> UI shows status and still allows Enter to save!
	testMsg := cmd()
	next, _ = m.Update(testMsg)
	m = next.(Model)
	if m.view.hostsTesting || m.view.hostsTestResult == nil || m.view.hostsTestResult.Kind != core.SSHTestHostKey {
		t.Fatalf("expected host-key test result displayed, got %+v", m.view.hostsTestResult)
	}
	if v := m.View(); !strings.Contains(v, "host-key") {
		t.Fatalf("expected classified host-key status in Add confirmation view")
	}

	// Save host despite failed test -> persists v2 config with both overrides and host.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if len(m.app.ConfigHosts) != 1 || m.app.ConfigHosts[0].Target != "prod-eu" || m.app.ConfigHosts[0].Label != "EU Web" {
		t.Fatalf("expected saved ConfigHosts [{prod-eu EU Web}], got %+v", m.app.ConfigHosts)
	}
	if err := store.CloseAndFlush(); err != nil {
		t.Fatalf("CloseAndFlush failed: %v", err)
	}

	// Relabel via 'e' -> "EU Primary", check sidebar displays "@EU Primary".
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
	m = next.(Model)
	m.view.input.SetValue("EU Primary")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if err := store.CloseAndFlush(); err != nil {
		t.Fatalf("CloseAndFlush after relabel failed: %v", err)
	}
	if sb := renderSidebar(m, 32); !strings.Contains(sb, "@EU Primary") {
		t.Fatalf("expected sidebar to display @EU Primary, got:\n%s", sb)
	}

	// Simulate fresh relaunch with NO --ssh flags pointing at the same config.json.
	store2, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	app2 := core.NewAppState(nil, nil)
	app2.LocalSystemdScope = "off"
	app2.AttachConfigStore(store2)
	if err := app2.RebuildProviders(); err != nil {
		t.Fatalf("RebuildProviders on relaunch failed: %v", err)
	}
	if len(app2.ConfigHosts) != 1 || app2.ConfigHosts[0].Target != "prod-eu" || app2.ConfigHosts[0].Label != "EU Primary" {
		t.Fatalf("expected relaunch with zero flags to load persisted host, got %+v", app2.ConfigHosts)
	}
	if app2.Overrides[ovKey].Alias != "EU Backup" {
		t.Fatalf("expected relaunch to preserve overrides alongside hosts, got %+v", app2.Overrides)
	}
	foundSSHProv := false
	for _, p := range app2.Providers {
		if p.Name() == "ssh:prod-eu" {
			foundSSHProv = true
		}
	}
	if !foundSSHProv {
		t.Fatalf("expected ssh:prod-eu provider wired automatically on zero-flag relaunch")
	}

	// Remove host via 'd' -> persists removal while keeping job override intact (HM-4).
	m2 := NewModel(context.Background(), app2)
	next, _ = m2.Update(tea.WindowSizeMsg{Width: 110, Height: 34})
	m2 = next.(Model)
	next, _ = m2.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'5'}})
	m2 = next.(Model)
	next, _ = m2.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m2 = next.(Model)
	if len(m2.app.ConfigHosts) != 0 {
		t.Fatalf("expected ConfigHosts empty after remove, got %+v", m2.app.ConfigHosts)
	}
	if !strings.Contains(m2.view.hostsNotice, "overrides preserved") {
		t.Fatalf("HM-4 expected UI notice confirming overrides preserved, got %q", m2.view.hostsNotice)
	}
	if m2.app.Overrides[ovKey].Alias != "EU Backup" {
		t.Fatalf("HM-4 violated: override deleted on host removal")
	}
	if err := store2.CloseAndFlush(); err != nil {
		t.Fatalf("CloseAndFlush after remove failed: %v", err)
	}

	// Verify 44x14 minimum-size rendering across Hosts list, add wizard step 1, and add confirmation step 3.
	next, _ = m2.Update(tea.WindowSizeMsg{Width: minTermWidth, Height: minTermHeight})
	m2 = next.(Model)
	if v := m2.View(); lipgloss.Width(v) > minTermWidth || lipgloss.Height(v) > minTermHeight {
		t.Fatalf("Hosts list overflowed 44x14: %dx%d", lipgloss.Width(v), lipgloss.Height(v))
	}
	next, _ = m2.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	m2 = next.(Model)
	if v := m2.View(); lipgloss.Width(v) > minTermWidth || lipgloss.Height(v) > minTermHeight {
		t.Fatalf("Hosts add wizard overflowed 44x14: %dx%d", lipgloss.Width(v), lipgloss.Height(v))
	}
	m2.view.hostsState = 3
	m2.view.hostsDraftTarget = "prod-eu"
	m2.view.hostsTesting = false
	m2.view.hostsTestResult = &core.SSHTestResult{
		Target:  "prod-eu",
		Kind:    core.SSHTestHostKey,
		Summary: "host-key: SSH host key verification failed",
	}
	vStep3 := m2.View()
	if lipgloss.Width(vStep3) > minTermWidth || lipgloss.Height(vStep3) > minTermHeight {
		t.Fatalf("Hosts add confirmation overflowed 44x14: %dx%d", lipgloss.Width(vStep3), lipgloss.Height(vStep3))
	}
	plainStep3 := ansi.Strip(vStep3)
	if !strings.Contains(plainStep3, "host-key") || !strings.Contains(plainStep3, "Save") {
		t.Fatalf("Hosts add confirmation at 44x14 clipped status or Save hint:\n%s", plainStep3)
	}
}
