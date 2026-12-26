package tui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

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
	m = expandAndSelectSettingsJob(t, m, 0)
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
	mc = expandAndSelectSettingsJob(t, mc, 0)
	if view := renderSettingsView(mc, 79, 28); !strings.Contains(view, "config error:") {
		t.Fatalf("expected Settings banner to show config error, got:\n%s", view)
	}
	if footer := mc.renderFooter(); !strings.Contains(footer, "alerts(1): 8") {
		t.Fatalf("expected footer to show compact alerts(1): 8 hint without hiding controls, got:\n%s", footer)
	}
	if alertsView := renderAlertsView(mc, 79, 28); !strings.Contains(alertsView, "config error") {
		t.Fatalf("expected Alerts view to display full config error, got:\n%s", alertsView)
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
	if !strings.Contains(ansi.Strip(out), "Alerts(1)") || !strings.Contains(ansi.Strip(out), "alerts(1): 8") {
		t.Fatalf("expected unread alert badge in sidebar and compact footer hint, got:\n%s", ansi.Strip(out))
	}
	mAlerts := m.switchView(viewAlerts, false)
	outAlerts := mAlerts.View()
	if lipgloss.Width(outAlerts) > 44 || lipgloss.Height(outAlerts) > 14 {
		t.Fatalf("Alerts view overflowed 44x14: got %dx%d", lipgloss.Width(outAlerts), lipgloss.Height(outAlerts))
	}
	if !strings.Contains(ansi.Strip(outAlerts), "cron") {
		t.Fatalf("expected cron error surfaced in Alerts view, got:\n%s", ansi.Strip(outAlerts))
	}

	next, _ = m.Update(providersLoadedMsg{gen: 2, result: core.ProviderLoadResult{
		Jobs:     res.Jobs,
		Statuses: res.Statuses[:1],
	}})
	m = next.(Model)
	m = m.switchView(viewAlerts, false)
	outWarn := m.View()
	if lipgloss.Width(outWarn) > 44 || lipgloss.Height(outWarn) > 14 {
		t.Fatalf("warning Alerts view overflowed 44x14: got %dx%d", lipgloss.Width(outWarn), lipgloss.Height(outWarn))
	}
	if !strings.Contains(ansi.Strip(outWarn), "WARN") {
		t.Fatalf("expected warning surfaced in Alerts view, got:\n%s", ansi.Strip(outWarn))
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
	dir := privateTempDir(t)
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

	// Jump to view 6 (Hosts) and start Add flow ('a').
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'6'}})
	m = next.(Model)
	if m.view.state != viewHosts {
		t.Fatalf("expected viewHosts after pressing 6, got %v", m.view.state)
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
	next, _ = m2.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'6'}})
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

func TestBubbleTeaInboxReviewApproveExportAndDriftConfirmation(t *testing.T) {
	dir := privateTempDir(t)
	propPath := filepath.Join(dir, "proposals.json")
	unitDir := filepath.Join(dir, "systemd-user")
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := core.NewProposalStore(propPath)
	if err != nil {
		t.Fatal(err)
	}
	prop, err := store.Propose(core.ProposeInput{
		Title:        "TUI Nightly Job",
		Command:      "/usr/bin/true tui-export-check",
		ScheduleKind: core.ScheduleCron,
		ScheduleExpr: "0 2 * * *",
		TimeZone:     "UTC",
		Target:       core.ExportTargetSystemd,
		Proposer:     "mcp:assistant/1.2",
		Reason:       "scheduled maintenance",
	})
	if err != nil {
		t.Fatal(err)
	}

	app := core.NewAppState(nil, nil)
	app.ProposalStore = store
	m := NewModel(context.Background(), app)
	var runnerCalls []string
	m.exportOpts = core.ExportOptions{
		SystemdUnitDir: unitDir,
		SystemdRunner: func(ctx context.Context, args ...string) (string, error) {
			runnerCalls = append(runnerCalls, strings.Join(args, " "))
			return "", nil
		},
	}

	next, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 34})
	m = next.(Model)

	// Switch to Inbox (key '7') and run the initial proposals load cmd.
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'7'}})
	m = next.(Model)
	if cmd == nil {
		t.Fatal("expected switching to Inbox to issue loadProposalsCmd")
	}
	next, _ = m.Update(cmd())
	m = next.(Model)
	if len(m.view.proposals) != 1 || m.pendingProposalCount() != 1 {
		t.Fatalf("expected 1 pending proposal in inbox, got %d", len(m.view.proposals))
	}

	// Press Enter to open real approval review view; verify unmasked command + artifact preview.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	reviewPlain := ansi.Strip(m.View())
	for _, mustSee := range []string{"waiting on you", "/usr/bin/true tui-export-check", "Persistent=false", "ExecStart=/bin/sh -c", "never run on enable"} {
		if !strings.Contains(reviewPlain, mustSee) {
			t.Fatalf("approval review screen missing %q:\n%s", mustSee, reviewPlain)
		}
	}

	// Press 'a' to approve + export bound strictly to content hash.
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	m = next.(Model)
	if cmd == nil || !m.view.inboxWorking {
		t.Fatal("expected pressing 'a' to enter working state and return approve/export cmd")
	}
	next, reloadCmd := m.Update(cmd())
	m = next.(Model)
	if m.view.inboxError != "" {
		t.Fatalf("unexpected inbox error after approve+export: %q", m.view.inboxError)
	}
	if reloadCmd != nil {
		if batch, ok := reloadCmd().(tea.BatchMsg); ok {
			for _, sub := range batch {
				if sub != nil {
					next, _ = m.Update(sub())
					m = next.(Model)
				}
			}
		} else {
			next, _ = m.Update(reloadCmd())
			m = next.(Model)
		}
	}
	if len(runnerCalls) != 2 || !strings.Contains(runnerCalls[1], "enable --now crolendar-"+prop.ID+".timer") {
		t.Fatalf("expected daemon-reload + enable --now timer, got %v", runnerCalls)
	}

	// Hand-edit timer unit on disk -> reload -> status shows drifted -> 'd' prompts drift confirm (EB-9).
	tmrPath := filepath.Join(unitDir, "crolendar-"+prop.ID+".timer")
	orig, err := os.ReadFile(tmrPath)
	if err != nil {
		t.Fatalf("expected timer unit written on disk: %v", err)
	}
	if err := os.WriteFile(tmrPath, append(orig, []byte("# hand edit\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	next, _ = m.Update(loadProposalsCmd(context.Background(), store, m.exportOpts)())
	m = next.(Model)
	if m.view.inboxPreview == nil || m.view.inboxPreview.Drift != core.DriftDrifted {
		t.Fatalf("EB-9 expected drifted state after hand edit, got preview=%+v", m.view.inboxPreview)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m = next.(Model)
	if m.view.inboxState != inboxModeConfirmDrift {
		t.Fatalf("EB-9 expected explicit drift confirmation modal before removing drifted unit, got state=%d", m.view.inboxState)
	}
	if !strings.Contains(ansi.Strip(m.View()), "DRIFT DETECTED") {
		t.Fatalf("expected DRIFT DETECTED confirmation message:\n%s", ansi.Strip(m.View()))
	}
	// Confirm removal with 'y'.
	next, rmCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	m = next.(Model)
	if rmCmd == nil {
		t.Fatal("expected drift-confirmed removal cmd")
	}
	next, _ = m.Update(rmCmd())
	m = next.(Model)
	if m.view.inboxError != "" {
		t.Fatalf("drift-confirmed removal failed: %q", m.view.inboxError)
	}
	if _, statErr := os.Stat(tmrPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected timer unit deleted after drift-confirmed removal, statErr=%v", statErr)
	}
}

func TestStep7SEC51_TUIReviewWrapsLongCommandAndDriftOverwriteWorks(t *testing.T) {
	dir := privateTempDir(t)
	propPath := filepath.Join(dir, "proposals.json")
	unitDir := filepath.Join(dir, "systemd-user")

	store, err := core.NewProposalStore(propPath)
	if err != nil {
		t.Fatalf("NewProposalStore failed: %v", err)
	}
	longCmd := "bash # " + strings.Repeat("decoy-padding-", 10) + " && TAIL_MARKER_999"
	prop, err := store.Propose(core.ProposeInput{
		Title:        "Long command wrap + drift overwrite",
		Command:      longCmd,
		ScheduleKind: core.ScheduleCron,
		ScheduleExpr: "0 4 * * *",
		Target:       core.ExportTargetSystemd,
		Proposer:     "agent:test",
	})
	if err != nil {
		t.Fatalf("Propose failed: %v", err)
	}

	app := core.NewAppState(nil, nil)
	app.ProposalStore = store
	m := NewModel(context.Background(), app)
	m.exportOpts = core.ExportOptions{
		SystemdUnitDir: unitDir,
		SystemdRunner:  func(ctx context.Context, args ...string) (string, error) { return "", nil },
	}
	// Narrow terminal width (80 cols) so longCmd exceeds a single line.
	next, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 34})
	m = next.(Model)

	// Open Inbox (key '7') -> load -> Enter review.
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'7'}})
	m = next.(Model)
	next, _ = m.Update(cmd())
	m = next.(Model)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)

	reviewPlain := ansi.Strip(m.View())
	// Rejoin wrapped right-pane content (stripping the left sidebar + border) to verify zero characters were dropped.
	var rightPane strings.Builder
	for _, line := range strings.Split(reviewPlain, "\n") {
		if idx := strings.Index(line, "│"); idx >= 0 {
			rightPane.WriteString(strings.TrimRight(line[idx+len("│"):], " "))
		}
	}
	if !strings.Contains(rightPane.String(), "TAIL_MARKER_999") {
		t.Fatalf("expected long command tail to wrap visibly without truncation at 80 cols:\n%s", reviewPlain)
	}

	// Approve and export.
	next, approveCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	m = next.(Model)
	next, _ = m.Update(approveCmd())
	m = next.(Model)
	next, _ = m.Update(loadProposalsCmd(context.Background(), store, m.exportOpts)())
	m = next.(Model)

	// Hand-edit timer unit on disk to trigger drift, reload, press 'a' -> drift confirm -> 'y' overwrite!
	tmrPath := filepath.Join(unitDir, "crolendar-"+prop.ID+".timer")
	orig, err := os.ReadFile(tmrPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmrPath, append(orig, []byte("# edited by user\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	next, _ = m.Update(loadProposalsCmd(context.Background(), store, m.exportOpts)())
	m = next.(Model)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	m = next.(Model)
	if m.view.inboxState != inboxModeConfirmDrift || m.view.inboxDriftAction != "export" {
		t.Fatalf("expected drift confirmation for re-export, got state=%d action=%q", m.view.inboxState, m.view.inboxDriftAction)
	}
	next, reExportCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	m = next.(Model)
	if reExportCmd == nil {
		t.Fatal("expected drift-confirmed re-export cmd")
	}
	next, _ = m.Update(reExportCmd())
	m = next.(Model)
	if m.view.inboxError != "" {
		t.Fatalf("drift-confirmed re-export failed in TUI: %q", m.view.inboxError)
	}
	next, _ = m.Update(loadProposalsCmd(context.Background(), store, m.exportOpts)())
	m = next.(Model)
	if m.view.inboxPreview == nil || m.view.inboxPreview.Drift != core.DriftClean {
		t.Fatalf("expected DriftClean after TUI drift-confirmed re-export, got preview=%+v", m.view.inboxPreview)
	}
}

func TestTUIQoLSidebarOrderWidthFooterAndFocusPassThrough(t *testing.T) {
	dir := privateTempDir(t)
	store, err := core.NewProposalStore(filepath.Join(dir, "proposals.json"))
	if err != nil {
		t.Fatal(err)
	}
	app := core.NewAppState(nil, []core.JobProvider{
		stubTUIProvider{name: "cron", items: []core.JobSpec{}},
	})
	app.ProposalStore = store
	m := NewModel(context.Background(), app)
	m.view.loading = false
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	m = next.(Model)

	// 1. Settings must be the last view in the sidebar (after Inbox).
	viewPlain := ansi.Strip(m.View())
	inboxIdx := strings.Index(viewPlain, "Inbox")
	settingsIdx := strings.Index(viewPlain, "Settings")
	if inboxIdx < 0 || settingsIdx < 0 || settingsIdx < inboxIdx {
		t.Fatalf("expected Settings after Inbox in sidebar, inboxIdx=%d settingsIdx=%d:\n%s", inboxIdx, settingsIdx, viewPlain)
	}

	// 2. Footer has action: key format, centered controls, and date on the bottom right.
	footerRaw := m.renderFooter()
	footerPlain := ansi.Strip(footerRaw)
	for _, want := range []string{"move: hjkl", "today: t", "source: f", "inspect: i", "reload: r", "help: ?", "quit: q"} {
		if !strings.Contains(footerPlain, want) {
			t.Fatalf("expected footer to contain %q, got:\n%s", want, footerPlain)
		}
	}
	dateStr := m.view.cursor.Format("Mon 02 Jan 2006")
	datePos := strings.LastIndex(footerPlain, dateStr)
	quitPos := strings.LastIndex(footerPlain, "quit: q")
	if datePos < 0 || quitPos < 0 || datePos < quitPos {
		t.Fatalf("expected date %q on the bottom right after controls, got:\n%s", dateStr, footerPlain)
	}

	// 3. Sidebar-focus trap fixed: arrowing down to Hosts (focus still SIDEBAR) and pressing 'a' opens Add Host!
	m.view.focusGrid = false
	for i := 0; i < 5; i++ { // Agenda -> Month -> Week -> Day -> History -> Hosts
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyDown})
		m = next.(Model)
	}
	if m.view.state != viewHosts || m.view.focusGrid {
		t.Fatalf("expected state=viewHosts with sidebar focus, got state=%v focusGrid=%v", m.view.state, m.view.focusGrid)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	m = next.(Model)
	if !m.view.focusGrid || m.view.hostsState != 1 {
		t.Fatalf("expected pressing 'a' from sidebar on Hosts to focus grid and open Add Host form, got focusGrid=%v hostsState=%d", m.view.focusGrid, m.view.hostsState)
	}

	// Cancel add host, return focus to sidebar, arrow down to Inbox -> pressing 'n' opens New Proposal!
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(Model)
	m.view.focusGrid = false
	next, loadCmd := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m = next.(Model)
	if m.view.state != viewInbox || loadCmd == nil {
		t.Fatalf("expected arrowing down from Hosts to select Inbox and trigger loadProposalsCmd, got state=%v cmd=%v", m.view.state, loadCmd != nil)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	m = next.(Model)
	if !m.view.focusGrid || m.view.inboxState != inboxModeNewTitle {
		t.Fatalf("expected pressing 'n' from sidebar on Inbox to open New Proposal wizard, got focusGrid=%v inboxState=%d", m.view.focusGrid, m.view.inboxState)
	}
}

func TestTUIQoLSystemDefaultsToggleSidebarSectionsAndCleanRows(t *testing.T) {
	dir := privateTempDir(t)
	cfgPath := filepath.Join(dir, "config.json")
	cfgStore, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cronSched, _ := core.NewCronSchedule("0 2 * * *", "")
	sampleJobs := []core.JobSpec{
		{SchemaVersion: 1, ID: "system:logrotate.timer", Source: "systemd", Owner: "system", Title: "logrotate.timer", Schedule: cronSched},
		{SchemaVersion: 1, ID: "user:grub-boot-success.timer", Source: "systemd", Owner: "user", Title: "grub-boot-success.timer", Schedule: cronSched},
		{SchemaVersion: 1, ID: "systemd:system:pmlogger_check.timer", Source: "ssh:rocky-lab", Owner: "system", Title: "pmlogger_check.timer", Schedule: cronSched},
		{SchemaVersion: 1, ID: "user:crolendar-p-1234567890ab.timer", Source: "systemd", Owner: "user", Title: "My Exported Backup", Schedule: cronSched},
		{SchemaVersion: 1, ID: "cron:custom", Source: "cron", Title: "My Custom Cron", Schedule: cronSched},
	}
	app := core.NewAppState(sampleJobs, nil)
	app.AttachConfigStore(cfgStore)
	app.ConfigHosts = []core.HostConfig{{Target: "rocky-lab", Label: "Rocky"}}
	m := NewModel(context.Background(), app)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	m = next.(Model)

	// 1. Sidebar separates VIEWS and MANAGE cleanly.
	plain := ansi.Strip(m.View())
	viewsIdx := strings.Index(plain, "VIEWS")
	manIdx := strings.Index(plain, "MANAGE")
	if viewsIdx < 0 || manIdx < 0 || manIdx < viewsIdx {
		t.Fatalf("expected VIEWS followed by MANAGE in sidebar:\n%s", plain)
	}

	// 2. Toggle system defaults via 's': hides OS system timers + distro user defaults, keeps user cron & exported timer,
	// and persists hide_system_defaults=true to config.json across relaunch!
	if got := len(m.visibleJobs()); got != 5 {
		t.Fatalf("expected 5 visible jobs initially, got %d", got)
	}
	next, saveCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	m = next.(Model)
	if saveCmd == nil {
		t.Fatal("expected pressing 's' with ConfigStore attached to return saveConfigCmd")
	}
	next, _ = m.Update(saveCmd())
	m = next.(Model)
	vis := m.visibleJobs()
	if len(vis) != 2 {
		t.Fatalf("expected 2 visible user jobs after pressing 's', got %d: %+v", len(vis), vis)
	}
	if m.formatFilterSuffix() != "" {
		t.Fatalf("expected month/day header filter suffix to omit system-hidden text, got %q", m.formatFilterSuffix())
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'9'}})
	m = next.(Model)
	settingsHiddenPlain := ansi.Strip(m.View())
	if !strings.Contains(settingsHiddenPlain, "Hide system defaults (hidden)") {
		t.Fatalf("expected Settings view to display Hide system defaults (hidden):\n%s", settingsHiddenPlain)
	}

	// Relaunch a fresh AppState + Model from disk -> system defaults MUST stay hidden!
	reloadedStore, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	app2 := core.NewAppState(sampleJobs, nil)
	app2.AttachConfigStore(reloadedStore)
	if !app2.HideSystemDefaults {
		t.Fatal("expected HideSystemDefaults=true persisted across relaunch")
	}
	m2 := NewModel(context.Background(), app2)
	if len(m2.visibleJobs()) != 2 {
		t.Fatalf("expected relaunched model to keep system defaults hidden (2 visible), got %d", len(m2.visibleJobs()))
	}
	// Toggle 's' back ON -> persists hide_system_defaults=false across relaunch!
	next2, saveCmd2 := m2.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	m2 = next2.(Model)
	if saveCmd2 != nil {
		next2, _ = m2.Update(saveCmd2())
		m2 = next2.(Model)
	}
	app3 := core.NewAppState(sampleJobs, nil)
	app3.AttachConfigStore(reloadedStore)
	if app3.HideSystemDefaults {
		t.Fatal("expected HideSystemDefaults=false persisted after toggling back on")
	}

	// 3. Agenda mini-calendar header alignment: weekday letter aligns with the ones digit of both 1-digit and 2-digit days!
	mAlign := NewModel(context.Background(), core.NewAppState(nil, nil))
	mAlign.view.cursor = time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC) // Dec 2026: Tue=1, Tue=8, Tue=15
	nextA, _ := mAlign.Update(tea.WindowSizeMsg{Width: 110, Height: 30})
	mAlign = nextA.(Model)
	agendaPlain := ansi.Strip(mAlign.View())
	var hdrLine, week1Line, week3Line string
	for _, line := range strings.Split(agendaPlain, "\n") {
		if idx := strings.Index(line, "│"); idx >= 0 {
			right := line[idx+len("│"):]
			if strings.Contains(right, " M ") && strings.Contains(right, " W ") {
				hdrLine = right
			}
			if strings.Contains(right, " 1 ") && strings.Contains(right, " 2 ") && strings.Contains(right, " 5 ") {
				week1Line = right
			}
			if strings.Contains(right, " 15 ") && strings.Contains(right, " 16 ") {
				week3Line = right
			}
		}
	}
	if hdrLine == "" || week1Line == "" || week3Line == "" {
		t.Fatalf("could not locate agenda calendar rows for alignment check:\n%s", agendaPlain)
	}
	// In Dec 2026, Monday is Dec 14 (ones digit '4') and Wednesday is Dec 2 ('2') & Dec 16 (ones digit '6').
	colW := strings.Index(hdrLine, "W")
	colDay2 := strings.Index(week1Line, " 2 ") + 1
	colDay16Ones := strings.Index(week3Line, "16") + 1
	if colW != colDay2 || colW != colDay16Ones {
		t.Fatalf("expected weekday 'W' (col %d) to align with '2' (col %d) and '6' in '16' (col %d):\nhdr:   %q\nweek1: %q\nweek3: %q",
			colW, colDay2, colDay16Ones, hdrLine, week1Line, week3Line)
	}

	// 4. Month view when tabbed into GRID: selected day border turns blue, day number has NO solid blue background fill.
	nextM, _ := mAlign.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'2'}})
	mAlign = nextM.(Model)
	mAlign.view.focusGrid = true
	monthRaw := mAlign.View()
	// Check that no ANSI background sequence wraps the selected day label ("1") in Month view.
	// Only the GRID footer badge uses a blue background.
	monthLines := strings.Split(monthRaw, "\n")
	monthBodyRaw := strings.Join(monthLines[:len(monthLines)-2], "\n")
	if strings.Contains(monthBodyRaw, "48;2;0;82;212") || strings.Contains(monthBodyRaw, ";44m") {
		t.Fatalf("expected Month view body to omit blue background highlight on selected day number")
	}

	// 5. Hosts & Settings selected rows omit redundant inline keybind clutter.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'5'}})
	m = next.(Model)
	hostsPlain := ansi.Strip(m.View())
	if strings.Contains(hostsPlain, "[e/Enter] Relabel") {
		t.Fatalf("expected redundant inline sub-control hint removed from Hosts view:\n%s", hostsPlain)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'7'}})
	m = next.(Model)
	settingsPlain := ansi.Strip(m.View())
	if strings.Contains(settingsPlain, "[Enter] Edit  [j/k] Navigate") {
		t.Fatalf("expected redundant inline sub-control hint removed from Settings view:\n%s", settingsPlain)
	}
}

func TestSoakFinding1_TUIMissingExportPresentationAndRecoveryAllThreeExporters(t *testing.T) {
	ctx := context.Background()
	approver, err := core.NewHumanApprover("tui")
	if err != nil {
		t.Fatal(err)
	}

	type exporterCase struct {
		name           string
		target         core.ExportTargetKind
		setup          func(t *testing.T, dir string) (core.ExportOptions, string, func())
		expectedDetail string
	}

	cases := []exporterCase{
		{
			name:   "crontab",
			target: core.ExportTargetCrontab,
			setup: func(t *testing.T, dir string) (core.ExportOptions, string, func()) {
				live := "0 1 * * * /usr/bin/existing\n"
				opts := core.ExportOptions{
					CrontabIO: core.CrontabExportIO{
						Read: func(ctx context.Context) (string, bool, error) { return live, true, nil },
						Install: func(ctx context.Context, path string) error {
							b, err := os.ReadFile(path)
							if err != nil {
								return err
							}
							live = string(b)
							return nil
						},
					},
				}
				return opts, "", func() { live = "0 1 * * * /usr/bin/existing\n" }
			},
			expectedDetail: "managed crontab block is missing",
		},
		{
			name:   "systemd",
			target: core.ExportTargetSystemd,
			setup: func(t *testing.T, dir string) (core.ExportOptions, string, func()) {
				unitDir := filepath.Join(dir, "systemd-user")
				opts := core.ExportOptions{
					SystemdUnitDir: unitDir,
					SystemdRunner:  func(ctx context.Context, args ...string) (string, error) { return "", nil },
				}
				return opts, "", func() {
					entries, _ := os.ReadDir(unitDir)
					for _, e := range entries {
						_ = os.Remove(filepath.Join(unitDir, e.Name()))
					}
				}
			},
			expectedDetail: "exported systemd unit files are missing from disk",
		},
		{
			name:   "k8s_yaml",
			target: core.ExportTargetK8sYAML,
			setup: func(t *testing.T, dir string) (core.ExportOptions, string, func()) {
				outPath := filepath.Join(dir, "cronjob.yaml")
				return core.ExportOptions{K8sOutputPath: outPath}, outPath, func() { _ = os.Remove(outPath) }
			},
			expectedDetail: "exported Kubernetes YAML file is missing from disk",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := privateTempDir(t)
			store, err := core.NewProposalStore(filepath.Join(dir, "proposals.json"))
			if err != nil {
				t.Fatal(err)
			}
			opts, k8sPath, deleteArtifact := tc.setup(t, dir)
			prop, err := store.Propose(core.ProposeInput{
				Title:         "Missing TUI " + tc.name,
				Command:       "/usr/bin/true",
				ScheduleKind:  core.ScheduleCron,
				ScheduleExpr:  "15 * * * *",
				Target:        tc.target,
				K8sOutputPath: k8sPath,
				Proposer:      "user",
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.ApproveAndExport(ctx, approver, prop.ID, prop.ContentHash, opts); err != nil {
				t.Fatalf("initial export failed: %v", err)
			}

			// Delete artifact externally -> must show [missing] in list and Status: missing + MISSING: <detail> in review.
			deleteArtifact()

			app := core.NewAppState(nil, []core.JobProvider{stubTUIProvider{name: "cron", items: nil}})
			app.ProposalStore = store
			m := NewModel(ctx, app)
			m.exportOpts = opts
			m.view.loading = false
			next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 34})
			m = next.(Model)
			next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'7'}}) // Inbox
			m = next.(Model)
			next, _ = m.Update(loadProposalsCmd(ctx, store, opts)())
			m = next.(Model)

			listPlain := ansi.Strip(m.View())
			if !strings.Contains(listPlain, "[missing") {
				t.Fatalf("expected [missing] badge in Inbox list for %s:\n%s", tc.name, listPlain)
			}

			// Open review -> check Status: missing and MISSING: detail banner.
			next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
			m = next.(Model)
			reviewPlain := ansi.Strip(m.View())
			if !strings.Contains(reviewPlain, "Status: missing") || !strings.Contains(reviewPlain, "MISSING:") || !strings.Contains(reviewPlain, tc.expectedDetail) {
				t.Fatalf("expected Status: missing and MISSING detail %q in TUI review for %s:\n%s", tc.expectedDetail, tc.name, reviewPlain)
			}

			// SF-2: pressing [a] re-exports directly WITHOUT inboxModeConfirmDrift and WITHOUT ForceDrift!
			next, reExportCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
			m = next.(Model)
			if m.view.inboxState == inboxModeConfirmDrift {
				t.Fatalf("SF-2 violated: pressing [a] on DriftMissing opened drift confirmation modal for %s", tc.name)
			}
			if reExportCmd == nil {
				t.Fatalf("expected immediate re-export cmd on [a] for missing %s", tc.name)
			}
			next, _ = m.Update(reExportCmd())
			m = next.(Model)
			if m.view.inboxError != "" {
				t.Fatalf("TUI missing re-export failed for %s: %q", tc.name, m.view.inboxError)
			}
			next, _ = m.Update(loadProposalsCmd(ctx, store, opts)())
			m = next.(Model)
			if m.view.inboxPreview == nil || m.view.inboxPreview.Drift != core.DriftClean {
				t.Fatalf("expected DriftClean after TUI missing re-export for %s, got %+v", tc.name, m.view.inboxPreview)
			}

			// Delete artifact again -> pressing [d] removes directly WITHOUT inboxModeConfirmDrift!
			deleteArtifact()
			next, _ = m.Update(loadProposalsCmd(ctx, store, opts)())
			m = next.(Model)
			next, removeCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
			m = next.(Model)
			if m.view.inboxState == inboxModeConfirmDrift {
				t.Fatalf("SF-2 violated: pressing [d] on DriftMissing opened drift confirmation modal for %s", tc.name)
			}
			if removeCmd == nil {
				t.Fatalf("expected immediate remove cmd on [d] for missing %s", tc.name)
			}
			next, _ = m.Update(removeCmd())
			m = next.(Model)
			if m.view.inboxError != "" {
				t.Fatalf("TUI missing remove-export failed for %s: %q", tc.name, m.view.inboxError)
			}
			gotProp, err := store.Get(prop.ID)
			if err != nil || gotProp.State != core.ProposalWithdrawn {
				t.Fatalf("expected withdrawn proposal after TUI remove-export for %s, got err=%v state=%q", tc.name, err, gotProp.State)
			}
		})
	}
}

func TestAuditR4_QuarantineWarningsVisibleInInboxAndAlerts(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := core.NewProposalStore(filepath.Join(dir, "proposals.json"))
	if err != nil {
		t.Fatal(err)
	}
	good, err := store.Propose(core.ProposeInput{
		Title: "Healthy job", Command: "/usr/bin/true", ScheduleExpr: "0 2 * * *", Target: core.ExportTargetSystemd, Proposer: "user",
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	// Append a decode-poisoned entry alongside the valid proposal.
	trimmed := strings.TrimSpace(string(raw))
	idx := strings.LastIndex(trimmed, "]")
	if idx < 0 {
		t.Fatalf("unexpected proposals.json shape: %s", trimmed)
	}
	poisoned := trimmed[:idx] + `,{"id":"p-bad000000001","unknown_legacy_field":1}]}`
	if err := os.WriteFile(store.Path(), []byte(poisoned), 0o600); err != nil {
		t.Fatal(err)
	}

	app := core.NewAppState(nil, []core.JobProvider{stubTUIProvider{name: "cron", items: nil}})
	app.ProposalStore = store
	m := NewModel(ctx, app)
	m.view.loading = false
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 34})
	m = next.(Model)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'7'}}) // Inbox
	m = next.(Model)
	next, _ = m.Update(loadProposalsCmd(ctx, store, m.exportOpts)())
	m = next.(Model)

	if len(m.view.proposals) != 1 || m.view.proposals[0].ID != good.ID {
		t.Fatalf("expected 1 valid proposal loaded in TUI, got %+v", m.view.proposals)
	}
	inboxPlain := ansi.Strip(m.View())
	if !strings.Contains(inboxPlain, "quarantined") || !strings.Contains(inboxPlain, "p-bad000000001") {
		t.Fatalf("expected quarantined proposal warning rendered in TUI Inbox view:\n%s", inboxPlain)
	}

	alerts := m.activeAlerts()
	foundAlert := false
	for _, a := range alerts {
		if a.Source == "inbox" && strings.Contains(a.Message, "quarantined") && strings.Contains(a.Message, "p-bad000000001") {
			foundAlert = true
			break
		}
	}
	if !foundAlert {
		t.Fatalf("expected quarantined proposal warning surfaced in TUI Alerts view, got %+v", alerts)
	}
}

type stubPreUseKubeProvider struct {
	warn      string
	require   bool
	confirmed bool
	fetched   int
}

func (s *stubPreUseKubeProvider) Name() string { return "k8s:prod-tui" }
func (s *stubPreUseKubeProvider) ListJobs(ctx context.Context) (core.ProviderResult, error) {
	if s.NeedsPreUseConfirm() {
		return core.ProviderResult{Warnings: []string{s.warn, "k8s context prod-tui: fetch paused"}}, nil
	}
	s.fetched++
	return core.ProviderResult{Warnings: []string{s.warn}}, nil
}
func (s *stubPreUseKubeProvider) PreUseScopeWarning() string     { return s.warn }
func (s *stubPreUseKubeProvider) SetRequirePreUseConfirm(r bool) { s.require = r }
func (s *stubPreUseKubeProvider) NeedsPreUseConfirm() bool       { return s.require && !s.confirmed }
func (s *stubPreUseKubeProvider) ConfirmPreUse()                 { s.confirmed = true }

func TestPhase5_Item4_TUIKubePreUseConfirmOverlay(t *testing.T) {
	auditDir := privateTempDir(t)
	auditPath := filepath.Join(auditDir, "security_audit.jsonl")
	prevLogger := core.SetDefaultSecurityAuditLogger(core.NewSecurityAuditLogger(auditPath))
	defer core.SetDefaultSecurityAuditLogger(prevLogger)

	kp := &stubPreUseKubeProvider{
		warn:    "k8s pre-use scope (context=prod-tui, server=https://127.0.0.1:6443, user=ops-tui, auth=exec plugin (cred.sh)): read-only",
		require: true,
	}
	app := core.NewAppState(nil, []core.JobProvider{kp})
	app.RequireKubePreUseConfirm = true
	m := NewModel(context.Background(), app)
	if !m.view.showKubeConfirm {
		t.Fatal("expected NewModel to open Kube pre-use confirmation overlay when provider needs confirm")
	}
	next, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = next.(Model)
	// Initial View shows pre-use scope notice before any fetch executes.
	v := m.View()
	for _, want := range []string{"KUBERNETES PRE-USE SCOPE NOTICE", "prod-tui", "ops-tui", "cred.sh", "TTY friction guard"} {
		if !strings.Contains(v, want) {
			t.Fatalf("expected TUI pre-use confirm overlay to contain %q, got:\n%s", want, v)
		}
	}
	if kp.fetched != 0 {
		t.Fatalf("expected 0 fetches before user confirms, got %d", kp.fetched)
	}
	// Pressing 'n' skips Kubernetes without confirming or fetching.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	m = next.(Model)
	if m.view.showKubeConfirm || !kp.NeedsPreUseConfirm() || kp.fetched != 0 {
		t.Fatalf("pressing 'n' must dismiss overlay while keeping k8s unconfirmed")
	}
	// Pressing 'K' reopens overlay; pressing 'y' confirms and allows fetch.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'K'}})
	m = next.(Model)
	if !m.view.showKubeConfirm {
		t.Fatal("expected 'K' to reopen Kube pre-use confirmation overlay")
	}
	nextModel, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	m = nextModel.(Model)
	if m.view.showKubeConfirm || kp.NeedsPreUseConfirm() {
		t.Fatal("expected 'y' to confirm k8s provider and close overlay")
	}
	if cmd == nil {
		t.Fatal("expected 'y' confirmation to return reload command")
	}
	_ = cmd()
	if kp.fetched != 1 {
		t.Fatalf("expected exactly 1 fetch after explicit confirmation, got %d", kp.fetched)
	}
	// D-M3: Verify scope_warned, tty_declined, and tty_confirmed were all recorded in security_audit.jsonl.
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	auditText := string(auditBytes)
	for _, want := range []string{`"event":"k8s.preuse_decision"`, `"reason_code":"scope_warned"`, `"reason_code":"tty_declined"`, `"reason_code":"tty_confirmed"`} {
		if !strings.Contains(auditText, want) {
			t.Fatalf("D-M3 expected %s in audit log, got:\n%s", want, auditText)
		}
	}
}

func TestPhase5_Item4_K8sDefaultsFlaggedInTUIReviewAndConfirmDrift(t *testing.T) {
	dir := t.TempDir()
	store, err := core.NewProposalStore(filepath.Join(dir, "proposals.json"))
	if err != nil {
		t.Fatal(err)
	}
	k8sOut := filepath.Join(dir, "defaulted.yaml")
	prop, err := store.Propose(core.ProposeInput{
		Title:         "TUI Defaulted K8s",
		Command:       "/usr/bin/true",
		ScheduleKind:  core.ScheduleCron,
		ScheduleExpr:  "0 5 * * *",
		Target:        core.ExportTargetK8sYAML,
		K8sOutputPath: k8sOut,
		Proposer:      "user",
	})
	if err != nil {
		t.Fatal(err)
	}
	app := core.NewAppState(nil, nil)
	app.ProposalStore = store
	m := NewModel(context.Background(), app)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 40})
	m = next.(Model)
	m.view.state = viewInbox
	m.view.proposals = []core.Proposal{prop}
	m.openProposalReview(0)

	reviewView := renderInboxView(m, 110, 40)
	for _, want := range []string{"defaulted by Crolendar", "mutable", "unpinned"} {
		if !strings.Contains(strings.ToLower(reviewView), strings.ToLower(want)) {
			t.Fatalf("TUI inbox review must flag defaulted k8s fields (%q missing):\n%s", want, reviewView)
		}
	}

	m.view.inboxState = inboxModeConfirmDrift
	m.view.inboxDriftAction = "export"
	driftView := renderInboxView(m, 110, 40)
	for _, want := range []string{"defaulted by Crolendar", "mutable", "unpinned"} {
		if !strings.Contains(strings.ToLower(driftView), strings.ToLower(want)) {
			t.Fatalf("TUI ConfirmDrift must flag defaulted k8s fields (%q missing):\n%s", want, driftView)
		}
	}
}

func TestPhase5_Item4_ProposerSelfAssertedLabelInTUIListReviewAndConfirmDrift(t *testing.T) {
	dir := t.TempDir()
	store, err := core.NewProposalStore(filepath.Join(dir, "proposals.json"))
	if err != nil {
		t.Fatal(err)
	}
	prop, err := store.Propose(core.ProposeInput{
		Title:        "MCP Proposed Job",
		Command:      "/usr/bin/true",
		ScheduleKind: core.ScheduleCron,
		ScheduleExpr: "0 6 * * *",
		Target:       core.ExportTargetSystemd,
		Proposer:     "mcp:test-client/1.0.0",
		Channel:      core.AuditChannelMCP,
	})
	if err != nil {
		t.Fatal(err)
	}
	app := core.NewAppState(nil, nil)
	app.ProposalStore = store
	m := NewModel(context.Background(), app)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = next.(Model)
	m.view.state = viewInbox
	m.view.proposals = []core.Proposal{prop}

	// 1. Inbox list view must visibly mark MCP proposer as self-asserted.
	listView := renderInboxView(m, 120, 40)
	if !strings.Contains(strings.ToLower(listView), "self-asserted") {
		t.Fatalf("TUI inbox list must visibly mark MCP proposer as self-asserted:\n%s", listView)
	}

	// 2. Inbox review view must include full 'self-asserted, not authenticated' label.
	m.openProposalReview(0)
	reviewView := renderInboxView(m, 120, 40)
	if !strings.Contains(strings.ToLower(reviewView), "self-asserted, not authenticated") {
		t.Fatalf("TUI inbox review must label MCP proposer as 'self-asserted, not authenticated':\n%s", reviewView)
	}

	// 3. ConfirmDrift modal must include full 'self-asserted, not authenticated' label.
	m.view.inboxState = inboxModeConfirmDrift
	m.view.inboxDriftAction = "export"
	driftView := renderInboxView(m, 120, 40)
	if !strings.Contains(strings.ToLower(driftView), "self-asserted, not authenticated") {
		t.Fatalf("TUI ConfirmDrift must label MCP proposer as 'self-asserted, not authenticated':\n%s", driftView)
	}
}
