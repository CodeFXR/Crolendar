package tui

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

func TestUXRound2_PhoneStyleAlertsLifecycleAndCleanFooter(t *testing.T) {
	dir := privateTempDir(t)
	cfgPath := filepath.Join(dir, "config.json")
	store, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatalf("NewConfigStore: %v", err)
	}

	sched, _ := core.NewCronSchedule("0 9 * * *", "Etc/UTC")
	longWarn := "k8s: job history capped at 10 runs/CronJob (12 older omitted) and full diagnostic tail MARKER_END_99"

	var jobs []core.JobSpec
	for i := 1; i <= 10; i++ {
		jobs = append(jobs, core.JobSpec{
			ID:        fmt.Sprintf("susp-%02d", i),
			Source:    "crolendar",
			Title:     fmt.Sprintf("Soak Own Job %02d (America/Denver)", i),
			Schedule:  sched,
			Suspended: true,
		})
	}

	app := core.NewAppState(nil, []core.JobProvider{stubTUIProvider{name: "cron"}})
	app.AttachConfigStore(store)
	m := NewModel(context.Background(), app)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 30})
	m = next.(Model)

	resWithWarn := core.ProviderLoadResult{
		Jobs: jobs,
		Statuses: []core.ProviderStatus{
			{Name: "k8s:rocky-k3s", Kind: core.SourceKindCluster, Warnings: []string{longWarn}},
		},
	}
	next, _ = m.Update(providersLoadedMsg{gen: m.view.loadGen, result: resWithWarn})
	m = next.(Model)

	// 1. Agenda does NOT truncate 10 suspended jobs mid-name, and footer keeps controls visible!
	agendaPlain := ansi.Strip(m.View())
	if !strings.Contains(agendaPlain, "Suspended (10) - press 8 for Alerts") {
		t.Fatalf("expected non-truncated suspended summary pointing to Alerts:\n%s", agendaPlain)
	}
	footerPlain := ansi.Strip(m.renderFooter())
	if !strings.Contains(footerPlain, "alerts(2): 8") || !strings.Contains(footerPlain, "move: hjkl") || !strings.Contains(footerPlain, "source: f") {
		t.Fatalf("expected footer to keep controls visible alongside alerts(2): 8, got:\n%s", footerPlain)
	}

	// 2. Press '8' -> Alerts view displays FULL wrapped warning (including tail marker) + all 10 suspended jobs.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'8'}})
	m = next.(Model)
	if m.view.state != viewAlerts {
		t.Fatalf("expected viewAlerts on key 8, got %v", m.view.state)
	}
	alertsPlain := ansi.Strip(m.View())
	if !strings.Contains(alertsPlain, "MARKER_END_99") {
		t.Fatalf("expected Alerts view to display full wrapped warning without truncation:\n%s", alertsPlain)
	}

	// 3. Dismiss the first alert ('d') -> persists to config.json and stays dismissed across relaunch!
	next, saveCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m = next.(Model)
	if saveCmd == nil {
		t.Fatalf("expected dismissing alert to persist config")
	}
	next, _ = m.Update(saveCmd())
	m = next.(Model)
	if cnt, _ := m.activeAlertSummary(); cnt != 1 {
		t.Fatalf("expected 1 remaining active alert after dismissing 1, got %d", cnt)
	}

	// Relaunch a fresh model pointing at the same config.json -> dismissed warning MUST stay cleared!
	store2, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	app2 := core.NewAppState(nil, []core.JobProvider{stubTUIProvider{name: "cron"}})
	app2.AttachConfigStore(store2)
	m2 := NewModel(context.Background(), app2)
	next, _ = m2.Update(tea.WindowSizeMsg{Width: 110, Height: 30})
	m2 = next.(Model)
	next, _ = m2.Update(providersLoadedMsg{gen: m2.view.loadGen, result: resWithWarn})
	m2 = next.(Model)
	if cnt, _ := m2.activeAlertSummary(); cnt != 1 {
		t.Fatalf("expected dismissed alert to stay cleared after relaunch, got %d active alerts", cnt)
	}

	// 4. Phone-style resolution: reload where the warning is GONE prunes its dismissed fingerprint!
	resResolved := core.ProviderLoadResult{
		Jobs: jobs,
		Statuses: []core.ProviderStatus{
			{Name: "k8s:rocky-k3s", Kind: core.SourceKindCluster},
		},
	}
	next, pruneCmd := m2.Update(providersLoadedMsg{gen: m2.view.loadGen, result: resResolved})
	m2 = next.(Model)
	if pruneCmd != nil {
		next, _ = m2.Update(pruneCmd())
		m2 = next.(Model)
	}
	if len(m2.app.DismissedAlerts) != 0 {
		t.Fatalf("expected resolved alert fingerprint pruned from DismissedAlerts, got %v", m2.app.DismissedAlerts)
	}

	// 5. Same warning recurs later -> triggers as a brand-new notification!
	next, _ = m2.Update(providersLoadedMsg{gen: m2.view.loadGen, result: resWithWarn})
	m2 = next.(Model)
	if cnt, _ := m2.activeAlertSummary(); cnt != 2 {
		t.Fatalf("expected recurring warning after resolution to re-trigger (2 active alerts), got %d", cnt)
	}

	// 6. Clear all ('c') empties alerts cleanly.
	next, _ = m2.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'8'}})
	m2 = next.(Model)
	next, _ = m2.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	m2 = next.(Model)
	if cnt, _ := m2.activeAlertSummary(); cnt != 0 {
		t.Fatalf("expected 0 active alerts after clear-all, got %d", cnt)
	}
	if !strings.Contains(ansi.Strip(m2.View()), "No active alerts.") {
		t.Fatalf("expected empty alerts message after clear-all:\n%s", ansi.Strip(m2.View()))
	}
}

func TestUXRound2_DedicatedHistoryViewSortingFilteringAndInspect(t *testing.T) {
	sched, _ := core.NewCronSchedule("0 * * * *", "Etc/UTC")
	tOld := time.Date(2026, 12, 8, 8, 0, 0, 0, time.UTC)
	tMid := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	tNew := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

	jobs := []core.JobSpec{
		{
			ID:       "cron-ok",
			Source:   "cron",
			Title:    "/usr/local/bin/healthy-job.sh",
			Schedule: sched,
			RecentRuns: []core.RunRecord{
				{Start: tOld, Duration: 2 * time.Second, HasDuration: true, Outcome: core.RunOutcomeSuccess},
			},
		},
		{
			ID:       "systemd:user:fail-job.timer",
			Source:   "ssh:rocky-lab",
			Title:    "systemd:user:fail-job.timer",
			Schedule: sched,
			RecentRuns: []core.RunRecord{
				{Start: tNew, Duration: 75 * time.Second, HasDuration: true, Outcome: core.RunOutcomeFailure},
			},
		},
		{
			ID:       "cron-unknown",
			Source:   "cron",
			Title:    "unknown-outcome-job",
			Schedule: sched,
			RecentRuns: []core.RunRecord{
				{Start: tMid, HasDuration: false, Outcome: core.RunOutcomeUnknown},
			},
		},
	}

	app := core.NewAppState(jobs, nil)
	app.LocalHistory = core.HistorySummary{Availability: core.HistoryAvailable}
	m := NewModel(context.Background(), app)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 30})
	m = next.(Model)

	// Press '5' -> History view, newest-first order: fail-job (10:00) -> unknown (09:00) -> healthy (08:00).
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'5'}})
	m = next.(Model)
	if m.view.state != viewHistory {
		t.Fatalf("expected viewHistory on key 5, got %v", m.view.state)
	}
	entries := m.historyEntries()
	if len(entries) != 3 || entries[0].job.ID != "systemd:user:fail-job.timer" || entries[2].job.ID != "cron-ok" {
		t.Fatalf("expected newest-first history ordering, got %+v", entries)
	}
	histPlain := ansi.Strip(m.View())
	if !strings.Contains(histPlain, "[FAIL]") || !strings.Contains(histPlain, "fail-job") || !strings.Contains(histPlain, "healthy-job.sh") {
		t.Fatalf("expected formatted compact history rows:\n%s", histPlain)
	}

	// Press 'e' -> failures-only filter shows only the 1 failed run.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
	m = next.(Model)
	if len(m.historyEntries()) != 1 || !strings.Contains(ansi.Strip(m.View()), "failures only") {
		t.Fatalf("expected failures-only toggle to show 1 run, got %d", len(m.historyEntries()))
	}

	// Press Enter -> opens Job Inspector on that failed job!
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if !m.view.showInspector || !strings.Contains(ansi.Strip(m.View()), "fail-job.timer") {
		t.Fatalf("expected Enter in History to open Inspector on selected run's job:\n%s", ansi.Strip(m.View()))
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(Model)

	// Verify 44x14 compact bounds in History view.
	next, _ = m.Update(tea.WindowSizeMsg{Width: minTermWidth, Height: minTermHeight})
	m = next.(Model)
	outMin := m.View()
	if lipgloss.Width(outMin) > minTermWidth || lipgloss.Height(outMin) > minTermHeight {
		t.Fatalf("History view overflowed 44x14: %dx%d", lipgloss.Width(outMin), lipgloss.Height(outMin))
	}
}

func TestUXRound2_SettingsCollapsibleTreeGroupColorAndCompactNames(t *testing.T) {
	dir := privateTempDir(t)
	cfgPath := filepath.Join(dir, "config.json")
	store, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatalf("NewConfigStore: %v", err)
	}

	sched, _ := core.NewCronSchedule("0 * * * *", "Etc/UTC")
	jobs := []core.JobSpec{
		{ID: "cron:local-1", Source: "cron", Title: "/home/user/soak/canary.sh min5", Schedule: sched},
		{ID: "systemd:user:nightly-backup.timer", Source: "ssh:rocky-lab", Title: "systemd:user:nightly-backup.timer", Schedule: sched},
		{ID: "systemd:user:oneshot-container.timer", Source: "ssh:rocky-lab", Title: "systemd:user:oneshot-container.timer", Schedule: sched},
		{ID: "cron:health-check", Source: "ssh:rocky-lab", Title: "/usr/local/bin/health-check.sh", Schedule: sched},
	}

	app := core.NewAppState(jobs, nil)
	app.AttachConfigStore(store)
	m := NewModel(context.Background(), app)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 34})
	m = next.(Model)

	// 1. Open Settings (key '9'): starts collapsed (3 Tool Control toggles + 2 Host rows = 5 rows total).
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'9'}})
	m = next.(Model)
	if m.view.state != viewSettings {
		t.Fatalf("expected viewSettings on key 9, got %v", m.view.state)
	}
	rows := m.settingsTreeRows()
	if len(rows) != 5 {
		t.Fatalf("expected collapsed Settings tree (3 toggles + 2 hosts = 5 rows), got %d: %+v", len(rows), rows)
	}

	// 2. Toggle Hide system defaults right on Row 0 -> persists to config.json.
	next, saveCmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if !m.view.hideSystemDefaults || saveCmd == nil {
		t.Fatalf("expected Row 0 Enter to toggle hideSystemDefaults and persist")
	}
	next, _ = m.Update(saveCmd())
	m = next.(Model)

	// 3. Navigate to rocky-lab (row 4), expand -> shows cron (1) and systemd (2).
	m.view.settingsCursor = 4
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	rows = m.settingsTreeRows()
	if len(rows) != 7 {
		t.Fatalf("expected 7 rows after expanding rocky-lab (3 toggles + Local + rocky-lab + cron + systemd), got %d", len(rows))
	}

	// 4. Select rocky-lab -> systemd (row 6), press 'c', set #22C55E -> all rocky-lab systemd jobs turn green!
	m.view.settingsCursor = 6
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	m = next.(Model)
	if m.view.settingsState != settingsModeEditGroupColor {
		t.Fatalf("expected settingsModeEditGroupColor, got %d", m.view.settingsState)
	}
	m.view.input.SetValue("#22c55e")
	next, saveCmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if saveCmd == nil {
		t.Fatalf("expected group color edit to persist config")
	}
	next, _ = m.Update(saveCmd())
	m = next.(Model)

	if got := m.app.EffectiveJob(m.app.Jobs[1]).DisplayColor(); got != "#22C55E" {
		t.Fatalf("expected nightly-backup to inherit group color #22C55E, got %q", got)
	}
	if got := m.app.EffectiveJob(m.app.Jobs[2]).DisplayColor(); got != "#22C55E" {
		t.Fatalf("expected oneshot-container to inherit group color #22C55E, got %q", got)
	}
	if got := m.app.EffectiveJob(m.app.Jobs[3]).DisplayColor(); got != core.DefaultJobColor {
		t.Fatalf("expected rocky-lab cron job to stay default color, got %q", got)
	}

	// 5. Expand rocky-lab -> systemd -> shows compact job names ("nightly-backup", "oneshot-container").
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	treePlain := ansi.Strip(m.View())
	if !strings.Contains(treePlain, "nightly-backup") || strings.Contains(treePlain, "systemd:user:nightly-backup.timer") {
		t.Fatalf("expected compact job name 'nightly-backup' in Settings tree:\n%s", treePlain)
	}

	// 6. Highlight ONLY oneshot-container in orange (#F97316) via 'c' while sibling stays green (#22C55E).
	m = expandAndSelectSettingsJob(t, m, 2)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	m = next.(Model)
	m.view.input.SetValue("#F97316")
	next, saveCmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if saveCmd != nil {
		next, _ = m.Update(saveCmd())
		m = next.(Model)
	}
	if got := m.app.EffectiveJob(m.app.Jobs[2]).DisplayColor(); got != "#F97316" {
		t.Fatalf("expected oneshot-container custom highlight #F97316, got %q", got)
	}
	if got := m.app.EffectiveJob(m.app.Jobs[1]).DisplayColor(); got != "#22C55E" {
		t.Fatalf("expected sibling nightly-backup to remain green #22C55E, got %q", got)
	}

	// 7. Relaunch from disk -> group color, single-job highlight, and hideSystemDefaults all persist!
	store2, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	app2 := core.NewAppState(jobs, nil)
	app2.AttachConfigStore(store2)
	if !app2.HideSystemDefaults {
		t.Fatal("expected HideSystemDefaults persisted across restart")
	}
	if got := app2.EffectiveJob(jobs[1]).DisplayColor(); got != "#22C55E" {
		t.Fatalf("expected group color #22C55E persisted across restart, got %q", got)
	}
	if got := app2.EffectiveJob(jobs[2]).DisplayColor(); got != "#F97316" {
		t.Fatalf("expected per-job color #F97316 persisted across restart, got %q", got)
	}

	// 8. Clear per-job override via 'x' -> falls back to green group color; clear group color -> falls back to default.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
	m = next.(Model)
	if got := m.app.EffectiveJob(m.app.Jobs[2]).DisplayColor(); got != "#22C55E" {
		t.Fatalf("expected clearing per-job override to fall back to #22C55E, got %q", got)
	}
	// Jump up to parent group via 'h' and press 'x' to clear group color.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'h'}})
	m = next.(Model)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
	m = next.(Model)
	if got := m.app.EffectiveJob(m.app.Jobs[1]).DisplayColor(); got != core.DefaultJobColor {
		t.Fatalf("expected clearing group color to fall back to default %q, got %q", core.DefaultJobColor, got)
	}
}

func TestRC4_THR02_SettingsMCPCronTitleModeCycleAndPersistence(t *testing.T) {
	dir := privateTempDir(t)
	cfgPath := filepath.Join(dir, "config.json")
	store, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	app := core.NewAppState(nil, nil)
	app.AttachConfigStore(store)
	m := NewModel(context.Background(), app)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 30})
	m = next.(Model)

	// Open Settings (9), navigate to Row 1 (MCP cron titles).
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'9'}})
	m = next.(Model)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'j'}})
	m = next.(Model)

	view0 := ansi.Strip(m.View())
	if !strings.Contains(view0, "MCP cron titles: program-only (default)") {
		t.Fatalf("THR-02: expected default MCP cron titles row in Settings:\n%s", view0)
	}

	// Cycle program -> scrubbed via Space, persist to config.json.
	next, saveCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{' '}})
	m = next.(Model)
	if m.app.MCPCronTitleMode != core.MCPCronTitleScrubbed || saveCmd == nil {
		t.Fatalf("THR-02: expected scrubbed mode + save cmd, got mode=%q cmd=%v", m.app.MCPCronTitleMode, saveCmd != nil)
	}
	next, _ = m.Update(saveCmd())
	m = next.(Model)
	view1 := ansi.Strip(m.View())
	if !strings.Contains(view1, "MCP cron titles: scrubbed (best-effort)") {
		t.Fatalf("THR-02: expected scrubbed mode rendered in Settings:\n%s", view1)
	}

	// Relaunch from disk -> scrubbed persisted!
	store2, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	app2 := core.NewAppState(nil, nil)
	app2.AttachConfigStore(store2)
	if app2.MCPCronTitleMode != core.MCPCronTitleScrubbed {
		t.Fatalf("THR-02: expected scrubbed mode persisted across restart, got %q", app2.MCPCronTitleMode)
	}

	// Cycle scrubbed -> full -> program via Enter.
	next, saveCmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.app.MCPCronTitleMode != core.MCPCronTitleFull {
		t.Fatalf("THR-02: expected full mode, got %q", m.app.MCPCronTitleMode)
	}
	if saveCmd != nil {
		next, _ = m.Update(saveCmd())
		m = next.(Model)
	}
	next, saveCmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.app.MCPCronTitleMode != core.MCPCronTitleProgram {
		t.Fatalf("THR-02: expected wrap back to program mode, got %q", m.app.MCPCronTitleMode)
	}
	if saveCmd != nil {
		_, _ = m.Update(saveCmd())
	}
}

func TestUX2_DismissalNotPrunedDuringTransientHostOutage(t *testing.T) {
	dir := privateTempDir(t)
	cfgPath := filepath.Join(dir, "config.json")
	store, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatalf("NewConfigStore: %v", err)
	}

	rockyWarn := "cron: line 4 malformed entry skipped"
	k8sWarn := "k8s: job history capped at 10 runs/CronJob"

	app := core.NewAppState(nil, []core.JobProvider{stubTUIProvider{name: "cron"}})
	app.AttachConfigStore(store)
	m := NewModel(context.Background(), app)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 30})
	m = next.(Model)

	// 1. Both rocky-lab and k8s:prod emit warnings; user dismisses both ('c').
	bothWarnRes := core.ProviderLoadResult{
		Statuses: []core.ProviderStatus{
			{Name: "ssh:rocky-lab", Kind: core.SourceKindHost, Warnings: []string{rockyWarn}},
			{Name: "k8s:prod", Kind: core.SourceKindCluster, Warnings: []string{k8sWarn}},
		},
	}
	next, _ = m.Update(providersLoadedMsg{gen: m.view.loadGen, result: bothWarnRes})
	m = next.(Model)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'8'}})
	m = next.(Model)
	next, saveCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	m = next.(Model)
	if saveCmd != nil {
		next, _ = m.Update(saveCmd())
		m = next.(Model)
	}
	if len(m.app.DismissedAlerts) != 2 {
		t.Fatalf("expected 2 dismissed alerts, got %d", len(m.app.DismissedAlerts))
	}

	// 2. Transient outage on ssh:rocky-lab (Err != nil), while k8s:prod loads cleanly with its warning resolved.
	//    k8s:prod's dismissed warning MUST be pruned, while ssh:rocky-lab's MUST stay preserved (unobservable, not resolved).
	outageRes := core.ProviderLoadResult{
		Statuses: []core.ProviderStatus{
			{Name: "ssh:rocky-lab", Kind: core.SourceKindHost, Err: errors.New("connection timed out")},
			{Name: "k8s:prod", Kind: core.SourceKindCluster},
		},
	}
	next, pruneCmd := m.Update(providersLoadedMsg{gen: m.view.loadGen, result: outageRes})
	m = next.(Model)
	if pruneCmd != nil {
		next, _ = m.Update(pruneCmd())
		m = next.(Model)
	}
	if len(m.app.DismissedAlerts) != 1 {
		t.Fatalf("UX-2 expected k8s warning pruned and rocky-lab dismissal preserved (1 left), got %v", m.app.DismissedAlerts)
	}

	// 3. rocky-lab recovers with the SAME dismissed warning -> must stay quietly dismissed (0 active warnings),
	//    while if k8s:prod's resolved warning recurs later -> triggers fresh (1 active alert).
	recoverRes := core.ProviderLoadResult{
		Statuses: []core.ProviderStatus{
			{Name: "ssh:rocky-lab", Kind: core.SourceKindHost, Warnings: []string{rockyWarn}},
			{Name: "k8s:prod", Kind: core.SourceKindCluster, Warnings: []string{k8sWarn}},
		},
	}
	next, _ = m.Update(providersLoadedMsg{gen: m.view.loadGen, result: recoverRes})
	m = next.(Model)
	active := m.activeAlerts()
	if len(active) != 1 || active[0].Source != "k8s:prod" {
		t.Fatalf("UX-2 expected rocky-lab warning to stay dismissed and only k8s:prod to re-trigger, got %+v", active)
	}

	// 4. Cold restart while rocky-lab is down: dismissed rocky-lab warning loaded from disk must NOT be pruned on the failed first reload.
	store2, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	app2 := core.NewAppState(nil, []core.JobProvider{stubTUIProvider{name: "cron"}})
	app2.AttachConfigStore(store2)
	m2 := NewModel(context.Background(), app2)
	next, _ = m2.Update(tea.WindowSizeMsg{Width: 110, Height: 30})
	m2 = next.(Model)
	next, _ = m2.Update(providersLoadedMsg{gen: m2.view.loadGen, result: outageRes})
	m2 = next.(Model)
	if len(m2.app.DismissedAlerts) != 1 {
		t.Fatalf("UX-2 expected cold-restart dismissal preserved during host outage, got %v", m2.app.DismissedAlerts)
	}
	// When rocky-lab recovers cleanly with NO warning -> NOW it is genuinely resolved and pruned!
	allHealthyClean := core.ProviderLoadResult{
		Statuses: []core.ProviderStatus{
			{Name: "ssh:rocky-lab", Kind: core.SourceKindHost},
			{Name: "k8s:prod", Kind: core.SourceKindCluster},
		},
	}
	next, _ = m2.Update(providersLoadedMsg{gen: m2.view.loadGen, result: allHealthyClean})
	m2 = next.(Model)
	if len(m2.app.DismissedAlerts) != 0 {
		t.Fatalf("UX-2 expected dismissal pruned once rocky-lab loaded cleanly without warning, got %v", m2.app.DismissedAlerts)
	}
}

func TestSettingsCentralApprovalToggleEnableRotateDisableAndFailClosed(t *testing.T) {
	dir := privateTempDir(t)
	cfgPath := filepath.Join(dir, "config.json")
	auditPath := filepath.Join(dir, "security_audit.jsonl")
	prevLogger := core.SetDefaultSecurityAuditLogger(core.NewSecurityAuditLogger(auditPath))
	defer core.SetDefaultSecurityAuditLogger(prevLogger)

	store, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatalf("NewConfigStore: %v", err)
	}

	pub1, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub1Str := core.FormatEd25519PublicKey(pub1)
	fp1 := core.Ed25519PublicKeyFingerprint(pub1)
	pub2Str := core.FormatEd25519PublicKey(pub2)
	fp2 := core.Ed25519PublicKeyFingerprint(pub2)

	app := core.NewAppState(nil, nil)
	app.AttachConfigStore(store)
	m := NewModel(context.Background(), app)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 32})
	m = next.(Model)

	// Open Settings (key '9') and move to row 2 ("toggle:central_approval").
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'9'}})
	m = next.(Model)
	m.view.settingsCursor = 2
	plain := ansi.Strip(m.View())
	if !strings.Contains(plain, "[ ] Central signed approval: off (local TTY only)") {
		t.Fatalf("expected off central signed approval toggle row in Settings:\n%s", plain)
	}

	// Press Enter -> enters inline pubkey prompt.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.view.settingsState != settingsModeEditCentralPubKey {
		t.Fatalf("expected settingsModeEditCentralPubKey, got %d", m.view.settingsState)
	}

	// Submitting invalid pubkey with secret canary fails closed without enabling or echoing canary.
	canary := "ghp_CanaryCentralPubKeyNoEcho9999"
	m.view.input.SetValue(canary)
	next, saveCmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if saveCmd != nil || m.app.CentralApproval.Enabled {
		t.Fatalf("expected invalid pubkey to fail closed without enabling/saving")
	}
	if m.view.settingsState != settingsModeEditCentralPubKey {
		t.Fatalf("expected invalid pubkey to stay in edit mode, got %d", m.view.settingsState)
	}
	if strings.Contains(m.view.settingsError, canary) {
		t.Fatalf("expected static error without canary echo, got %q", m.view.settingsError)
	}

	// Submitting valid pub1 transitions to fingerprint confirmation (G-M3: paste+Enter NEVER pins directly!).
	m.view.input.SetValue(pub1Str)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.app.CentralApproval.Enabled || m.view.settingsState != settingsModeConfirmCentralApproval {
		t.Fatalf("G-M3 expected paste+Enter to enter fingerprint confirmation without enabling (state=%d enabled=%v)", m.view.settingsState, m.app.CentralApproval.Enabled)
	}
	confirmPlain := ansi.Strip(m.View())
	if !strings.Contains(confirmPlain, fp1) || !strings.Contains(confirmPlain, "Type 'yes' to confirm") {
		t.Fatalf("G-M3 expected confirmation view to display computed SHA-256 fingerprint %s and typed-yes prompt:\n%s", fp1, confirmPlain)
	}
	// Wrong confirmation text must fail closed without pinning.
	m.view.input.SetValue("no")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.app.CentralApproval.Enabled || m.view.settingsState != settingsModeConfirmCentralApproval {
		t.Fatalf("G-M3 expected non-'yes' confirmation to fail closed without pinning")
	}
	// Typing 'yes' + Enter pins synchronously and persists to config.json immediately.
	m.view.input.SetValue("yes")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)

	if !m.app.CentralApproval.Enabled || m.app.CentralApproval.PinnedApproverPubKey != pub1Str || m.app.CentralApproval.PinnedApproverKeyFP != fp1 {
		t.Fatalf("unexpected CentralApproval state after enable: %+v", m.app.CentralApproval)
	}
	hostID := m.app.CentralApproval.SubjectHostID
	if err := core.ValidateSubjectHostID(hostID); err != nil {
		t.Fatalf("expected valid generated subject_host_id, got %q: %v", hostID, err)
	}
	loaded, _, err := core.LoadConfigFull(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfigFull after enable: %v", err)
	}
	if !loaded.CentralApproval.Enabled || loaded.CentralApproval.PinnedApproverKeyFP != fp1 || loaded.CentralApproval.SubjectHostID != hostID {
		t.Fatalf("persisted config mismatch after enable: %+v", loaded.CentralApproval)
	}
	plainOn := ansi.Strip(m.View())
	if !strings.Contains(plainOn, "[x] Central signed approval: on") {
		t.Fatalf("expected enabled checkbox row in Settings:\n%s", plainOn)
	}

	// G-M2 Revocation durability: simulate external CLI disabling central_approval on disk while TUI holds
	// stale CentralApproval.Enabled=true; saving an unrelated TUI setting (Hide system defaults) MUST NOT
	// resurrect the revoked pin on disk!
	if _, err := core.UpdateCentralApprovalAtomic(cfgPath, loaded.CentralApproval, core.CentralApprovalConfig{
		Enabled:       false,
		SubjectHostID: hostID,
	}); err != nil {
		t.Fatalf("external disable UpdateCentralApprovalAtomic: %v", err)
	}
	m.view.settingsCursor = 0 // Hide system defaults
	next, saveCmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if saveCmd == nil {
		t.Fatalf("expected hide_system_defaults toggle to persist config")
	}
	next, _ = m.Update(saveCmd())
	m = next.(Model)
	afterStaleSave, _, err := core.LoadConfigFull(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfigFull after stale TUI save: %v", err)
	}
	if afterStaleSave.CentralApproval.Enabled || afterStaleSave.CentralApproval.PinnedApproverPubKey != "" {
		t.Fatalf("G-M2 violation: stale TUI save resurrected revoked central_approval on disk: %+v", afterStaleSave.CentralApproval)
	}
	if !afterStaleSave.HideSystemDefaults {
		t.Fatalf("expected unrelated TUI setting hide_system_defaults=true to still persist")
	}
	// Re-enable pub1 cleanly via TUI so we can test rotate + disable flows.
	m.app.CentralApproval = afterStaleSave.CentralApproval
	m.view.settingsCursor = 2
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	m.view.input.SetValue(pub1Str)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	m.view.input.SetValue("yes")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if !m.app.CentralApproval.Enabled || m.app.CentralApproval.PinnedApproverKeyFP != fp1 {
		t.Fatalf("expected re-enable to succeed, got %+v", m.app.CentralApproval)
	}

	// Press 'p' to rotate pinned pubkey -> pub2 (requires typed 'yes' fingerprint confirmation), preserving hostID.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	m = next.(Model)
	if m.view.settingsState != settingsModeEditCentralPubKey || !m.view.settingsCentralRotate {
		t.Fatalf("expected rotate pubkey edit mode on 'p', got state=%d rotate=%v", m.view.settingsState, m.view.settingsCentralRotate)
	}
	m.view.input.SetValue(pub2Str)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.view.settingsState != settingsModeConfirmCentralApproval || m.app.CentralApproval.PinnedApproverKeyFP != fp1 {
		t.Fatalf("G-M3 expected rotate paste+Enter to wait for typed 'yes' confirmation before swapping key")
	}
	m.view.input.SetValue("yes")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if !m.app.CentralApproval.Enabled || m.app.CentralApproval.PinnedApproverKeyFP != fp2 || m.app.CentralApproval.SubjectHostID != hostID {
		t.Fatalf("unexpected state after rotate: %+v", m.app.CentralApproval)
	}

	// Press Enter on enabled row -> requires typed 'yes' confirmation, then disables cleanly & clears pin.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.view.settingsState != settingsModeConfirmCentralApproval || !m.view.settingsCentralConfirmDisable || !m.app.CentralApproval.Enabled {
		t.Fatalf("G-M3 expected disable to require confirmation before mutating state")
	}
	m.view.input.SetValue("yes")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.app.CentralApproval.Enabled || m.app.CentralApproval.PinnedApproverPubKey != "" || m.app.CentralApproval.PinnedApproverKeyFP != "" || m.app.CentralApproval.SubjectHostID != hostID {
		t.Fatalf("unexpected state after disable: %+v", m.app.CentralApproval)
	}
	loadedDisabled, _, err := core.LoadConfigFull(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfigFull after disable: %v", err)
	}
	if loadedDisabled.CentralApproval.Enabled || loadedDisabled.CentralApproval.PinnedApproverPubKey != "" {
		t.Fatalf("persisted config mismatch after disable: %+v", loadedDisabled.CentralApproval)
	}

	// Verify audit trail recorded enable, rotate, and disable without canary leakage.
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	auditText := string(auditBytes)
	if strings.Contains(auditText, canary) {
		t.Fatalf("audit log must never contain rejected pubkey canary")
	}
	for _, want := range []string{"central_approval.config_updated", "central_approval_enable", "central_approval_rotate", "central_approval_disable", fp1, fp2} {
		if !strings.Contains(auditText, want) {
			t.Fatalf("expected %q in audit log, got:\n%s", want, auditText)
		}
	}

	// Fail closed when ConfigLoadFailed is true OR ConfigStore is nil (demo/no-config mode).
	m.app.ConfigLoadFailed = true
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.view.settingsState != settingsModeTree || m.app.CentralApproval.Enabled || !strings.Contains(m.view.settingsError, "Fix config error") {
		t.Fatalf("expected ConfigLoadFailed to fail closed on central approval toggle, got err=%q", m.view.settingsError)
	}
	m.app.ConfigLoadFailed = false
	m.app.ConfigStore = nil
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.view.settingsState != settingsModeTree || m.app.CentralApproval.Enabled || !strings.Contains(m.view.settingsError, "writable config.json") {
		t.Fatalf("expected nil ConfigStore to fail closed without false success, got err=%q", m.view.settingsError)
	}
}
