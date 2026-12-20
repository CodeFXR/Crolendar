package tui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"

	tea "github.com/charmbracelet/bubbletea"
)

func TestInboxRemoteAggregatedViewAndReadOnlyBoundary(t *testing.T) {
	app := core.NewAppState(nil, nil)
	if _, err := app.UpsertConfigHost("rocky", "Rocky"); err != nil {
		t.Fatal(err)
	}
	if _, err := app.UpsertConfigHost("oldbox", "OldBox"); err != nil {
		t.Fatal(err)
	}
	app.ProviderStatuses = []core.ProviderStatus{
		{
			Name: "ssh:rocky",
			Kind: core.SourceKindHost,
			Proposals: &core.DumpProposalsSummary{
				State:        core.ProposalsSummaryOK,
				PendingCount: 1,
				TotalCount:   1,
				Items: []core.DumpProposalItem{{
					ID:        "p-123456789abc",
					Title:     "DB vacuum \x1b[31mINJECT\x1b[0m",
					Target:    core.ExportTargetSystemd,
					Schedule:  "0 3 * * 0",
					UIStatus:  "waiting on you",
					CreatedAt: time.Now().UTC().Add(-5 * time.Minute),
				}},
			},
		},
		{
			Name:      "ssh:oldbox",
			Kind:      core.SourceKindHost,
			Proposals: &core.DumpProposalsSummary{State: core.ProposalsSummaryUnknown},
		},
	}

	m := NewModel(context.Background(), app)
	m.view.width = 120
	m.view.height = 40
	m.view.ready = true
	m.view.state = viewInbox
	m.view.focusGrid = true

	// IN-3: 1 remote pending + 1 unknown host -> Inbox(1+?) (never hides unknown as 0).
	if lbl := m.inboxSidebarLabel(); lbl != "Inbox(1+?)" {
		t.Fatalf("expected Inbox(1+?), got %q", lbl)
	}

	listOut := renderInboxView(m, 95, 34)
	// IN-10: honest freshness copy, zero "notification" wording.
	if !strings.Contains(listOut, "updated when you reload") || strings.Contains(strings.ToLower(listOut), "notification") {
		t.Fatalf("IN-10 freshness copy mismatch:\n%s", listOut)
	}
	// IN-3: unknown host surfaced distinctly.
	if !strings.Contains(listOut, "remote inbox unknown") {
		t.Fatalf("IN-3 expected remote inbox unknown notice:\n%s", listOut)
	}
	// IN-4: title sanitized (no raw ESC).
	if strings.Contains(listOut, "\x1b[31m") {
		t.Fatalf("IN-4 raw escape sequence leaked into Inbox view")
	}

	// Press Enter on the remote row -> opens read-only detail view with exact commands, NO hash.
	m2, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = m2.(Model)
	if cmd != nil || m.view.inboxState != inboxModeRemoteDetail {
		t.Fatalf("expected inboxModeRemoteDetail with nil cmd, got state=%d cmd=%v", m.view.inboxState, cmd != nil)
	}
	detailOut := renderInboxView(m, 95, 34)
	for _, want := range []string{
		"ssh -o UpdateHostKeys=no rocky",
		"crolendar-inbox show-proposal p-123456789abc",
		"crolendar-inbox approve --hash <hash-from-show-proposal> p-123456789abc",
	} {
		if !strings.Contains(detailOut, want) {
			t.Fatalf("expected %q in remote detail view, got:\n%s", want, detailOut)
		}
	}

	// IN-6: approve/reject/withdraw/remove keys MUST be no-ops on remote proposals.
	for _, key := range []rune{'a', 'x', 'w', 'd', 'o'} {
		mNext, actionCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{key}})
		if actionCmd != nil {
			t.Fatalf("IN-6 VIOLATION: key %q triggered a command on a remote proposal", string(key))
		}
		m = mNext.(Model)
		if m.view.inboxState != inboxModeRemoteDetail {
			t.Fatalf("IN-6 VIOLATION: key %q exited remote detail state", string(key))
		}
	}

	// Esc returns to list cleanly.
	m2, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = m2.(Model)
	if m.view.inboxState != inboxModeList {
		t.Fatalf("expected Esc to return to inboxModeList, got %d", m.view.inboxState)
	}
}

func TestInboxSidebarShowsUnknownWhenOnlyOldCoreHostExists(t *testing.T) {
	app := core.NewAppState(nil, nil)
	if _, err := app.UpsertConfigHost("oldbox", "OldBox"); err != nil {
		t.Fatal(err)
	}
	app.ProviderStatuses = []core.ProviderStatus{{
		Name:      "ssh:oldbox",
		Kind:      core.SourceKindHost,
		Proposals: &core.DumpProposalsSummary{State: core.ProposalsSummaryUnknown},
	}}
	m := NewModel(context.Background(), app)
	if lbl := m.inboxSidebarLabel(); lbl != "Inbox(?)" {
		t.Fatalf("IN-3 VIOLATION: expected Inbox(?) for unknown-only remote, got %q", lbl)
	}
}

func TestAuditR2_L5_TUIExportFailedDriftedEntersConfirmDrift(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := core.NewProposalStore(filepath.Join(dir, "proposals.json"))
	if err != nil {
		t.Fatal(err)
	}
	unitDir := filepath.Join(dir, "units")
	failEnable := true
	opts := core.ExportOptions{
		SystemdUnitDir: unitDir,
		SystemdRunner: func(ctx context.Context, args ...string) (string, error) {
			if failEnable && len(args) >= 2 && args[1] == "enable" {
				return "enable failed", errors.New("exit status 1")
			}
			return "", nil
		},
	}
	p, err := store.Propose(core.ProposeInput{
		Title:        "L5 TUI drift",
		Command:      "/usr/bin/true",
		ScheduleExpr: "0 5 * * *",
		Target:       core.ExportTargetSystemd,
		Proposer:     "user",
	})
	if err != nil {
		t.Fatal(err)
	}
	approver, err := core.NewHumanApprover("tui")
	if err != nil {
		t.Fatal(err)
	}
	failedProp, err := store.ApproveAndExport(context.Background(), approver, p.ID, p.ContentHash, opts)
	if err == nil || failedProp.State != core.ProposalExportFailed {
		t.Fatalf("expected export_failed, state=%q err=%v", failedProp.State, err)
	}
	// Hand-edit the written timer unit while keeping the marker.
	tmrPath := filepath.Join(unitDir, "crolendar-"+p.ID+".timer")
	orig, err := os.ReadFile(tmrPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmrPath, append(orig, []byte("# edited by hand\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	failEnable = false

	app := core.NewAppState(nil, nil)
	app.ProposalStore = store
	m := NewModel(context.Background(), app)
	m.exportOpts = opts
	m.view.width = 100
	m.view.height = 34
	m.view.ready = true
	m.view.state = viewInbox
	m.view.focusGrid = true

	// Load proposals via loadProposalsCmd -> must record DriftDrifted for export_failed.
	loadCmd := loadProposalsCmd(context.Background(), store, opts)
	m2, _ := m.Update(loadCmd())
	m = m2.(Model)
	if m.view.proposalDrifts[p.ID] != core.DriftDrifted {
		t.Fatalf("L5: expected loadProposalsCmd to record DriftDrifted for export_failed, got %q", m.view.proposalDrifts[p.ID])
	}

	// Open review screen -> verify T-03 review fields render visibly before approval.
	m.openProposalReview(0)
	reviewOut := renderInboxView(m, 96, 30)
	for _, want := range []string{p.ID, "Destination:", "/usr/bin/true", "0 5 * * *", "Force-drift:"} {
		if !strings.Contains(reviewOut, want) {
			t.Fatalf("T-03: TUI inbox review view missing %q:\n%s", want, reviewOut)
		}
	}
	// Press 'a' -> must open inboxModeConfirmDrift (action="export") with full T-03 summary.
	m2, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	m = m2.(Model)
	if cmd != nil || m.view.inboxState != inboxModeConfirmDrift || m.view.inboxDriftAction != "export" {
		t.Fatalf("L5: expected 'a' on drifted export_failed to open inboxModeConfirmDrift(export), got state=%d action=%q", m.view.inboxState, m.view.inboxDriftAction)
	}
	confirmOut := renderInboxView(m, 96, 30)
	for _, want := range []string{p.ID, "systemd", "Destination:", "/usr/bin/true", "0 5 * * *", "Force-drift: YES"} {
		if !strings.Contains(confirmOut, want) {
			t.Fatalf("T-03: TUI inboxModeConfirmDrift missing %q:\n%s", want, confirmOut)
		}
	}
	// Cancel and press 'd' -> must open inboxModeConfirmDrift (action="remove").
	m2, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = m2.(Model)
	m2, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m = m2.(Model)
	if cmd != nil || m.view.inboxState != inboxModeConfirmDrift || m.view.inboxDriftAction != "remove" {
		t.Fatalf("L5: expected 'd' on drifted export_failed to open inboxModeConfirmDrift(remove), got state=%d action=%q", m.view.inboxState, m.view.inboxDriftAction)
	}
	// Confirm 'y' -> runs ForceDrift removal cleanly.
	m2, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	m = m2.(Model)
	if cmd == nil {
		t.Fatal("L5: expected confirmation 'y' to dispatch ForceDrift remove cmd")
	}
	resMsg := cmd()
	m2, _ = m.Update(resMsg)
	m = m2.(Model)
	if m.view.inboxError != "" {
		t.Fatalf("L5: expected ForceDrift removal to succeed, got error: %q", m.view.inboxError)
	}
}
