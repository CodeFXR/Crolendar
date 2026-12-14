package tui

import (
	"context"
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
		"ssh rocky",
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
