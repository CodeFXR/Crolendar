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

func TestRC1_T03_ConfirmDriftLongCommandScrollGateAtSmallTerminal(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := core.NewProposalStore(filepath.Join(cfgDir, "proposals.json"))
	if err != nil {
		t.Fatal(err)
	}
	k8sOut := filepath.Join(dir, "longcmd.yaml")

	// Craft a ~4 KiB benign prefix + distinct tail marker (long-prefix-hides-suffix attack).
	tailMarker := "TAIL_PAYLOAD_MARKER_999"
	prefix := "/usr/bin/echo " + strings.Repeat("benign_arg ", 340)
	longCmd := prefix + "&& " + tailMarker
	if len(longCmd) > 4096 {
		longCmd = longCmd[:4096-len(tailMarker)-4] + " && " + tailMarker
	}

	p, err := store.Propose(core.ProposeInput{
		Title:         "Long prefix drift test",
		Command:       longCmd,
		ScheduleKind:  core.ScheduleCron,
		ScheduleExpr:  "15 4 * * *",
		Target:        core.ExportTargetK8sYAML,
		K8sNamespace:  "ops-ns",
		K8sImage:      "alpine:3.20",
		K8sOutputPath: k8sOut,
		Proposer:      "user",
	})
	if err != nil {
		t.Fatal(err)
	}
	approver, err := core.NewHumanApprover("cli")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApproveAndExport(context.Background(), approver, p.ID, p.ContentHash, core.ExportOptions{}); err != nil {
		t.Fatal(err)
	}
	// Hand-edit on-disk YAML so drift is detected.
	origYAML, err := os.ReadFile(k8sOut)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(k8sOut, append(origYAML, []byte("\n# drifted\n")...), 0o600); err != nil {
		t.Fatal(err)
	}

	app := core.NewAppState(nil, nil)
	app.ProposalStore = store
	m := NewModel(context.Background(), app)
	// Minimum supported small terminal size (44x14).
	m.view.width = 44
	m.view.height = 14
	m.view.ready = true
	m.view.state = viewInbox
	m.view.focusGrid = true

	loadCmd := loadProposalsCmd(context.Background(), store, core.ExportOptions{})
	m2, _ := m.Update(loadCmd())
	m = m2.(Model)

	m.openProposalReview(0)
	m2, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	m = m2.(Model)
	if cmd != nil || m.view.inboxState != inboxModeConfirmDrift {
		t.Fatalf("expected inboxModeConfirmDrift, got state=%d cmd=%v", m.view.inboxState, cmd)
	}

	// Before scrolling to the bottom, [y] and Enter MUST be refused!
	for _, key := range []tea.KeyMsg{
		{Type: tea.KeyRunes, Runes: []rune{'y'}},
		{Type: tea.KeyEnter},
	} {
		m2, cmd = m.Update(key)
		m = m2.(Model)
		if cmd != nil || m.view.inboxState != inboxModeConfirmDrift {
			t.Fatalf("T-03: ConfirmDrift accepted %v while 4KiB command tail was off-screen!", key)
		}
		if !strings.Contains(strings.ToLower(m.view.inboxError), "scroll") {
			t.Fatalf("T-03: expected scroll-to-bottom guidance on blocked confirm, got %q", m.view.inboxError)
		}
	}

	// Initial clipped view must show the pinned unseen-lines gate (even at 44x14 with warnings).
	m.view.inboxWarnings = []string{"proposals store: quarantined #2 (invalid hash)"}
	topView := m.View()
	if !strings.Contains(topView, "unseen") {
		t.Fatalf("T-03: expected pinned unseen-lines prompt on clipped 44x14 ConfirmDrift view:\n%s", topView)
	}

	// RC Fix 1: Jumping straight to End renders Force-drift: YES at bottom,
	// yet MUST NOT unlock [y]/Enter because middle lines were never viewed!
	m2, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnd})
	m = m2.(Model)
	endView := m.View()
	if !strings.Contains(endView, "Force-drift: YES") {
		t.Fatalf("T-03: expected Force-drift: YES visible at bottom:\n%s", endView)
	}
	if m.inboxConfirmDriftCanConfirm() || m.inboxConfirmDriftUnseenCount() == 0 {
		t.Fatalf("RC Fix 1: pressing End alone bypassed viewed-all tracking (unseen=%d)", m.inboxConfirmDriftUnseenCount())
	}
	for _, key := range []tea.KeyMsg{
		{Type: tea.KeyRunes, Runes: []rune{'y'}},
		{Type: tea.KeyEnter},
	} {
		m2, cmd = m.Update(key)
		m = m2.(Model)
		if cmd != nil || m.view.inboxState != inboxModeConfirmDrift {
			t.Fatalf("RC Fix 1: ConfirmDrift accepted %v after End-only jump with middle lines unseen!", key)
		}
		if !strings.Contains(strings.ToLower(m.view.inboxError), "not yet viewed") {
			t.Fatalf("RC Fix 1: expected unseen-lines error after End-only jump, got %q", m.view.inboxError)
		}
	}

	// Verify Title, Proposer, and tailMarker are present in the wrapped confirm body lines (zero truncation).
	bodyH, availW := m.layoutDimensions()
	_, bodyLines, _, _, _ := inboxConfirmDriftLayout(m, availW, bodyH)
	joinedNoSpaces := strings.Join(bodyLines, "")
	for _, want := range []string{"Title:", "Long prefix drift test", "Proposer:", "user", tailMarker} {
		if !strings.Contains(joinedNoSpaces, want) {
			t.Fatalf("T-03: expected %q in wrapped ConfirmDrift body lines", want)
		}
	}

	// Scroll back to Home and page through EVERY wrapped line -> unseen hits 0 and unlocks [y].
	m2, _ = m.Update(tea.KeyMsg{Type: tea.KeyHome})
	m = m2.(Model)
	for step := 0; step < len(bodyLines)+5 && !m.inboxConfirmDriftCanConfirm(); step++ {
		m2, _ = m.Update(tea.KeyMsg{Type: tea.KeyPgDown})
		m = m2.(Model)
	}
	if !m.inboxConfirmDriftCanConfirm() {
		t.Fatalf("RC Fix 1: expected ConfirmDrift to unlock after paging through all lines (unseen=%d)", m.inboxConfirmDriftUnseenCount())
	}

	// Now [y] MUST succeed and dispatch the ForceDrift re-export command.
	m2, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	m = m2.(Model)
	if cmd == nil {
		t.Fatal("T-03: expected [y] after viewing every ConfirmDrift line to dispatch export cmd")
	}
}

func TestAuditFix_R2_TUIErrorPathSurfacesAuditCompletionWarning(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	prevLogger := core.SetDefaultSecurityAuditLogger(core.NewSecurityAuditLogger(""))
	defer core.SetDefaultSecurityAuditLogger(prevLogger)
	workDir := t.TempDir()
	store, err := core.NewProposalStore(filepath.Join(workDir, "proposals.json"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := store.Propose(core.ProposeInput{
		Title:        "TUI Error Path Audit Warn",
		Command:      "/usr/bin/true",
		ScheduleKind: core.ScheduleCron,
		ScheduleExpr: "0 4 * * *",
		Target:       core.ExportTargetSystemd,
		Proposer:     "user",
		Channel:      core.AuditChannelTUI,
	})
	if err != nil {
		t.Fatal(err)
	}
	auditPath, err := core.ResolveSecurityAuditPath("")
	if err != nil {
		t.Fatal(err)
	}
	// Make systemd export fail AFTER intent write, and chmod security_audit.jsonl
	// to 0644 inside the failing systemd runner so the post-failure completion
	// emit (proposal.export_failed) also fails!
	opts := core.ExportOptions{
		SystemdUnitDir: filepath.Join(workDir, "systemd-user"),
		SystemdRunner: func(ctx context.Context, args ...string) (string, error) {
			_ = os.Chmod(auditPath, 0o644)
			return "daemon-reload failed", context.DeadlineExceeded
		},
	}

	cmd := approveExportProposalCmd(context.Background(), store, p.ID, p.ContentHash, opts)
	msg := cmd()
	actionMsg, ok := msg.(proposalActionMsg)
	if !ok {
		t.Fatalf("expected proposalActionMsg, got %T", msg)
	}
	if actionMsg.err == nil {
		t.Fatal("expected systemd export error")
	}
	if len(actionMsg.auditWarnings) == 0 {
		t.Fatalf("R-2: expected completion-audit warning attached on error path, got %+v", actionMsg)
	}

	m := newModel(nil)
	m.app.ProposalStore = store
	updated, _ := m.Update(actionMsg)
	m = updated.(Model)
	if !strings.Contains(m.view.inboxError, "WARNING:") || !strings.Contains(m.view.inboxError, "completion write failed") {
		t.Fatalf("R-2: TUI error banner must surface completion audit warning on error path, got inboxError=%q", m.view.inboxError)
	}
}
