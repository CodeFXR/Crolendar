package tui

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"github.com/CodeFXR/Crolendar/internal/core"
	"github.com/CodeFXR/Crolendar/internal/sshinit"

	tea "github.com/charmbracelet/bubbletea"
)

func TestHostsGuidedOnboardingFullWorkflow(t *testing.T) {
	probeCalls := 0
	trusted := false
	execCount := 0
	var execCmdName string
	var execCmdArgs []string

	app := core.NewAppState(nil, nil)
	app.Version = "0.1.0"
	m := NewModel(context.Background(), app)
	m.view.width = 120
	m.view.height = 40
	m.view.ready = true

	m.hostTester = func(ctx context.Context, target string) core.SSHTestResult {
		probeCalls++
		switch probeCalls {
		case 1:
			return core.SSHTestResult{Target: target, Kind: core.SSHTestHostKey, Summary: "host-key: SSH host key verification failed"}
		case 2:
			return core.SSHTestResult{Target: target, Kind: core.SSHTestAuthFailed, Summary: "auth-failed: non-interactive SSH authentication failed"}
		case 3:
			return core.SSHTestResult{Target: target, Kind: core.SSHTestNoCrolendar, Summary: "no-crolendar: crolendar binary not found"}
		default:
			return core.SSHTestResult{Target: target, Kind: core.SSHTestOK, JobCount: 4, Summary: "ok (4 jobs)"}
		}
	}
	m.hostKeyInspector = func(ctx context.Context, target string) sshinit.HostKeyInspection {
		return sshinit.HostKeyInspection{
			Target:         target,
			State:          sshinit.HostKeyUnknown,
			KnownHostsPath: "/tmp/known_hosts",
			Keys: []sshinit.ScannedKey{{
				KeyType:     "ssh-ed25519",
				Fingerprint: "SHA256:TestFingerprintValue1234567890",
				Line:        "192.168.1.50 ssh-ed25519 AAAA",
			}},
		}
	}
	m.hostKeyTruster = func(insp sshinit.HostKeyInspection) error {
		trusted = true
		return nil
	}
	m.localKeyInspector = func(ctx context.Context, target string) sshinit.LocalKeyInfo {
		return sshinit.LocalKeyInfo{
			HasAgentKeys: false,
			PubKeyPath:   "/home/jvm/.ssh/id_ed25519.pub",
		}
	}
	m.execProcessFn = func(cmd *exec.Cmd, fn tea.ExecCallback) tea.Cmd {
		execCount++
		execCmdName = cmd.Path
		execCmdArgs = append([]string(nil), cmd.Args...)
		return func() tea.Msg {
			return fn(nil)
		}
	}
	m.remoteArchDetector = func(ctx context.Context, target, version string) sshinit.RemoteArchInfo {
		return sshinit.FormatCoreInstallInfo("Linux x86_64", version)
	}

	// Switch to Hosts (6) and start Add Host wizard.
	m2, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'6'}})
	m = m2.(Model)
	m2, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	m = m2.(Model)
	m.view.input.SetValue("ops@192.168.1.50")
	m2, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = m2.(Model)
	m.view.input.SetValue("prod-db")
	m2, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = m2.(Model)

	// Step 1: initial probe returns host-key failure -> triggers InspectHostKey.
	m2, cmd = m.Update(cmd())
	m = m2.(Model)
	if cmd == nil || !m.view.hostsInitBusy {
		t.Fatalf("expected InspectHostKey cmd after SSHTestHostKey")
	}
	m2, _ = m.Update(cmd())
	m = m2.(Model)
	rendered := renderHostsView(m, 95, 34)
	if !strings.Contains(rendered, "SHA256:TestFingerprintValue1234567890") || !strings.Contains(rendered, "[y] Trust key") {
		t.Fatalf("expected fingerprint and [y] Trust key in view, got:\n%s", rendered)
	}

	// Step 2: press 'y' -> trusts key -> automatically re-probes -> auth-failed -> inspects local keys.
	m2, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	m = m2.(Model)
	m2, cmd = m.Update(cmd()) // hostKeyTrustMsg -> re-probe cmd
	m = m2.(Model)
	if !trusted {
		t.Fatalf("expected hostKeyTruster to be invoked")
	}
	m2, cmd = m.Update(cmd()) // hostTestMsg (auth-failed) -> inspectLocalKeysCmd
	m = m2.(Model)
	m2, _ = m.Update(cmd()) // hostLocalKeysMsg
	m = m2.(Model)
	rendered = renderHostsView(m, 95, 34)
	if !strings.Contains(rendered, "[c] Copy key (OpenSSH)") {
		t.Fatalf("expected [c] Copy key prompt, got:\n%s", rendered)
	}

	// Step 3: press 'c' -> hands off to OpenSSH ssh-copy-id -> returns -> auto re-probes -> no-crolendar -> detects arch.
	m2, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	m = m2.(Model)
	if execCount != 1 || !strings.Contains(strings.Join(execCmdArgs, " "), "-o StrictHostKeyChecking=yes") {
		t.Fatalf("expected ssh-copy-id handover with StrictHostKeyChecking=yes, got name=%q args=%v", execCmdName, execCmdArgs)
	}
	m2, cmd = m.Update(cmd()) // hostExecDoneMsg -> re-probe cmd
	m = m2.(Model)
	m2, cmd = m.Update(cmd()) // hostTestMsg (no-crolendar) -> detectRemoteArchCmd
	m = m2.(Model)
	m2, _ = m.Update(cmd()) // hostRemoteArchMsg
	m = m2.(Model)
	rendered = renderHostsView(m, 95, 34)
	if !strings.Contains(rendered, "crolendar-core_0.1.0_linux_amd64.tar.gz") || !strings.Contains(rendered, "/usr/local/bin/crolendar-core") {
		t.Fatalf("expected arch-matched install command in card, got:\n%s", rendered)
	}

	// Step 4: press 't' after user installs crolendar-core -> ok (4 jobs) -> press Enter to save!
	m2, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'t'}})
	m = m2.(Model)
	m2, _ = m.Update(cmd())
	m = m2.(Model)
	if m.view.hostsTestResult == nil || m.view.hostsTestResult.Kind != core.SSHTestOK {
		t.Fatalf("expected SSHTestOK after retry, got %+v", m.view.hostsTestResult)
	}
	m2, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = m2.(Model)
	if m.view.hostsState != 0 || len(m.app.ConfigHosts) != 1 || m.app.ConfigHosts[0].Target != "ops@192.168.1.50" {
		t.Fatalf("expected saved host in list, state=%d hosts=%+v", m.view.hostsState, m.app.ConfigHosts)
	}
}

func TestHostsGuidedOnboardingHostKeyChangedBlocksTrust(t *testing.T) {
	trustCalled := false
	m := NewModel(context.Background(), core.NewAppState(nil, nil))
	m.view.width = 120
	m.view.height = 40
	m.view.ready = true
	m.view.state = viewHosts
	m.view.focusGrid = true
	m.view.hostsState = 3
	m.view.hostsDraftTarget = "prod-1"
	m.view.hostsTestResult = &core.SSHTestResult{Target: "prod-1", Kind: core.SSHTestHostKey, Summary: "host-key: mismatch"}
	m.view.hostsKeyInsp = &sshinit.HostKeyInspection{
		Target: "prod-1",
		State:  sshinit.HostKeyChanged,
		Error:  "existing host key mismatch in ~/.ssh/known_hosts",
	}
	m.hostKeyTruster = func(insp sshinit.HostKeyInspection) error {
		trustCalled = true
		return nil
	}

	rendered := renderHostsView(m, 95, 34)
	if !strings.Contains(rendered, "HARD STOP") || strings.Contains(rendered, "[y] Trust") {
		t.Fatalf("expected HARD STOP without [y] Trust option, got:\n%s", rendered)
	}

	// Pressing 'y' MUST do nothing on HostKeyChanged (TR-1).
	m2, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	_ = m2
	if cmd != nil || trustCalled {
		t.Fatalf("pressing 'y' on HostKeyChanged must be ignored (cmd=%v trustCalled=%v)", cmd != nil, trustCalled)
	}
}

func TestHostsReloadClearsStaleLastTestError(t *testing.T) {
	app := core.NewAppState(nil, nil)
	if _, err := app.UpsertConfigHost("rocky", "Rocky"); err != nil {
		t.Fatal(err)
	}
	m := NewModel(context.Background(), app)
	m.view.width = 120
	m.view.height = 40
	m.view.ready = true
	m.view.state = viewHosts
	m.view.focusGrid = true

	// Simulate failed probe before crolendar-core was installed on rocky.
	m2, _ := m.Update(hostTestMsg{
		gen:    m.view.hostTestGen,
		target: "rocky",
		res: core.SSHTestResult{
			Target:  "rocky",
			Kind:    core.SSHTestNoCrolendar,
			Summary: "no-crolendar: remote host rocky: crolendar binary not found on remote host",
		},
	})
	m = m2.(Model)
	before := renderHostsView(m, 95, 34)
	if !strings.Contains(before, "crolendar binary not found") {
		t.Fatalf("expected failed test summary before reload, got:\n%s", before)
	}

	// Simulate pressing 'r' reload after installing crolendar-core remotely.
	m2, _ = m.Update(providersLoadedMsg{
		gen: m.view.loadGen,
		result: core.ProviderLoadResult{
			Jobs: []core.JobSpec{
				{ID: "j1", Title: "dnf-makecache.timer", Source: "ssh:rocky", Schedule: core.Schedule{Kind: core.ScheduleCron, CronExpr: "0 * * * *"}},
				{ID: "j2", Title: "logrotate.timer", Source: "ssh:rocky", Schedule: core.Schedule{Kind: core.ScheduleCron, CronExpr: "0 0 * * *"}},
			},
			Statuses: []core.ProviderStatus{
				{Name: "ssh:rocky", Err: nil},
			},
		},
	})
	m = m2.(Model)
	after := renderHostsView(m, 95, 34)
	if strings.Contains(after, "crolendar binary not found") || strings.Contains(after, "no-crolendar") {
		t.Fatalf("expected reload to clear stale no-crolendar error, got:\n%s", after)
	}
	if !strings.Contains(after, "ok (2 jobs)") {
		t.Fatalf("expected live ok (2 jobs) status after reload, got:\n%s", after)
	}
	if m.view.hostsError != "" {
		t.Fatalf("expected hostsError cleared after complete reload, got %q", m.view.hostsError)
	}
}

func TestAuditF1_TUIShowsAllScannedFingerprintsBeforeTrust(t *testing.T) {
	m := NewModel(context.Background(), core.NewAppState(nil, nil))
	m.view.width = 120
	m.view.height = 40
	m.view.ready = true
	m.view.state = viewHosts
	m.view.focusGrid = true
	m.view.hostsState = 3
	m.view.hostsDraftTarget = "prod-3keys"
	m.view.hostsTestResult = &core.SSHTestResult{Target: "prod-3keys", Kind: core.SSHTestHostKey, Summary: "host-key: unknown"}
	m.view.hostsKeyInsp = &sshinit.HostKeyInspection{
		Target:         "prod-3keys",
		State:          sshinit.HostKeyUnknown,
		KnownHostsPath: "/tmp/known_hosts",
		Keys: []sshinit.ScannedKey{
			{KeyType: "ssh-ed25519", Fingerprint: "SHA256:KeyOneEd25519Fingerprint111111", Line: "prod-3keys ssh-ed25519 AAAA"},
			{KeyType: "ecdsa-sha2-nistp256", Fingerprint: "SHA256:KeyTwoEcdsaFingerprint2222222", Line: "prod-3keys ecdsa-sha2-nistp256 AAAA"},
			{KeyType: "ssh-rsa", Fingerprint: "SHA256:KeyThreeRsaFingerprint3333333", Line: "prod-3keys ssh-rsa AAAA"},
		},
	}

	for _, tc := range []struct {
		name string
		w, h int
	}{
		{"normal", 100, 34},
		{"compact", 90, 20},
	} {
		rendered := renderHostsView(m, tc.w, tc.h)
		for _, want := range []string{"KeyOneEd25519", "KeyTwoEcdsa", "KeyThreeRsa", "Trust all 3 keys"} {
			if !strings.Contains(rendered, want) {
				t.Fatalf("F1 (%s): expected %q rendered before trust, got:\n%s", tc.name, want, rendered)
			}
		}
	}
}

func TestAuditR2_F1_SmallTerminalBlocksTrustAndLongFingerprintsWrapUntruncated(t *testing.T) {
	trusted := false
	m := NewModel(context.Background(), core.NewAppState(nil, nil))
	m.view.width = minTermWidth   // 44
	m.view.height = minTermHeight // 14
	m.view.ready = true
	m.view.state = viewHosts
	m.view.focusGrid = true
	m.view.hostsState = 3
	m.view.hostsDraftTarget = "prod-small"
	m.view.hostsTestResult = &core.SSHTestResult{Target: "prod-small", Kind: core.SSHTestHostKey, Summary: "host-key: unknown"}
	m.view.hostsKeyInsp = &sshinit.HostKeyInspection{
		Target:         "prod-small",
		State:          sshinit.HostKeyUnknown,
		KnownHostsPath: "/tmp/known_hosts",
		Keys: []sshinit.ScannedKey{
			{KeyType: "ssh-ed25519", Fingerprint: "SHA256:KeyOneEd25519Fingerprint111111111111111111", Line: "prod-small ssh-ed25519 AAAA"},
			{KeyType: "ecdsa-sha2-nistp256", Fingerprint: "SHA256:KeyTwoEcdsaFingerprint2222222222222222222", Line: "prod-small ecdsa-sha2-nistp256 AAAA"},
			{KeyType: "ssh-rsa", Fingerprint: "SHA256:KeyThreeRsaFingerprint3333333333333333333", Line: "prod-small ssh-rsa AAAA"},
		},
	}
	m.hostKeyTruster = func(insp sshinit.HostKeyInspection) error {
		trusted = true
		return nil
	}

	// At minimum terminal 44x14, all 3 fingerprints cannot fit untruncated:
	// [y] Trust must be hidden and pressing 'y' MUST block trust with a resize error.
	bodyH, availW := m.layoutDimensions()
	smallView := renderHostsView(m, availW, bodyH)
	if strings.Contains(smallView, "[y] Trust") {
		t.Fatalf("F1: expected [y] Trust hidden at small terminal 44x14, got:\n%s", smallView)
	}
	if !strings.Contains(strings.ToLower(smallView), "resize terminal") {
		t.Fatalf("F1: expected resize prompt at 44x14, got:\n%s", smallView)
	}
	m2, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	m = m2.(Model)
	if cmd != nil || trusted {
		t.Fatalf("F1: expected 'y' trust to be blocked at 44x14 (cmd=%v trusted=%v)", cmd != nil, trusted)
	}
	if !strings.Contains(strings.ToLower(m.view.hostsInitErr), "too small") {
		t.Fatalf("F1: expected hostsInitErr resize message after blocked 'y', got %q", m.view.hostsInitErr)
	}

	// Enlarge terminal so wrapped fingerprints fit cleanly: every character of every
	// fingerprint appears untruncated (even on narrow width where wrapping occurs) and 'y' succeeds.
	m.view.width = 76
	m.view.height = 30
	m.view.hostsInitErr = ""
	bodyH, availW = m.layoutDimensions()
	wrappedView := renderHostsView(m, availW, bodyH)
	if strings.Contains(wrappedView, "…") && strings.Contains(wrappedView, "SHA256:") {
		// Ensure no fingerprint line was truncated with ellipsis.
		for _, line := range strings.Split(wrappedView, "\n") {
			if strings.Contains(line, "SHA256:") && strings.Contains(line, "…") {
				t.Fatalf("F1: fingerprint line was truncated with ellipsis: %q", line)
			}
		}
	}
	// Strip whitespace/box borders so wrapped tails are verified verbatim.
	compactText := strings.NewReplacer("\n", "", " ", "", "│", "").Replace(wrappedView)
	for _, want := range []string{
		"KeyOneEd25519Fingerprint111111111111111111",
		"KeyTwoEcdsaFingerprint2222222222222222222",
		"KeyThreeRsaFingerprint3333333333333333333",
	} {
		if !strings.Contains(compactText, want) {
			t.Fatalf("F1: expected full untruncated fingerprint %q in wrapped view:\n%s", want, wrappedView)
		}
	}
	m2, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	m = m2.(Model)
	if cmd == nil {
		t.Fatalf("F1: expected 'y' to proceed once terminal is large enough (err=%q)", m.view.hostsInitErr)
	}
	_ = cmd()
	if !trusted {
		t.Fatal("F1: expected hostKeyTruster to run after terminal enlarged")
	}
}

func TestPhase5_Item4_TUISSHCopyIDSingleKeyNoOfferAll(t *testing.T) {
	app := core.NewAppState(nil, nil)
	m := NewModel(context.Background(), app)
	m.view.width = 120
	m.view.height = 40
	m.view.ready = true
	m.view.state = viewHosts
	m.view.hostsState = 3
	m.view.hostsDraftTarget = "ops@192.168.1.50"
	m.view.hostsTestResult = &core.SSHTestResult{Target: "ops@192.168.1.50", Kind: core.SSHTestAuthFailed, Summary: "auth-failed"}
	m.view.hostsLocalKeys = &sshinit.LocalKeyInfo{
		HasAgentKeys: true,
		PubKeyPath:   "/home/jvm/.ssh/id_ed25519.pub",
	}
	var gotArgs []string
	m.execProcessFn = func(cmd *exec.Cmd, fn tea.ExecCallback) tea.Cmd {
		gotArgs = append([]string(nil), cmd.Args...)
		return func() tea.Msg { return fn(nil) }
	}

	rendered := renderHostsView(m, 110, 34)
	if strings.Contains(rendered, "all ssh-agent keys") {
		t.Fatalf("TUI must never offer all ssh-agent keys:\n%s", rendered)
	}
	m2, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	_ = m2.(Model)
	if cmd == nil {
		t.Fatal("expected 'c' with explicit file key candidate to launch ssh-copy-id")
	}
	joined := strings.Join(gotArgs, " ")
	if !strings.Contains(joined, "-i /home/jvm/.ssh/id_ed25519.pub") || !strings.Contains(joined, "-o IdentitiesOnly=yes") {
		t.Fatalf("TUI ssh-copy-id must pass explicit -i and -o IdentitiesOnly=yes, got: %v", gotArgs)
	}

	// Multi-key picker: pressing 'j' selects second key, 'c' passes ONLY that key, and 'Esc' dismisses fail-closed.
	m.view.hostsInitBusy = false
	m.view.hostsLocalKeys = &sshinit.LocalKeyInfo{
		HasAgentKeys: true,
		Keys: []sshinit.LocalKeyCandidate{
			{Source: "file", KeyType: "ssh-ed25519", Fingerprint: "SHA256:TUIOneFP", Comment: "ops@host", PubKeyPath: "/home/jvm/.ssh/id_one.pub"},
			{Source: "file", KeyType: "ssh-ed25519", Fingerprint: "SHA256:TUITwoFP", Comment: sshinit.SanitizeSSHKeyComment("com.example.ghp_TUICanary888"), PubKeyPath: "/home/jvm/.ssh/id_two.pub"},
		},
	}
	m.view.hostsKeyCursor = 0
	multiView := renderHostsView(m, 110, 34)
	if strings.Contains(multiView, "TUICanary888") {
		t.Fatalf("TUI key picker leaked canary comment:\n%s", multiView)
	}
	m3, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'j'}})
	m = m3.(Model)
	if m.view.hostsKeyCursor != 1 {
		t.Fatalf("expected 'j' to move key picker cursor to 1, got %d", m.view.hostsKeyCursor)
	}
	gotArgs = nil
	m3, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	m = m3.(Model)
	if cmd == nil {
		t.Fatal("expected 'c' to build single-key ssh-copy-id for selected second key")
	}
	joined2 := strings.Join(gotArgs, " ")
	if !strings.Contains(joined2, "-i /home/jvm/.ssh/id_two.pub") || !strings.Contains(joined2, "-o IdentitiesOnly=yes") {
		t.Fatalf("expected second selected key in ssh-copy-id args, got %v", gotArgs)
	}
	// Esc dismisses without invoking ssh-copy-id.
	m.view.hostsInitBusy = false
	gotArgs = nil
	m3, escCmd := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = m3.(Model)
	if m.view.hostsState != 0 || escCmd != nil || len(gotArgs) != 0 {
		t.Fatalf("expected Esc to dismiss host wizard fail-closed without running ssh-copy-id")
	}
}
