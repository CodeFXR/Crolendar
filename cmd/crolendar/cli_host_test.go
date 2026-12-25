package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CodeFXR/Crolendar/internal/core"
	"github.com/CodeFXR/Crolendar/internal/sshinit"
)

func TestRunHostInitFullWorkflowAndSave(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	probe := 0
	trusted := false
	copyRan := false
	var out, errBuf bytes.Buffer

	deps := hostInitDeps{
		// Responses: 'y' trust host key, '1' select single SSH key, 'y' retry after crolendar-core install
		stdin:   strings.NewReader("y\n1\ny\n"),
		stdout:  &out,
		stderr:  &errBuf,
		isTTY:   func() bool { return true },
		version: "0.1.0",
		hostTester: func(ctx context.Context, target string) core.SSHTestResult {
			probe++
			switch probe {
			case 1:
				return core.SSHTestResult{Target: target, Kind: core.SSHTestHostKey, Summary: "host-key: unknown"}
			case 2:
				return core.SSHTestResult{Target: target, Kind: core.SSHTestAuthFailed, Summary: "auth-failed: permission denied"}
			case 3:
				return core.SSHTestResult{Target: target, Kind: core.SSHTestNoCrolendar, Summary: "no-crolendar: missing"}
			default:
				return core.SSHTestResult{Target: target, Kind: core.SSHTestOK, JobCount: 2, Summary: "ok (2 jobs)"}
			}
		},
		hostKeyInspector: func(ctx context.Context, target string) sshinit.HostKeyInspection {
			return sshinit.HostKeyInspection{
				Target:         target,
				State:          sshinit.HostKeyUnknown,
				KnownHostsPath: "/tmp/known_hosts",
				Keys: []sshinit.ScannedKey{{
					KeyType:     "ssh-ed25519",
					Fingerprint: "SHA256:CliTestFingerprint1234567890",
					Line:        "10.0.0.5 ssh-ed25519 AAAA",
				}},
			}
		},
		hostKeyTruster: func(insp sshinit.HostKeyInspection) error {
			trusted = true
			return nil
		},
		localKeyInspector: func(ctx context.Context, target string) sshinit.LocalKeyInfo {
			return sshinit.LocalKeyInfo{
				HasAgentKeys: true,
				Keys: []sshinit.LocalKeyCandidate{{
					Source:        "ssh-agent",
					KeyType:       "ssh-ed25519",
					Fingerprint:   "SHA256:AgentKeyOne12345678901234567890123456789012",
					Comment:       "ops@workstation",
					PublicKeyLine: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB\n",
				}},
			}
		},
		remoteArchDetector: func(ctx context.Context, target, ver string) sshinit.RemoteArchInfo {
			return sshinit.FormatCoreInstallInfo("Linux aarch64", ver)
		},
		runInteractive: func(cmd *exec.Cmd) error {
			copyRan = true
			joined := strings.Join(cmd.Args, " ")
			if !strings.Contains(joined, "-o StrictHostKeyChecking=yes") || !strings.Contains(joined, "-o IdentitiesOnly=yes") || !strings.Contains(joined, " -i ") {
				t.Fatalf("expected strict single-key ssh-copy-id flags, got %v", cmd.Args)
			}
			return nil
		},
	}

	code := runHostSubcommandWithDeps(context.Background(), []string{"init", "--config", cfgPath, "--label", "arm-node", "ops@10.0.0.5"}, deps)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; stdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
	}
	if !trusted || !copyRan {
		t.Fatalf("expected trusted=%v copyRan=%v both true", trusted, copyRan)
	}
	if !strings.Contains(out.String(), "crolendar-core_0.1.0_linux_arm64.tar.gz") {
		t.Fatalf("expected arm64 install guidance in stdout:\n%s", out.String())
	}

	store, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	app := core.NewAppState(nil, nil)
	app.AttachConfigStore(store)
	if len(app.ConfigHosts) != 1 || app.ConfigHosts[0].Target != "ops@10.0.0.5" || app.ConfigHosts[0].Label != "arm-node" {
		t.Fatalf("expected persisted host in config, got %+v", app.ConfigHosts)
	}
}

func TestRunHostInitChangedKeyHardStops(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	var out, errBuf bytes.Buffer
	deps := hostInitDeps{
		stdin:   strings.NewReader("y\n"),
		stdout:  &out,
		stderr:  &errBuf,
		version: "0.1.0",
		hostTester: func(ctx context.Context, target string) core.SSHTestResult {
			return core.SSHTestResult{Target: target, Kind: core.SSHTestHostKey, Summary: "host-key: changed"}
		},
		hostKeyInspector: func(ctx context.Context, target string) sshinit.HostKeyInspection {
			return sshinit.HostKeyInspection{
				Target: target,
				State:  sshinit.HostKeyChanged,
				Error:  "existing host key mismatch in ~/.ssh/known_hosts",
			}
		},
		hostKeyTruster: func(insp sshinit.HostKeyInspection) error {
			t.Fatalf("hostKeyTruster must never be called on HostKeyChanged")
			return nil
		},
	}

	code := runHostSubcommandWithDeps(context.Background(), []string{"init", "--config", cfgPath, "prod-1"}, deps)
	if code != 1 {
		t.Fatalf("expected exit 1 on changed host key, got %d", code)
	}
	if !strings.Contains(errBuf.String(), "HARD STOP") {
		t.Fatalf("expected HARD STOP in stderr, got %q", errBuf.String())
	}
}

func TestRunHostInitRequiresTTYForUnknownHostKeyTrust(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	var out, errBuf bytes.Buffer
	trusted := false
	deps := hostInitDeps{
		stdin:   strings.NewReader("y\n"),
		stdout:  &out,
		stderr:  &errBuf,
		isTTY:   func() bool { return false },
		version: "0.2.0",
		hostTester: func(ctx context.Context, target string) core.SSHTestResult {
			return core.SSHTestResult{Target: target, Kind: core.SSHTestHostKey, Summary: "host-key: unknown"}
		},
		hostKeyInspector: func(ctx context.Context, target string) sshinit.HostKeyInspection {
			return sshinit.HostKeyInspection{
				Target:         target,
				State:          sshinit.HostKeyUnknown,
				KnownHostsPath: "/tmp/known_hosts",
				Keys: []sshinit.ScannedKey{{
					KeyType:     "ssh-ed25519",
					Fingerprint: "SHA256:NonTTYTestFingerprint1234567890",
					Line:        "10.0.0.6 ssh-ed25519 AAAA",
				}},
			}
		},
		hostKeyTruster: func(insp sshinit.HostKeyInspection) error {
			trusted = true
			return nil
		},
	}

	code := runHostSubcommandWithDeps(context.Background(), []string{"init", "--config", cfgPath, "ops@10.0.0.6"}, deps)
	if code != 1 {
		t.Fatalf("expected exit 1 when trusting unknown host key on non-TTY stdin, got %d", code)
	}
	if trusted {
		t.Fatal("hostKeyTruster must NOT be called when stdin is not a TTY")
	}
	if !strings.Contains(errBuf.String(), "TTY") {
		t.Fatalf("expected TTY error in stderr, got %q", errBuf.String())
	}
}

func TestRC3_Item5_HostInitProxyRequiresTTYAndRecordsHandoffAudit(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tmp, "cache"))
	cfgPath := filepath.Join(tmp, "config", "crolendar", "config.json")

	// 1. Non-TTY stdin MUST be refused before launching interactive OpenSSH.
	var out1, err1 bytes.Buffer
	ranInteractive := false
	depsNonTTY := hostInitDeps{
		stdin:   strings.NewReader("y\n"),
		stdout:  &out1,
		stderr:  &err1,
		isTTY:   func() bool { return false },
		version: "0.2.0",
		hostTester: func(ctx context.Context, target string) core.SSHTestResult {
			return core.SSHTestResult{Target: target, Kind: core.SSHTestHostKey, Summary: "host-key: proxy"}
		},
		hostKeyInspector: func(ctx context.Context, target string) sshinit.HostKeyInspection {
			return sshinit.HostKeyInspection{
				Target:         target,
				State:          sshinit.HostKeyViaProxy,
				KnownHostsPath: filepath.Join(tmp, "known_hosts"),
			}
		},
		runInteractive: func(cmd *exec.Cmd) error {
			ranInteractive = true
			return nil
		},
	}
	if code := runHostSubcommandWithDeps(context.Background(), []string{"init", "--config", cfgPath, "bastion-target"}, depsNonTTY); code != 1 {
		t.Fatalf("RC Item 5: expected exit 1 for non-TTY ProxyJump handoff, got %d", code)
	}
	if ranInteractive {
		t.Fatal("RC Item 5: runInteractive must NOT be invoked on non-TTY stdin for HostKeyViaProxy")
	}
	if !strings.Contains(err1.String(), "TTY") {
		t.Fatalf("RC Item 5: expected TTY refusal message, got %q", err1.String())
	}

	// 2. TTY + 'y' records proxy_host_key_handoff durably BEFORE invoking OpenSSH.
	var out2, err2 bytes.Buffer
	probe := 0
	depsTTY := depsNonTTY
	depsTTY.stdin = strings.NewReader("y\n")
	depsTTY.stdout = &out2
	depsTTY.stderr = &err2
	depsTTY.isTTY = func() bool { return true }
	depsTTY.hostTester = func(ctx context.Context, target string) core.SSHTestResult {
		probe++
		if probe == 1 {
			return core.SSHTestResult{Target: target, Kind: core.SSHTestHostKey, Summary: "host-key: proxy"}
		}
		return core.SSHTestResult{Target: target, Kind: core.SSHTestOK, JobCount: 1, Summary: "ok (1 job)"}
	}
	depsTTY.runInteractive = func(cmd *exec.Cmd) error {
		ranInteractive = true
		auditPath, err := sshinit.ResolveHostTrustAuditPath()
		if err != nil {
			t.Fatalf("ResolveHostTrustAuditPath: %v", err)
		}
		raw, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatalf("RC Item 5: expected proxy handoff audit written BEFORE runInteractive: %v", err)
		}
		var rec sshinit.HostTrustAuditEntry
		if err := json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &rec); err != nil {
			t.Fatalf("invalid proxy audit JSON: %v", err)
		}
		if rec.Action != "proxy_host_key_handoff" || rec.Actor != "user:cli" || rec.Target != "bastion-target" {
			t.Fatalf("RC Item 5: unexpected proxy handoff audit record: %+v", rec)
		}
		return nil
	}
	if code := runHostSubcommandWithDeps(context.Background(), []string{"init", "--config", cfgPath, "bastion-target"}, depsTTY); code != 0 {
		t.Fatalf("RC Item 5: expected exit 0 on confirmed TTY proxy handoff, got %d; stderr=%q", code, err2.String())
	}
	if !ranInteractive {
		t.Fatal("RC Item 5: expected runInteractive to be called after confirmation and audit write")
	}
}

func TestPhase5_Item4_HostInitCLIRestrictsSSHCopyIDToSingleKeyAndFailClosedNonTTY(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	var out, errBuf bytes.Buffer
	ranInteractive := false
	deps := hostInitDeps{
		stdin:   strings.NewReader("1\n"),
		stdout:  &out,
		stderr:  &errBuf,
		isTTY:   func() bool { return false },
		version: "0.2.0",
		hostTester: func(ctx context.Context, target string) core.SSHTestResult {
			return core.SSHTestResult{Target: target, Kind: core.SSHTestAuthFailed, Summary: "auth-failed"}
		},
		localKeyInspector: func(ctx context.Context, target string) sshinit.LocalKeyInfo {
			return sshinit.LocalKeyInfo{HasAgentKeys: true, PubKeyPath: "/home/jvm/.ssh/id_ed25519.pub"}
		},
		runInteractive: func(cmd *exec.Cmd) error {
			ranInteractive = true
			return nil
		},
	}
	if code := runHostSubcommandWithDeps(context.Background(), []string{"init", "--config", cfgPath, "ops@10.0.0.9"}, deps); code != 1 {
		t.Fatalf("expected exit 1 when non-TTY cannot interactively select a single SSH key, got %d; stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	if ranInteractive {
		t.Fatal("must not invoke ssh-copy-id without interactive TTY key selection")
	}
	if strings.Contains(out.String(), "all ssh-agent keys") {
		t.Fatalf("CLI must never offer all ssh-agent keys: %q", out.String())
	}

	// Dismissing picker ('q') or invalid selection on TTY fails closed without invoking ssh-copy-id.
	out.Reset()
	errBuf.Reset()
	depsCancel := deps
	depsCancel.isTTY = func() bool { return true }
	depsCancel.stdin = strings.NewReader("q\n")
	depsCancel.localKeyInspector = func(ctx context.Context, target string) sshinit.LocalKeyInfo {
		return sshinit.LocalKeyInfo{
			HasAgentKeys: true,
			Keys: []sshinit.LocalKeyCandidate{
				{Source: "ssh-agent", KeyType: "ssh-ed25519", Fingerprint: "SHA256:KeyOneFP", Comment: "ops@host", PublicKeyLine: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB\n"},
				{Source: "ssh-agent", KeyType: "ssh-ed25519", Fingerprint: "SHA256:KeyTwoFP", Comment: sshinit.SanitizeSSHKeyComment("ghp_CLICanary999"), PublicKeyLine: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC\n"},
			},
		}
	}
	if code := runHostSubcommandWithDeps(context.Background(), []string{"init", "--config", cfgPath, "ops@10.0.0.9"}, depsCancel); code != 1 {
		t.Fatalf("expected exit 1 on picker cancel, got %d", code)
	}
	if ranInteractive {
		t.Fatal("must not invoke ssh-copy-id when user cancels picker")
	}
	if strings.Contains(out.String()+errBuf.String(), "CLICanary999") {
		t.Fatalf("CLI key picker leaked canary comment: %q", out.String())
	}
}
