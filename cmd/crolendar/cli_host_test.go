package main

import (
	"bytes"
	"context"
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
		// Responses: 'y' trust host key, 'y' retry after crolendar-core install
		stdin:   strings.NewReader("y\ny\n"),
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
			return sshinit.LocalKeyInfo{HasAgentKeys: true}
		},
		remoteArchDetector: func(ctx context.Context, target, ver string) sshinit.RemoteArchInfo {
			return sshinit.FormatCoreInstallInfo("Linux aarch64", ver)
		},
		runInteractive: func(cmd *exec.Cmd) error {
			copyRan = true
			if !strings.Contains(strings.Join(cmd.Args, " "), "-o StrictHostKeyChecking=yes") {
				t.Fatalf("expected strict host key checking in ssh-copy-id, got %v", cmd.Args)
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
