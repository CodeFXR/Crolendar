package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/CodeFXR/Crolendar/internal/core"
	"github.com/CodeFXR/Crolendar/internal/sshinit"
)

type hostInitDeps struct {
	stdin              io.Reader
	stdout             io.Writer
	stderr             io.Writer
	isTTY              func() bool
	version            string
	hostTester         func(ctx context.Context, target string) core.SSHTestResult
	hostKeyInspector   func(ctx context.Context, target string) sshinit.HostKeyInspection
	hostKeyTruster     func(insp sshinit.HostKeyInspection) error
	hostKeyTrusterWarn func(insp sshinit.HostKeyInspection) (string, error)
	localKeyInspector  func(ctx context.Context, target string) sshinit.LocalKeyInfo
	remoteArchDetector func(ctx context.Context, target, version string) sshinit.RemoteArchInfo
	runInteractive     func(cmd *exec.Cmd) error
}

func defaultHostInitDeps() hostInitDeps {
	return hostInitDeps{
		stdin:  os.Stdin,
		stdout: os.Stdout,
		stderr: os.Stderr,
		isTTY: func() bool {
			return core.IsTerminalFile(os.Stdin)
		},
		version:          core.ResolveVersion(version),
		hostTester:       core.TestSSHHost,
		hostKeyInspector: sshinit.InspectHostKey,
		hostKeyTrusterWarn: func(insp sshinit.HostKeyInspection) (string, error) {
			return sshinit.TrustHostKeysWithActorResult(insp, "user:cli")
		},
		localKeyInspector:  sshinit.InspectLocalKeys,
		remoteArchDetector: sshinit.DetectRemoteArch,
		runInteractive: func(cmd *exec.Cmd) error {
			cmd.Stdin = os.Stdin
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			return cmd.Run()
		},
	}
}

func runHostSubcommand(args []string) int {
	return runHostSubcommandWithDeps(context.Background(), args, defaultHostInitDeps())
}

func runHostSubcommandWithDeps(ctx context.Context, args []string, deps hostInitDeps) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printHostUsage(deps.stderr)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	if args[0] != "init" {
		fmt.Fprintf(deps.stderr, "crolendar host error: unknown subcommand %q\n", core.SanitizeText(args[0]))
		printHostUsage(deps.stderr)
		return 2
	}
	return runHostInit(ctx, args[1:], deps)
}

func printHostUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: crolendar host init [--label <name>] [--config <path>] <target>")
	fmt.Fprintln(w, "  Guides first-time SSH host onboarding using OpenSSH (~/.ssh/known_hosts, ssh-copy-id).")
	fmt.Fprintln(w, "  Zero credentials are stored in Crolendar.")
}

func runHostInit(ctx context.Context, args []string, deps hostInitDeps) int {
	fs := flag.NewFlagSet("host init", flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	label := fs.String("label", "", "Optional display label for this host in the TUI")
	configPath := fs.String("config", "", "Path to config JSON file (default: $XDG_CONFIG_HOME/crolendar/config.json)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(deps.stderr, "crolendar host init error: exactly one target (alias, hostname, IP, or user@host) is required")
		printHostUsage(deps.stderr)
		return 2
	}

	target := strings.TrimSpace(core.SanitizeText(fs.Arg(0)))
	if err := core.ValidateSSHHost(target); err != nil {
		fmt.Fprintf(deps.stderr, "crolendar host init error: %s\n", core.FormatSafeError(err))
		return 2
	}
	cleanLabel := strings.TrimSpace(core.SanitizeText(*label))
	isTTY := deps.isTTY
	if isTTY == nil {
		if f, ok := deps.stdin.(*os.File); ok {
			isTTY = func() bool { return core.IsTerminalFile(f) }
		} else {
			isTTY = func() bool { return false }
		}
	}
	reader := bufio.NewReader(io.LimitReader(deps.stdin, 16*1024))

	fmt.Fprintf(deps.stdout, "Probing %s (BatchMode=yes, StrictHostKeyChecking=yes)...\n", target)
	res := deps.hostTester(ctx, target)

	// Step 2: Host-key check (unknown vs changed hard stop).
	if res.Kind == core.SSHTestHostKey {
		insp := deps.hostKeyInspector(ctx, target)
		switch insp.State {
		case sshinit.HostKeyChanged:
			fmt.Fprintf(deps.stderr, "HARD STOP: host key for %s has CHANGED.\n%s\n", target, core.SanitizeText(insp.Error))
			return 1
		case sshinit.HostKeyUnknown:
			fmt.Fprintf(deps.stdout, "Unknown SSH host key for %s:\n", target)
			for _, k := range insp.Keys {
				fmt.Fprintf(deps.stdout, "  %s %s\n", k.KeyType, k.Fingerprint)
			}
			if !isTTY() {
				fmt.Fprintln(deps.stderr, "crolendar host init error: interactive terminal (TTY) required to confirm and trust unknown SSH host keys (non-interactive stdin refused)")
				return 1
			}
			if !promptYesNo(reader, deps.stdout, fmt.Sprintf("Trust and append to %s? [y/N]: ", insp.KnownHostsPath)) {
				fmt.Fprintln(deps.stderr, "Aborted: host key not trusted.")
				return 1
			}
			var trustWarn string
			var trustErr error
			if deps.hostKeyTruster != nil {
				trustErr = deps.hostKeyTruster(insp)
			} else if deps.hostKeyTrusterWarn != nil {
				trustWarn, trustErr = deps.hostKeyTrusterWarn(insp)
			} else {
				trustWarn, trustErr = sshinit.TrustHostKeysWithActorResult(insp, "user:cli")
			}
			if trustErr != nil {
				fmt.Fprintf(deps.stderr, "crolendar host init error: %s\n", core.FormatSafeError(trustErr))
				return 1
			}
			if trustWarn != "" {
				fmt.Fprintf(deps.stderr, "warning: %s\n", core.SanitizeText(trustWarn))
			}
			fmt.Fprintln(deps.stdout, "Host key saved. Re-probing...")
			res = deps.hostTester(ctx, target)
		case sshinit.HostKeyViaProxy:
			if !isTTY() {
				fmt.Fprintln(deps.stderr, "crolendar host init error: interactive terminal (TTY) required to hand off ProxyJump/ProxyCommand host-key verification to OpenSSH (non-interactive stdin refused)")
				return 1
			}
			fmt.Fprintf(deps.stdout, "%s uses ProxyJump/ProxyCommand. OpenSSH will prompt and write known_hosts directly (Crolendar cannot observe the accepted fingerprint).\n", target)
			if !promptYesNo(reader, deps.stdout, fmt.Sprintf("Hand off to OpenSSH to verify host key for %s? [y/N]: ", target)) {
				fmt.Fprintln(deps.stderr, "Aborted: proxy host-key verification cancelled.")
				return 1
			}
			if err := sshinit.RecordProxyHostKeyHandoff(target, insp.KnownHostsPath, "user:cli"); err != nil {
				fmt.Fprintf(deps.stderr, "crolendar host init error: failed to record proxy handoff audit entry: %s\n", core.FormatSafeError(err))
				return 1
			}
			cmd, err := sshinit.BuildInteractiveHostKeyCmd(target)
			if err != nil {
				fmt.Fprintf(deps.stderr, "crolendar host init error: %s\n", core.FormatSafeError(err))
				return 1
			}
			_ = deps.runInteractive(cmd)
			res = deps.hostTester(ctx, target)
		default:
			fmt.Fprintf(deps.stderr, "crolendar host init error: %s\n", core.SanitizeText(insp.Error))
			return 1
		}
	}

	// Step 3: SSH key auth handover to OpenSSH (zero password transit through Crolendar).
	if res.Kind == core.SSHTestAuthFailed {
		lk := deps.localKeyInspector(ctx, target)
		if !lk.HasAnyKey() {
			fmt.Fprintln(deps.stdout, "No local SSH key found in ssh-agent or ~/.ssh/.")
			if !promptYesNo(reader, deps.stdout, fmt.Sprintf("Generate an ed25519 key via ssh-keygen at %s? [y/N]: ", lk.DefaultPath)) {
				fmt.Fprintln(deps.stderr, "Aborted: SSH key required for non-interactive Crolendar polling.")
				return 1
			}
			kgCmd, err := sshinit.BuildKeygenCmd(lk.DefaultPath)
			if err != nil {
				fmt.Fprintf(deps.stderr, "crolendar host init error: %s\n", core.FormatSafeError(err))
				return 1
			}
			if err := deps.runInteractive(kgCmd); err != nil {
				fmt.Fprintf(deps.stderr, "crolendar host init error: ssh-keygen failed: %s\n", core.FormatSafeError(err))
				return 1
			}
			lk = deps.localKeyInspector(ctx, target)
		}
		pubPath := ""
		if !lk.HasAgentKeys {
			pubPath = lk.PubKeyPath
		}
		if pubPath == "" && lk.HasAgentKeys {
			fmt.Fprintf(deps.stdout, "Handing off to OpenSSH ssh-copy-id for %s (will offer all ssh-agent keys)...\n", target)
		} else {
			fmt.Fprintf(deps.stdout, "Handing off to OpenSSH ssh-copy-id for %s...\n", target)
		}
		copyCmd, err := sshinit.BuildCopyIDCmd(target, pubPath)
		if err != nil {
			fmt.Fprintf(deps.stderr, "crolendar host init error: %s\n", core.FormatSafeError(err))
			return 1
		}
		if err := deps.runInteractive(copyCmd); err != nil {
			fmt.Fprintf(deps.stderr, "crolendar host init error: ssh-copy-id failed: %s\n", core.FormatSafeError(err))
			return 1
		}
		fmt.Fprintln(deps.stdout, "Re-probing with strict BatchMode=yes...")
		res = deps.hostTester(ctx, target)
	}

	// Step 4: Remote probe check & architecture-matched crolendar-core install guidance.
	if res.Kind == core.SSHTestNoCrolendar {
		arch := deps.remoteArchDetector(ctx, target, deps.version)
		fmt.Fprintf(deps.stdout, "SSH auth succeeded, but crolendar-core is not installed on %s.\n", target)
		if arch.InstallCmd != "" {
			fmt.Fprintf(deps.stdout, "Detected %s/%s. Run this on the remote server for read-only monitoring (crolendar-core):\n\n  %s\n\n", arch.OS, arch.Arch, arch.InstallCmd)
			if arch.InboxInstallCmd != "" {
				fmt.Fprintf(deps.stdout, "Optional: if you also propose/approve jobs locally on this server (crolendar-inbox):\n\n  %s\n\n", arch.InboxInstallCmd)
			}
		} else if arch.Note != "" {
			fmt.Fprintf(deps.stdout, "%s\n", arch.Note)
		}
		if promptYesNo(reader, deps.stdout, "Retry probe now? [y/N]: ") {
			res = deps.hostTester(ctx, target)
		}
	}

	if res.Kind != core.SSHTestOK {
		fmt.Fprintf(deps.stdout, "Current status: %s\n", res.Summary)
		if !promptYesNo(reader, deps.stdout, fmt.Sprintf("Save %s to config anyway? [y/N]: ", target)) {
			return 1
		}
	} else {
		fmt.Fprintf(deps.stdout, "Probe succeeded: %s\n", res.Summary)
	}

	if err := saveInitializedHost(*configPath, target, cleanLabel); err != nil {
		fmt.Fprintf(deps.stderr, "crolendar host init error: %s\n", core.FormatSafeError(err))
		return 1
	}
	fmt.Fprintf(deps.stdout, "Saved host %s to Crolendar config.\n", target)
	return 0
}

func promptYesNo(r *bufio.Reader, w io.Writer, prompt string) bool {
	fmt.Fprint(w, prompt)
	line, err := r.ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		return false
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes"
}

func saveInitializedHost(configPath, target, label string) error {
	resolvedPath, err := core.ResolveConfigPath(configPath)
	if err != nil {
		return err
	}
	store, err := core.NewConfigStore(resolvedPath)
	if err != nil {
		return err
	}
	app := core.NewAppState(nil, nil)
	app.AttachConfigStoreWithChannel(store, core.AuditChannelCLI)
	if app.ConfigLoadFailed {
		if len(app.ConfigWarnings) > 0 {
			return fmt.Errorf("refusing to modify malformed config file (%s; warnings: %s)", app.ConfigErr, strings.Join(app.ConfigWarnings, "; "))
		}
		return fmt.Errorf("refusing to modify malformed config file (%s)", app.ConfigErr)
	}
	if _, err := app.UpsertConfigHost(target, label); err != nil {
		return err
	}
	store.EnqueueFull(1, app.ConfigSnapshot())
	return store.CloseAndFlush()
}
