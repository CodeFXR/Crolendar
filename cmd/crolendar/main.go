package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/CodeFXR/Crolendar/internal/core"
	k8sprovider "github.com/CodeFXR/Crolendar/internal/k8s"
	mcpserver "github.com/CodeFXR/Crolendar/internal/mcp"
	"github.com/CodeFXR/Crolendar/internal/tui"
)

// version is overridden at release build time via -ldflags "-X main.version=...".
var version = "dev"

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

func runMCP(args []string) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	cfgPath := fs.String("config", "", "Path to config JSON file (default: $XDG_CONFIG_HOME/crolendar/config.json)")
	jobsPath := fs.String("jobs", "", "Path to own-jobs JSON file (default: $XDG_CONFIG_HOME/crolendar/jobs.json)")
	proposalsPath := fs.String("proposals", "", "Path to proposals JSON file (default: $XDG_CONFIG_HOME/crolendar/proposals.json)")
	anacronMode := fs.String("anacron", "", "Local anacron scheduler mode: auto or off (default: auto)")
	atMode := fs.String("at", "", "Local at(1) queue mode via atq: auto or off (default: auto)")
	launchdMode := fs.String("launchd", "", "Local macOS launchd plist mode: auto or off (default: auto on macOS, off on Linux/FreeBSD)")
	var launchdDirs stringSliceFlag
	fs.Var(&launchdDirs, "launchd-dir", "Read-only macOS launchd plist directory path (repeatable)")
	periodicMode := fs.String("periodic", "", "Local FreeBSD periodic(8) mode: auto or off (default: auto on FreeBSD, off on Linux/macOS)")
	var periodicDirs stringSliceFlag
	fs.Var(&periodicDirs, "periodic-dir", "Read-only FreeBSD periodic(8) directory path (repeatable)")
	auditReads := fs.Bool("audit-reads", false, "Opt-in: record MCP read-tool invocations (tool name only, never queries or payloads) in security_audit.jsonl")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "crolendar mcp error: unexpected positional arguments\n")
		return 2
	}
	disableAnacron, _, err := core.ParseAutoOffFlag("--anacron", *anacronMode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar mcp error: %s\n", core.FormatSafeError(err))
		return 2
	}
	disableAt, _, err := core.ParseAutoOffFlag("--at", *atMode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar mcp error: %s\n", core.FormatSafeError(err))
		return 2
	}
	disableLaunchd, explicitLaunchd, err := core.ParseAutoOffFlag("--launchd", *launchdMode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar mcp error: %s\n", core.FormatSafeError(err))
		return 2
	}
	if disableLaunchd && len(launchdDirs) > 0 {
		fmt.Fprintf(os.Stderr, "crolendar mcp error: --launchd off cannot be combined with --launchd-dir\n")
		return 2
	}
	disablePeriodic, explicitPeriodic, err := core.ParseAutoOffFlag("--periodic", *periodicMode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar mcp error: %s\n", core.FormatSafeError(err))
		return 2
	}
	if disablePeriodic && len(periodicDirs) > 0 {
		fmt.Fprintf(os.Stderr, "crolendar mcp error: --periodic off cannot be combined with --periodic-dir\n")
		return 2
	}

	opts, err := mcpserver.NewFromConfigWithOptions(core.ResolveVersion(version), *cfgPath, *jobsPath, *proposalsPath, mcpserver.SchedulerOptions{
		DisableAnacron:   disableAnacron,
		DisableAt:        disableAt,
		DisableLaunchd:   disableLaunchd,
		ExplicitLaunchd:  explicitLaunchd,
		LaunchdDirs:      []string(launchdDirs),
		DisablePeriodic:  disablePeriodic,
		ExplicitPeriodic: explicitPeriodic,
		PeriodicDirs:     []string(periodicDirs),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar mcp error: %s\n", core.FormatSafeError(err))
		return 1
	}
	opts.AuditReads = *auditReads

	ctx, stop := core.NotifyShutdownContext(context.Background())
	defer stop()

	srv := mcpserver.NewServer(opts)
	if err := srv.RunStdio(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "crolendar mcp error: %s\n", core.FormatSafeError(err))
		return 1
	}
	return 0
}

func run() (exitCode int) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "mcp":
			return runMCP(os.Args[2:])
		case "host":
			return runHostSubcommand(os.Args[2:])
		case "skill":
			return runSkillSubcommand(os.Args[2:])
		case "events":
			return runEventsSubcommand(os.Args[2:])
		case "signing-key":
			return runSigningKeySubcommand(os.Args[2:])
		case "approve-remote":
			return runApproveRemoteSubcommand(os.Args[2:])
		case "proposals", "propose", "show-proposal", "set-k8s-output", "approve", "approve-signed", "central-approval", "reject", "withdraw", "remove-export", "audit":
			return runProposalSubcommand(os.Args[1], os.Args[2:])
		}
	}

	demo := flag.Bool("demo", false, "Populate UI with sample scheduled jobs")
	crontabPath := flag.String("crontab", "", "Read user-format crontab file path (5 fields, read-only; focuses on cron unless --systemd is also set)")
	systemdScope := flag.String("systemd", "", "systemd timers scope: auto, all, user, system, or off (default: auto when --crontab is unset)")
	anacronMode := flag.String("anacron", "", "anacron scheduler mode: auto or off (default: auto when --crontab is unset)")
	anacrontabPath := flag.String("anacrontab", "", "Read anacrontab(5) file path (read-only; default: auto-discover /etc/anacrontab)")
	atMode := flag.String("at", "", "at(1) queue mode via atq: auto or off (default: auto when --crontab is unset)")
	launchdMode := flag.String("launchd", "", "macOS launchd plist mode: auto or off (default: auto on macOS when --crontab is unset, off on Linux/FreeBSD)")
	var launchdDirs stringSliceFlag
	flag.Var(&launchdDirs, "launchd-dir", "Read launchd .plist files from directory (read-only; repeatable)")
	periodicMode := flag.String("periodic", "", "FreeBSD periodic(8) mode: auto or off (default: auto on FreeBSD when --crontab is unset, off on Linux/macOS)")
	var periodicDirs stringSliceFlag
	flag.Var(&periodicDirs, "periodic-dir", "Read FreeBSD periodic(8) scripts from directory (read-only; repeatable)")
	var sshHosts stringSliceFlag
	flag.Var(&sshHosts, "ssh", "Remote SSH host alias or user@host to query via read-only `crolendar-core --dump` (fallback: `crolendar --dump`; repeatable or comma-separated)")
	kubeContext := flag.String("kube-context", "", "Kubernetes kubeconfig context name, 'auto', or 'off' (read-only CronJobs & Jobs)")
	kubeConfigPath := flag.String("kubeconfig", "", "Path to kubeconfig file (default: $KUBECONFIG or ~/.kube/config)")
	dumpMode := flag.Bool("dump", false, "Headless mode: write local JobSpec JSON envelope to stdout and exit")
	configPath := flag.String("config", "", "Path to config JSON file (default: $XDG_CONFIG_HOME/crolendar/config.json)")
	jobsPath := flag.String("jobs", "", "Path to Crolendar own-jobs JSON file (default: $XDG_CONFIG_HOME/crolendar/jobs.json)")
	proposalsPath := flag.String("proposals", "", "Path to Crolendar proposals JSON file (default: $XDG_CONFIG_HOME/crolendar/proposals.json)")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("crolendar %s\n", core.ResolveVersion(version))
		return 0
	}

	trimmedKubeCtx, err := core.ValidateCommonDumpFlags(*systemdScope, *kubeContext, *demo)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar error: %s\n", core.FormatSafeError(err))
		return 1
	}
	disableAnacron, explicitAnacron, err := core.ParseAutoOffFlag("--anacron", *anacronMode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar error: %s\n", core.FormatSafeError(err))
		return 1
	}
	disableAt, explicitAt, err := core.ParseAutoOffFlag("--at", *atMode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar error: %s\n", core.FormatSafeError(err))
		return 1
	}
	disableLaunchd, explicitLaunchd, err := core.ParseAutoOffFlag("--launchd", *launchdMode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar error: %s\n", core.FormatSafeError(err))
		return 1
	}
	disablePeriodic, explicitPeriodic, err := core.ParseAutoOffFlag("--periodic", *periodicMode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar error: %s\n", core.FormatSafeError(err))
		return 1
	}

	normalizedHosts, err := core.NormalizeSSHHosts(sshHosts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar error: %s\n", core.FormatSafeError(err))
		return 1
	}
	if *dumpMode && len(normalizedHosts) > 0 {
		fmt.Fprintf(os.Stderr, "crolendar error: cannot combine --dump with --ssh\n")
		return 1
	}
	if *demo && len(normalizedHosts) > 0 {
		fmt.Fprintf(os.Stderr, "crolendar error: cannot combine --demo with --ssh\n")
		return 1
	}

	appCtx, cancel := core.NotifyShutdownContext(context.Background())
	defer cancel()

	if *dumpMode {
		var providers []core.JobProvider
		if !*demo {
			// dec-dump-scope: bare `crolendar --dump` (including legacy SSH fallback)
			// stays strictly host-local unless --kube-context or --kubeconfig is explicitly set.
			var k8sFactory core.KubeProviderFactory
			if trimmedKubeCtx != "" || strings.TrimSpace(*kubeConfigPath) != "" {
				k8sFactory = k8sprovider.NewProvider
			}
			providers, err = core.BuildProvidersWithOptions(core.ProviderBuildOptions{
				CrontabPath:      *crontabPath,
				SystemdScope:     *systemdScope,
				AnacrontabPath:   strings.TrimSpace(*anacrontabPath),
				DisableAnacron:   disableAnacron,
				ExplicitAnacron:  explicitAnacron,
				DisableAt:        disableAt,
				ExplicitAt:       explicitAt,
				LaunchdDirs:      launchdDirs,
				DisableLaunchd:   disableLaunchd,
				ExplicitLaunchd:  explicitLaunchd,
				PeriodicDirs:     periodicDirs,
				DisablePeriodic:  disablePeriodic,
				ExplicitPeriodic: explicitPeriodic,
				KubeConfigPath:   *kubeConfigPath,
				KubeContext:      trimmedKubeCtx,
				K8sFactory:       k8sFactory,
				JobsPath:         strings.TrimSpace(*jobsPath),
				ProposalsPath:    strings.TrimSpace(*proposalsPath),
			})
			if err != nil {
				fmt.Fprintf(os.Stderr, "crolendar error: %s\n", core.FormatSafeError(err))
				return 1
			}
			for _, p := range providers {
				if w, ok := p.(core.PreUseScopeWarner); ok {
					if msg := strings.TrimSpace(core.SanitizeText(w.PreUseScopeWarning())); msg != "" {
						fmt.Fprintf(os.Stderr, "warning: %s\n", msg)
						if aErr := core.DefaultSecurityAuditLogger().Emit(core.SecurityAuditInput{
							Event:      core.AuditEventK8sPreUse,
							Outcome:    core.AuditOutcomeAttempted,
							Channel:    core.AuditChannelCLI,
							TargetRef:  p.Name(),
							ReasonCode: "scope_warned",
						}); aErr != nil {
							fmt.Fprintf(os.Stderr, "warning: security audit write failed (k8s.preuse_decision): %s\n", core.FormatSafeError(aErr))
						}
					}
				}
			}
		}
		if err := core.RunDumpWithOptions(appCtx, providers, *demo, core.DumpOptions{
			ProposalsPath: strings.TrimSpace(*proposalsPath),
		}, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "crolendar dump error: %s\n", core.FormatSafeError(err))
			return 1
		}
		return 0
	}

	var app core.AppState
	if *demo {
		app = core.NewAppState(core.DemoJobs(), nil)
	} else {
		app = core.NewAppState(nil, nil)
		app.LocalCrontabPath = *crontabPath
		app.LocalSystemdScope = *systemdScope
		app.LocalAnacrontabPath = strings.TrimSpace(*anacrontabPath)
		app.DisableAnacron = disableAnacron
		app.ExplicitAnacron = explicitAnacron
		app.DisableAt = disableAt
		app.ExplicitAt = explicitAt
		app.LocalLaunchdDirs = launchdDirs
		app.DisableLaunchd = disableLaunchd
		app.ExplicitLaunchd = explicitLaunchd
		app.LocalPeriodicDirs = periodicDirs
		app.DisablePeriodic = disablePeriodic
		app.ExplicitPeriodic = explicitPeriodic
		app.EphemeralSSHHosts = normalizedHosts
		app.EphemeralKubeContext = trimmedKubeCtx
		app.KubeConfigPath = strings.TrimSpace(*kubeConfigPath)
		app.K8sFactory = k8sprovider.NewProvider
		app.RequireKubePreUseConfirm = true
		app.LocalJobsPath = strings.TrimSpace(*jobsPath)
		app.ProposalsPath = strings.TrimSpace(*proposalsPath)
		if ps, psErr := core.NewProposalStore(app.ProposalsPath); psErr == nil {
			app.ProposalStore = ps
		} else if app.ProposalsPath != "" {
			fmt.Fprintf(os.Stderr, "crolendar proposals error: %s\n", core.FormatSafeError(psErr))
			return 1
		}
	}

	app.Version = core.ResolveVersion(version)
	explicitConfig := strings.TrimSpace(*configPath) != ""
	var configStore *core.ConfigStore
	if !*demo || explicitConfig {
		resolvedPath, err := core.ResolveConfigPath(*configPath)
		if err != nil {
			if explicitConfig {
				fmt.Fprintf(os.Stderr, "crolendar config error: %s\n", core.FormatSafeError(err))
				return 1
			}
			app.ConfigLoadFailed = true
			app.ConfigErr = core.SanitizeText(err.Error())
		} else {
			store, err := core.NewConfigStore(resolvedPath)
			if err != nil {
				if explicitConfig {
					fmt.Fprintf(os.Stderr, "crolendar config error: %s\n", core.FormatSafeError(err))
					return 1
				}
				app.ConfigLoadFailed = true
				app.ConfigErr = core.SanitizeText(err.Error())
			} else {
				configStore = store
				app.AttachConfigStore(store)
				if explicitConfig && app.ConfigLoadFailed {
					fmt.Fprintf(os.Stderr, "crolendar config error: %s\n", app.ConfigErr)
					return 1
				}
			}
		}
	}
	if !*demo {
		if err := app.RebuildProviders(); err != nil {
			fmt.Fprintf(os.Stderr, "crolendar error: %s\n", core.FormatSafeError(err))
			return 1
		}
	}
	defer func() {
		if configStore != nil {
			if err := configStore.CloseAndFlush(); err != nil {
				fmt.Fprintf(os.Stderr, "crolendar config save error: %s\n", core.FormatSafeError(err))
				if exitCode == 0 {
					exitCode = 1
				}
			}
		}
	}()

	if err := tui.Run(appCtx, app); err != nil {
		fmt.Fprintf(os.Stderr, "Error running Crolendar: %s\n", core.FormatSafeError(err))
		return 1
	}
	return 0
}

func main() {
	os.Exit(run())
}
