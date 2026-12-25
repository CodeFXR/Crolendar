package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/CodeFXR/Crolendar/internal/core"
)

// version is overridden at release build time via -ldflags "-X main.version=...".
var version = "dev"

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("crolendar-core", flag.ContinueOnError)
	fs.SetOutput(stderr)

	dumpMode := fs.Bool("dump", false, "Headless mode: write host-local JobSpec JSON envelope to stdout and exit")
	demo := fs.Bool("demo", false, "Emit sample scheduled jobs in --dump output")
	crontabPath := fs.String("crontab", "", "Read user-format crontab file path (5 fields, read-only; focuses on cron unless --systemd is also set)")
	systemdScope := fs.String("systemd", "", "systemd timers scope: auto, all, user, system, or off (default: auto when --crontab is unset)")
	anacronMode := fs.String("anacron", "", "anacron scheduler mode: auto or off (default: auto when --crontab is unset)")
	anacrontabPath := fs.String("anacrontab", "", "Read anacrontab(5) file path (read-only; default: auto-discover /etc/anacrontab)")
	atMode := fs.String("at", "", "at(1) queue mode via atq: auto or off (default: auto when --crontab is unset)")
	launchdMode := fs.String("launchd", "", "macOS launchd plist mode: auto or off (default: auto on macOS when --crontab is unset, off on Linux/FreeBSD)")
	var launchdDirs stringSliceFlag
	fs.Var(&launchdDirs, "launchd-dir", "Read launchd .plist files from directory (read-only; repeatable)")
	periodicMode := fs.String("periodic", "", "FreeBSD periodic(8) mode: auto or off (default: auto on FreeBSD when --crontab is unset, off on Linux/macOS)")
	var periodicDirs stringSliceFlag
	fs.Var(&periodicDirs, "periodic-dir", "Read FreeBSD periodic(8) scripts from directory (read-only; repeatable)")
	jobsPath := fs.String("jobs", "", "Path to Crolendar own-jobs JSON file (default: $XDG_CONFIG_HOME/crolendar/jobs.json)")
	proposalsPath := fs.String("proposals", "", "Path to Crolendar proposals JSON file for read-only summary (default: $XDG_CONFIG_HOME/crolendar/proposals.json)")
	showVersion := fs.Bool("version", false, "Print version and exit")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "crolendar-core error: unexpected arguments (host-local probe supports --dump and --version only)\n")
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "crolendar-core %s\n", core.ResolveVersion(version))
		return 0
	}
	if !*dumpMode {
		fmt.Fprintf(stderr, "crolendar-core: host-local remote probe (no TUI, no MCP, no Kubernetes); pass --dump or --version\n")
		return 2
	}

	if _, err := core.ParseSystemdScope(*systemdScope); err != nil {
		fmt.Fprintf(stderr, "crolendar-core error: %s\n", core.FormatSafeError(err))
		return 1
	}
	disableAnacron, explicitAnacron, err := core.ParseAutoOffFlag("--anacron", *anacronMode)
	if err != nil {
		fmt.Fprintf(stderr, "crolendar-core error: %s\n", core.FormatSafeError(err))
		return 1
	}
	disableAt, explicitAt, err := core.ParseAutoOffFlag("--at", *atMode)
	if err != nil {
		fmt.Fprintf(stderr, "crolendar-core error: %s\n", core.FormatSafeError(err))
		return 1
	}
	disableLaunchd, explicitLaunchd, err := core.ParseAutoOffFlag("--launchd", *launchdMode)
	if err != nil {
		fmt.Fprintf(stderr, "crolendar-core error: %s\n", core.FormatSafeError(err))
		return 1
	}
	disablePeriodic, explicitPeriodic, err := core.ParseAutoOffFlag("--periodic", *periodicMode)
	if err != nil {
		fmt.Fprintf(stderr, "crolendar-core error: %s\n", core.FormatSafeError(err))
		return 1
	}

	ctx, stop := core.NotifyShutdownContext(context.Background())
	defer stop()

	var providers []core.JobProvider
	if !*demo {
		var err error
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
			JobsPath:         strings.TrimSpace(*jobsPath),
			ProposalsPath:    strings.TrimSpace(*proposalsPath),
		})
		if err != nil {
			fmt.Fprintf(stderr, "crolendar-core error: %s\n", core.FormatSafeError(err))
			return 1
		}
	}

	if err := core.RunDumpWithOptions(ctx, providers, *demo, core.DumpOptions{
		ProposalsPath: strings.TrimSpace(*proposalsPath),
	}, stdout); err != nil {
		fmt.Fprintf(stderr, "crolendar-core dump error: %s\n", core.FormatSafeError(err))
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
