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

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("crolendar-core", flag.ContinueOnError)
	fs.SetOutput(stderr)

	dumpMode := fs.Bool("dump", false, "Headless mode: write local JobSpec JSON envelope to stdout and exit")
	demo := fs.Bool("demo", false, "Emit sample scheduled jobs in --dump output")
	crontabPath := fs.String("crontab", "", "Read user-format crontab file path (5 fields, read-only; focuses on cron unless --systemd is also set)")
	systemdScope := fs.String("systemd", "", "systemd timers scope: auto, all, user, system, or off (default: auto when --crontab is unset)")
	kubeContext := fs.String("kube-context", "", "Kubernetes kubeconfig context name, 'auto', or 'off' (read-only CronJobs & Jobs)")
	kubeConfigPath := fs.String("kubeconfig", "", "Path to kubeconfig file (default: $KUBECONFIG or ~/.kube/config)")
	jobsPath := fs.String("jobs", "", "Path to Crolendar own-jobs JSON file (default: $XDG_CONFIG_HOME/crolendar/jobs.json)")
	showVersion := fs.Bool("version", false, "Print version and exit")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "crolendar-core error: unexpected arguments (core-only probe supports --dump and --version only)\n")
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "crolendar-core %s\n", core.ResolveVersion(version))
		return 0
	}
	if !*dumpMode {
		fmt.Fprintf(stderr, "crolendar-core: core-only remote probe (no TUI, no MCP); pass --dump or --version\n")
		return 2
	}

	trimmedKubeCtx, err := core.ValidateCommonDumpFlags(*systemdScope, *kubeContext, *demo)
	if err != nil {
		fmt.Fprintf(stderr, "crolendar-core error: %v\n", err)
		return 1
	}

	ctx, stop := core.NotifyShutdownContext(context.Background())
	defer stop()

	var providers []core.JobProvider
	if !*demo {
		var err error
		providers, err = core.BuildProvidersWithOptions(core.ProviderBuildOptions{
			CrontabPath:    *crontabPath,
			SystemdScope:   *systemdScope,
			KubeConfigPath: *kubeConfigPath,
			KubeContext:    trimmedKubeCtx,
			JobsPath:       strings.TrimSpace(*jobsPath),
		})
		if err != nil {
			fmt.Fprintf(stderr, "crolendar-core error: %v\n", err)
			return 1
		}
	}

	if err := core.RunDump(ctx, providers, *demo, stdout); err != nil {
		fmt.Fprintf(stderr, "crolendar-core dump error: %v\n", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
