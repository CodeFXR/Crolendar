package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"crolendar/internal/core"
	"crolendar/internal/tui"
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

func run() (exitCode int) {
	demo := flag.Bool("demo", false, "Populate UI with sample scheduled jobs")
	crontabPath := flag.String("crontab", "", "Read user-format crontab file path (5 fields, read-only; focuses on cron unless --systemd is also set)")
	systemdScope := flag.String("systemd", "", "systemd timers scope: auto, all, user, system, or off (default: auto when --crontab is unset)")
	var sshHosts stringSliceFlag
	flag.Var(&sshHosts, "ssh", "Remote SSH host alias or user@host to query via read-only `crolendar --dump` (repeatable or comma-separated)")
	kubeContext := flag.String("kube-context", "", "Kubernetes kubeconfig context name, 'auto', or 'off' (read-only CronJobs & Jobs)")
	kubeConfigPath := flag.String("kubeconfig", "", "Path to kubeconfig file (default: $KUBECONFIG or ~/.kube/config)")
	dumpMode := flag.Bool("dump", false, "Headless mode: write local JobSpec JSON envelope to stdout and exit")
	configPath := flag.String("config", "", "Path to config JSON file (default: $XDG_CONFIG_HOME/crolendar/config.json)")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("crolendar %s\n", version)
		return 0
	}

	if _, err := core.ParseSystemdScope(*systemdScope); err != nil {
		fmt.Fprintf(os.Stderr, "crolendar error: %v\n", err)
		return 1
	}

	normalizedHosts, err := core.NormalizeSSHHosts(sshHosts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar error: %v\n", err)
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
	trimmedKubeCtx := strings.TrimSpace(*kubeContext)
	if trimmedKubeCtx != "" && !strings.EqualFold(trimmedKubeCtx, "off") && !strings.EqualFold(trimmedKubeCtx, "auto") {
		if err := core.ValidateKubeContext(trimmedKubeCtx); err != nil {
			fmt.Fprintf(os.Stderr, "crolendar error: %v\n", err)
			return 1
		}
	}
	if *demo && (trimmedKubeCtx != "" && !strings.EqualFold(trimmedKubeCtx, "off")) {
		fmt.Fprintf(os.Stderr, "crolendar error: cannot combine --demo with --kube-context\n")
		return 1
	}

	appCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if *dumpMode {
		var providers []core.JobProvider
		if !*demo {
			providers, err = core.BuildProvidersWithOptions(core.ProviderBuildOptions{
				CrontabPath:    *crontabPath,
				SystemdScope:   *systemdScope,
				KubeConfigPath: *kubeConfigPath,
				KubeContext:    trimmedKubeCtx,
			})
			if err != nil {
				fmt.Fprintf(os.Stderr, "crolendar error: %v\n", err)
				return 1
			}
		}
		if err := core.RunDump(appCtx, providers, *demo, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "crolendar dump error: %v\n", err)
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
		app.EphemeralSSHHosts = normalizedHosts
		app.EphemeralKubeContext = trimmedKubeCtx
		app.KubeConfigPath = strings.TrimSpace(*kubeConfigPath)
	}

	explicitConfig := strings.TrimSpace(*configPath) != ""
	var configStore *core.ConfigStore
	if !*demo || explicitConfig {
		resolvedPath, err := core.ResolveConfigPath(*configPath)
		if err != nil {
			if explicitConfig {
				fmt.Fprintf(os.Stderr, "crolendar config error: %v\n", err)
				return 1
			}
			app.ConfigLoadFailed = true
			app.ConfigErr = core.SanitizeText(err.Error())
		} else {
			store, err := core.NewConfigStore(resolvedPath)
			if err != nil {
				if explicitConfig {
					fmt.Fprintf(os.Stderr, "crolendar config error: %v\n", err)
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
			fmt.Fprintf(os.Stderr, "crolendar error: %v\n", err)
			return 1
		}
	}
	defer func() {
		if configStore != nil {
			if err := configStore.CloseAndFlush(); err != nil {
				fmt.Fprintf(os.Stderr, "crolendar config save error: %v\n", err)
				if exitCode == 0 {
					exitCode = 1
				}
			}
		}
	}()

	if err := tui.Run(appCtx, app); err != nil {
		fmt.Fprintf(os.Stderr, "Error running Crolendar: %v\n", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run())
}
