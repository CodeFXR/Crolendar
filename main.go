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

func run() (exitCode int) {
	demo := flag.Bool("demo", false, "Populate UI with sample scheduled jobs")
	crontabPath := flag.String("crontab", "", "Read user-format crontab file path (5 fields, read-only; focuses on cron unless --systemd is also set)")
	systemdScope := flag.String("systemd", "", "systemd timers scope: auto, all, user, system, or off (default: auto when --crontab is unset)")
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

	appCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var app core.AppState
	if *demo {
		app = core.NewAppState(tui.DemoJobs(), nil)
	} else {
		providers, err := core.BuildProviders(*crontabPath, *systemdScope)
		if err != nil {
			fmt.Fprintf(os.Stderr, "crolendar error: %v\n", err)
			return 1
		}
		app = core.NewAppState(nil, providers)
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
