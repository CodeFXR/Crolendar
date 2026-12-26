package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"
	k8sprovider "github.com/CodeFXR/Crolendar/internal/k8s"
)

type eventsIOOptions struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	isTTY  func() bool
}

func runEventsSubcommand(args []string) int {
	return runEventsSubcommandWithOptions(context.Background(), args, eventsIOOptions{
		stdin:  os.Stdin,
		stdout: os.Stdout,
		stderr: os.Stderr,
		isTTY: func() bool {
			return core.IsTerminalFile(os.Stdin)
		},
	})
}

func runEventsSubcommandIO(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runEventsSubcommandWithOptions(ctx, args, eventsIOOptions{
		stdin:  strings.NewReader(""),
		stdout: stdout,
		stderr: stderr,
		isTTY:  func() bool { return false },
	})
}

func runEventsSubcommandWithOptions(ctx context.Context, args []string, ioOpts eventsIOOptions) int {
	stdout := ioOpts.stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := ioOpts.stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	stdin := ioOpts.stdin
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	isTTY := ioOpts.isTTY
	if isTTY == nil {
		isTTY = func() bool { return false }
	}
	fs := flag.NewFlagSet("events", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sinceRaw := fs.String("since", "", "Lookback duration (e.g. 6h, 24h) or RFC3339 timestamp (default: 24h, or 30d floor when --cursor is set; max 30d)")
	cursorRaw := fs.String("cursor", "", "Opaque ascending pagination cursor from previous next_cursor (lossless paging)")
	sourceFilter := fs.String("source", "", "Optional source filter (exact source or tier: local, host, cluster)")
	kindFilter := fs.String("kind", "", "Optional category (run, proposal, source) or exact event kind (e.g. run.failed)")
	limit := fs.Int("limit", core.DefaultEventStreamLimit, "Maximum events to return per page in ascending order (max 200)")
	titleModeFlag := fs.String("title-mode", "", "Cron title visibility: program, scrubbed, or full (default: config mcp_cron_title_mode, fail-closed to program)")
	asJSON := fs.Bool("json", false, "Emit structured JSON EventStreamResult")
	cfgPath := fs.String("config", "", "Path to config JSON file")
	jobsPath := fs.String("jobs", "", "Path to own-jobs JSON file")
	proposalsPath := fs.String("proposals", "", "Path to proposals JSON file")
	anacronMode := fs.String("anacron", "", "Local anacron scheduler mode: auto or off (default: auto)")
	atMode := fs.String("at", "", "Local at(1) queue mode via atq: auto or off (default: auto)")
	launchdMode := fs.String("launchd", "", "Local macOS launchd plist mode: auto or off (default: auto on macOS, off on Linux/FreeBSD)")
	var launchdDirs stringSliceFlag
	fs.Var(&launchdDirs, "launchd-dir", "Read-only macOS launchd plist directory path (repeatable)")
	periodicMode := fs.String("periodic", "", "Local FreeBSD periodic(8) mode: auto or off (default: auto on FreeBSD, off on Linux/macOS)")
	var periodicDirs stringSliceFlag
	fs.Var(&periodicDirs, "periodic-dir", "Read-only FreeBSD periodic(8) directory path (repeatable)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "crolendar events error: unexpected positional arguments\n")
		return 2
	}
	disableAnacron, _, flagErr := core.ParseAutoOffFlag("--anacron", *anacronMode)
	if flagErr != nil {
		fmt.Fprintf(stderr, "crolendar events error: %s\n", core.FormatSafeError(flagErr))
		return 2
	}
	disableAt, _, flagErr := core.ParseAutoOffFlag("--at", *atMode)
	if flagErr != nil {
		fmt.Fprintf(stderr, "crolendar events error: %s\n", core.FormatSafeError(flagErr))
		return 2
	}
	disableLaunchd, explicitLaunchd, flagErr := core.ParseAutoOffFlag("--launchd", *launchdMode)
	if flagErr != nil {
		fmt.Fprintf(stderr, "crolendar events error: %s\n", core.FormatSafeError(flagErr))
		return 2
	}
	if disableLaunchd && len(launchdDirs) > 0 {
		fmt.Fprintf(stderr, "crolendar events error: --launchd off cannot be combined with --launchd-dir\n")
		return 2
	}
	disablePeriodic, explicitPeriodic, flagErr := core.ParseAutoOffFlag("--periodic", *periodicMode)
	if flagErr != nil {
		fmt.Fprintf(stderr, "crolendar events error: %s\n", core.FormatSafeError(flagErr))
		return 2
	}
	if disablePeriodic && len(periodicDirs) > 0 {
		fmt.Fprintf(stderr, "crolendar events error: --periodic off cannot be combined with --periodic-dir\n")
		return 2
	}

	now := time.Now().UTC()
	var since time.Time
	if strings.TrimSpace(*sinceRaw) != "" {
		parsed, parseErr := parseSinceArg(*sinceRaw, now)
		if parseErr != nil {
			fmt.Fprintf(stderr, "crolendar events error: %s\n", core.FormatSafeError(parseErr))
			return 2
		}
		since = parsed
	}
	cleanCursor := strings.TrimSpace(*cursorRaw)
	if cleanCursor != "" {
		if _, _, cErr := core.ParseEventCursor(cleanCursor); cErr != nil {
			fmt.Fprintf(stderr, "crolendar events error: invalid --cursor: %s\n", core.FormatSafeError(cErr))
			return 2
		}
	}

	resolvedCfg, cfgErr := core.ResolveConfigPath(*cfgPath)
	var cfgData core.ConfigData
	var extraWarnings []string
	if cfgErr != nil {
		if strings.TrimSpace(*cfgPath) != "" {
			fmt.Fprintf(stderr, "crolendar events error: %s\n", core.FormatSafeError(cfgErr))
			return 1
		}
	} else if resolvedCfg != "" {
		loaded, cfgWarns, lErr := core.LoadConfigFull(resolvedCfg)
		if lErr != nil {
			if auditErr := core.DefaultSecurityAuditLogger().Emit(core.SecurityAuditInput{
				Event:      core.AuditEventConfigWritePaused,
				Outcome:    core.AuditOutcomeDenied,
				Channel:    core.AuditChannelCLI,
				ReasonCode: "config_malformed",
			}); auditErr != nil {
				fmt.Fprintf(stderr, "WARNING: security audit write failed (config.write_paused): %s\n", core.FormatSafeError(auditErr))
			}
			fmt.Fprintf(stderr, "crolendar events error: malformed config %s: %s\n", core.SanitizeText(resolvedCfg), core.FormatSafeError(lErr))
			return 1
		}
		if loaded.HostsCorrupt || loaded.KubeContextCorrupt || loaded.MCPCronTitleModeCorrupt {
			if auditErr := core.DefaultSecurityAuditLogger().Emit(core.SecurityAuditInput{
				Event:      core.AuditEventConfigWritePaused,
				Outcome:    core.AuditOutcomeDenied,
				Channel:    core.AuditChannelCLI,
				ReasonCode: "config_malformed",
			}); auditErr != nil {
				fmt.Fprintf(stderr, "WARNING: security audit write failed (config.write_paused): %s\n", core.FormatSafeError(auditErr))
			}
			fmt.Fprintf(stderr, "crolendar events error: malformed config field in %s; fix config file before querying events\n", core.SanitizeText(resolvedCfg))
			return 1
		}
		cfgData = loaded
		extraWarnings = append(extraWarnings, cfgWarns...)
	}

	sshHosts := make([]string, 0, len(cfgData.Hosts))
	for _, h := range cfgData.Hosts {
		sshHosts = append(sshHosts, h.Target)
	}
	providers, err := core.BuildProvidersWithOptions(core.ProviderBuildOptions{
		SSHHosts:         sshHosts,
		KubeContext:      cfgData.KubeContext,
		K8sFactory:       k8sprovider.NewProvider,
		JobsPath:         strings.TrimSpace(*jobsPath),
		ProposalsPath:    strings.TrimSpace(*proposalsPath),
		DisableAnacron:   disableAnacron,
		DisableAt:        disableAt,
		DisableLaunchd:   disableLaunchd,
		ExplicitLaunchd:  explicitLaunchd,
		LaunchdDirs:      []string(launchdDirs),
		DisablePeriodic:  disablePeriodic,
		ExplicitPeriodic: explicitPeriodic,
		PeriodicDirs:     []string(periodicDirs),
		AuditLogger:      core.DefaultSecurityAuditLogger(),
	})
	if err != nil {
		fmt.Fprintf(stderr, "crolendar events error: %s\n", core.FormatSafeError(err))
		return 1
	}

	// Pre-use kubeconfig scope warning + interactive TTY confirmation gate (M3 friction guard).
	emitK8sAudit := func(outcome, targetRef, reason string) error {
		return core.DefaultSecurityAuditLogger().Emit(core.SecurityAuditInput{
			Event:      core.AuditEventK8sPreUse,
			Outcome:    outcome,
			Channel:    core.AuditChannelCLI,
			TargetRef:  targetRef,
			ReasonCode: reason,
		})
	}
	var ttyReader *bufio.Reader
	for _, p := range providers {
		cp, ok := p.(core.PreUseConfirmableProvider)
		if !ok {
			continue
		}
		warn := strings.TrimSpace(core.SanitizeText(cp.PreUseScopeWarning()))
		if warn == "" {
			continue
		}
		fmt.Fprintf(stderr, "warning: %s\n", warn)
		extraWarnings = append(extraWarnings, warn)
		if aErr := emitK8sAudit(core.AuditOutcomeAttempted, p.Name(), "scope_warned"); aErr != nil {
			aWarn := fmt.Sprintf("security audit warning (k8s.preuse_decision): %s", core.FormatSafeError(aErr))
			fmt.Fprintf(stderr, "warning: %s\n", aWarn)
			extraWarnings = append(extraWarnings, aWarn)
		}
		if !isTTY() {
			cp.SetRequirePreUseConfirm(true)
			if aErr := emitK8sAudit(core.AuditOutcomeDenied, p.Name(), "non_tty_denied"); aErr != nil {
				aWarn := fmt.Sprintf("security audit warning (k8s.preuse_decision): %s", core.FormatSafeError(aErr))
				fmt.Fprintf(stderr, "warning: %s\n", aWarn)
				extraWarnings = append(extraWarnings, aWarn)
			}
			continue
		}
		if ttyReader == nil {
			ttyReader = bufio.NewReader(io.LimitReader(stdin, 4096))
		}
		fmt.Fprint(stderr, "Proceed with read-only Kubernetes fetch for this context? (TTY friction guard only; credential plugins execute as your OS user) [y/N]: ")
		line, _ := ttyReader.ReadString('\n')
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans == "y" || ans == "yes" {
			if aErr := emitK8sAudit(core.AuditOutcomeSuccess, p.Name(), "tty_confirmed"); aErr != nil {
				cp.SetRequirePreUseConfirm(true)
				aWarn := fmt.Sprintf("refusing Kubernetes fetch: required security audit write failed (%s)", core.FormatSafeError(aErr))
				fmt.Fprintf(stderr, "warning: %s\n", aWarn)
				extraWarnings = append(extraWarnings, aWarn)
			} else {
				cp.ConfirmPreUse()
			}
		} else {
			cp.SetRequirePreUseConfirm(true)
			if aErr := emitK8sAudit(core.AuditOutcomeDenied, p.Name(), "tty_declined"); aErr != nil {
				aWarn := fmt.Sprintf("security audit warning (k8s.preuse_decision): %s", core.FormatSafeError(aErr))
				fmt.Fprintf(stderr, "warning: %s\n", aWarn)
				extraWarnings = append(extraWarnings, aWarn)
			}
		}
	}

	callCtx, cancel := core.NotifyShutdownContext(ctx)
	defer cancel()
	callCtx, timeoutCancel := context.WithTimeout(callCtx, 10*time.Second)
	defer timeoutCancel()

	loader := core.NewProviderLoaderWithHistory(providers, core.NewJournalHistoryProvider())
	res := loader.Load(callCtx)

	var proposals []core.Proposal
	if store, sErr := core.NewProposalStore(strings.TrimSpace(*proposalsPath)); sErr != nil {
		extraWarnings = append(extraWarnings, fmt.Sprintf("proposals store: %s", core.FormatSafeError(sErr)))
	} else {
		ps, pWarns, lErr := store.ListContext(callCtx)
		extraWarnings = append(extraWarnings, pWarns...)
		extraWarnings = append(extraWarnings, store.ConsumeAuditWarnings()...)
		if lErr != nil {
			extraWarnings = append(extraWarnings, fmt.Sprintf("proposals store: %s", core.FormatSafeError(lErr)))
		} else {
			proposals = ps
		}
	}

	// L-2: Govern cron and proposal titles consistently with config mcp_cron_title_mode
	// (fail-closed default: program), overridable via --title-mode for local CLI use.
	titleMode := core.MCPCronTitleProgram
	if strings.TrimSpace(*titleModeFlag) != "" {
		norm, ok := core.NormalizeMCPCronTitleMode(*titleModeFlag)
		if !ok {
			fmt.Fprintf(stderr, "crolendar events error: invalid --title-mode %q (allowed: program, scrubbed, full)\n", core.SanitizeText(*titleModeFlag))
			return 2
		}
		titleMode = norm
	} else if cfgData.MCPCronTitleMode != "" {
		if norm, ok := core.NormalizeMCPCronTitleMode(cfgData.MCPCronTitleMode); ok {
			titleMode = norm
		}
	}
	preparedJobs := make([]core.JobSpec, len(res.Jobs))
	for i, j := range res.Jobs {
		preparedJobs[i] = core.ApplyTitleModeForMCP(j, titleMode)
	}

	stream := core.BuildEventStream(preparedJobs, res.Statuses, proposals, core.EventStreamOptions{
		Now:                 now,
		Since:               since,
		Cursor:              cleanCursor,
		SourceFilter:        *sourceFilter,
		KindFilter:          *kindFilter,
		Limit:               *limit,
		ScrubProposalTitles: titleMode != core.MCPCronTitleFull,
	})
	if len(extraWarnings) > 0 {
		for _, w := range extraWarnings {
			if clean := core.SanitizeText(w); clean != "" {
				stream.Warnings = append(stream.Warnings, clean)
			}
		}
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(stream); err != nil {
			fmt.Fprintf(stderr, "crolendar events error: %s\n", core.FormatSafeError(err))
			return 1
		}
		return 0
	}

	if len(stream.Events) == 0 && len(stream.SourceHealth) == 0 {
		fmt.Fprintf(stdout, "No events since %s.\n", stream.Since)
		for _, w := range stream.Warnings {
			fmt.Fprintf(stderr, "warning: %s\n", core.SanitizeText(w))
		}
		return 0
	}
	for _, ev := range stream.Events {
		fmt.Fprintf(stdout, "%s  %-5s  %-22s  %-14s  %s\n",
			ev.Timestamp, strings.ToUpper(ev.Severity), ev.Kind, ev.Source, ev.Summary)
	}
	for _, sh := range stream.SourceHealth {
		fmt.Fprintf(stdout, "LIVE-STATE            %-5s  source.%-15s  %-14s  %s\n",
			strings.ToUpper(sh.Severity), sh.Status, sh.Source, sh.Summary)
	}
	if stream.HasMore && stream.NextCursor != "" {
		fmt.Fprintf(stdout, "... showing %d of %d matching event(s); next page: --cursor %s\n",
			len(stream.Events), stream.TotalMatched, stream.NextCursor)
	}
	for _, w := range stream.Warnings {
		fmt.Fprintf(stderr, "warning: %s\n", core.SanitizeText(w))
	}
	return 0
}

func parseSinceArg(raw string, now time.Time) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return now.Add(-core.DefaultEventStreamWindow), nil
	}
	if d, err := time.ParseDuration(s); err == nil {
		if d <= 0 {
			return time.Time{}, fmt.Errorf("invalid --since duration %q: must be positive", core.SanitizeText(s))
		}
		return now.Add(-d), nil
	}
	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return ts.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("invalid --since %q: expected Go duration (e.g. 24h) or RFC3339 timestamp", core.SanitizeText(s))
}
