package main

import (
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

func runEventsSubcommand(args []string) int {
	return runEventsSubcommandIO(context.Background(), args, os.Stdout, os.Stderr)
}

func runEventsSubcommandIO(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("events", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sinceRaw := fs.String("since", "24h", "Lookback duration (e.g. 6h, 24h) or RFC3339 timestamp (max 30d)")
	sourceFilter := fs.String("source", "", "Optional source filter (exact source or tier: local, host, cluster)")
	kindFilter := fs.String("kind", "", "Optional category (run, proposal, source) or exact event kind (e.g. run.failed)")
	limit := fs.Int("limit", core.DefaultEventStreamLimit, "Maximum events to return (max 200)")
	asJSON := fs.Bool("json", false, "Emit structured JSON EventStreamResult")
	cfgPath := fs.String("config", "", "Path to config JSON file")
	jobsPath := fs.String("jobs", "", "Path to own-jobs JSON file")
	proposalsPath := fs.String("proposals", "", "Path to proposals JSON file")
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

	now := time.Now().UTC()
	since, err := parseSinceArg(*sinceRaw, now)
	if err != nil {
		fmt.Fprintf(stderr, "crolendar events error: %s\n", core.FormatSafeError(err))
		return 2
	}

	resolvedCfg, cfgErr := core.ResolveConfigPath(*cfgPath)
	var cfgData core.ConfigData
	if cfgErr == nil && resolvedCfg != "" {
		if loaded, _, lErr := core.LoadConfigFull(resolvedCfg); lErr == nil {
			cfgData = loaded
		} else if strings.TrimSpace(*cfgPath) != "" {
			fmt.Fprintf(stderr, "crolendar events error: %s\n", core.FormatSafeError(lErr))
			return 1
		}
	} else if strings.TrimSpace(*cfgPath) != "" && cfgErr != nil {
		fmt.Fprintf(stderr, "crolendar events error: %s\n", core.FormatSafeError(cfgErr))
		return 1
	}

	sshHosts := make([]string, 0, len(cfgData.Hosts))
	for _, h := range cfgData.Hosts {
		sshHosts = append(sshHosts, h.Target)
	}
	providers, err := core.BuildProvidersWithOptions(core.ProviderBuildOptions{
		SSHHosts:      sshHosts,
		KubeContext:   cfgData.KubeContext,
		K8sFactory:    k8sprovider.NewProvider,
		JobsPath:      strings.TrimSpace(*jobsPath),
		ProposalsPath: strings.TrimSpace(*proposalsPath),
	})
	if err != nil {
		fmt.Fprintf(stderr, "crolendar events error: %s\n", core.FormatSafeError(err))
		return 1
	}

	callCtx, cancel := core.NotifyShutdownContext(ctx)
	defer cancel()
	callCtx, timeoutCancel := context.WithTimeout(callCtx, 10*time.Second)
	defer timeoutCancel()

	loader := core.NewProviderLoaderWithHistory(providers, core.NewJournalHistoryProvider())
	res := loader.Load(callCtx)

	var proposals []core.Proposal
	if store, sErr := core.NewProposalStore(strings.TrimSpace(*proposalsPath)); sErr == nil {
		if ps, _, lErr := store.ListContext(callCtx); lErr == nil {
			proposals = ps
		}
	}

	stream := core.BuildEventStream(res.Jobs, res.Statuses, proposals, core.EventStreamOptions{
		Now:          now,
		Since:        since,
		SourceFilter: *sourceFilter,
		KindFilter:   *kindFilter,
		Limit:        *limit,
	})

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(stream); err != nil {
			fmt.Fprintf(stderr, "crolendar events error: %s\n", core.FormatSafeError(err))
			return 1
		}
		return 0
	}

	if len(stream.Events) == 0 {
		fmt.Fprintf(stdout, "No events since %s.\n", stream.Since)
		return 0
	}
	for _, ev := range stream.Events {
		fmt.Fprintf(stdout, "%s  %-5s  %-22s  %-14s  %s\n",
			ev.Timestamp, strings.ToUpper(ev.Severity), ev.Kind, ev.Source, ev.Summary)
	}
	if stream.Truncated {
		fmt.Fprintf(stdout, "... showing %d of %d matching event(s); next cursor: --since %s\n",
			len(stream.Events), stream.TotalMatched, stream.NextSince)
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
	if ts, err := time.Parse(time.RFC3339, s); err == nil {
		return ts.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("invalid --since %q: expected Go duration (e.g. 24h) or RFC3339 timestamp", core.SanitizeText(s))
}
