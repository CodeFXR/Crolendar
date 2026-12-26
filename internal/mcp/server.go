package mcpserver

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"
	k8sprovider "github.com/CodeFXR/Crolendar/internal/k8s"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	defaultListJobsLimit       = 100
	maxListJobsLimit           = 500
	defaultNextRunsCount       = 20
	maxNextRunsCount           = 200
	defaultNextRunsHorizonDays = 7
	maxNextRunsHorizonDays     = 90
	defaultHistoryLimit        = 50
	maxHistoryLimit            = 200
	maxFilterInputBytes        = 256
	maxMCPWarnings             = 20
	defaultCallTimeout         = 6 * time.Second
)

// Options configures the Crolendar MCP server (read-only timeline tools plus
// pending-only job proposals; zero approval/export/system-write paths exist; EB-1).
type Options struct {
	Version          string
	Loader           *core.ProviderLoader
	ProposalStore    *core.ProposalStore
	Overrides        map[core.JobKey]core.JobOverride
	ConfigHosts      []core.HostConfig
	ConfigWarnings   []string
	PreUseWarnings   []string
	ConfigErr        string
	ConfigPath       string
	MCPCronTitleMode string
	AuditReads       bool
	AuditLogPath     string
	CallTimeout      time.Duration
	NowFn            func() time.Time
}

// NewFromConfig builds MCP Options using the exact same config, own-jobs, and
// proposals store rules as the TUI — configured hosts and cluster only, with no
// flag-only extras or widened ssh/kubeconfig access.
func NewFromConfig(version, configPath, jobsPath string) (Options, error) {
	return NewFromConfigWithProposals(version, configPath, jobsPath, "")
}

// SchedulerOptions controls optional local scheduler providers in NewFromConfigWithOptions.
type SchedulerOptions struct {
	DisableAnacron   bool
	DisableAt        bool
	DisableLaunchd   bool
	ExplicitLaunchd  bool
	LaunchdDirs      []string
	DisablePeriodic  bool
	ExplicitPeriodic bool
	PeriodicDirs     []string
}

// NewFromConfigWithProposals builds MCP Options with an optional explicit proposalsPath.
func NewFromConfigWithProposals(version, configPath, jobsPath, proposalsPath string) (Options, error) {
	return NewFromConfigWithOptions(version, configPath, jobsPath, proposalsPath, SchedulerOptions{})
}

// NewFromConfigWithSchedulerOptions builds MCP Options with optional explicit
// proposalsPath and optional opt-out switches for local anacron/at providers.
func NewFromConfigWithSchedulerOptions(version, configPath, jobsPath, proposalsPath string, disableAnacron, disableAt bool) (Options, error) {
	return NewFromConfigWithOptions(version, configPath, jobsPath, proposalsPath, SchedulerOptions{
		DisableAnacron: disableAnacron,
		DisableAt:      disableAt,
	})
}

// NewFromConfigWithOptions builds MCP Options with explicit scheduler opt-in/opt-out switches.
func NewFromConfigWithOptions(version, configPath, jobsPath, proposalsPath string, sched SchedulerOptions) (Options, error) {
	resolvedCfg, err := core.ResolveConfigPath(configPath)
	if err != nil {
		if strings.TrimSpace(configPath) != "" {
			return Options{}, err
		}
	}

	var cfgData core.ConfigData
	var cfgWarnings []string
	var cfgErr string
	if resolvedCfg != "" {
		data, warns, loadErr := core.LoadConfigFull(resolvedCfg)
		if loadErr != nil {
			if strings.TrimSpace(configPath) != "" {
				return Options{}, fmt.Errorf("config error: %w", loadErr)
			}
			cfgErr = core.SanitizeText(loadErr.Error())
		} else {
			cfgData = data
			cfgWarnings = warns
			if data.HostsCorrupt {
				cfgErr = "config hosts field is malformed; configured hosts ignored"
			} else if data.KubeContextCorrupt {
				cfgErr = "config kube_context field is malformed; cluster ignored"
			} else if data.MCPCronTitleModeCorrupt {
				cfgErr = "config mcp_cron_title_mode field is malformed; defaulting to program-only cron titles"
			} else if bad, reason := data.HasCorruptOrRejectedFields(); bad {
				cfgErr = reason
			}
		}
	}

	var sshHosts []string
	for _, h := range cfgData.Hosts {
		sshHosts = append(sshHosts, h.Target)
	}
	sshAuditLogger := core.DefaultSecurityAuditLogger()
	providers, err := core.BuildProvidersWithOptions(core.ProviderBuildOptions{
		SSHHosts:         sshHosts,
		KubeContext:      cfgData.KubeContext,
		K8sFactory:       k8sprovider.NewProvider,
		JobsPath:         strings.TrimSpace(jobsPath),
		ProposalsPath:    strings.TrimSpace(proposalsPath),
		DisableAnacron:   sched.DisableAnacron,
		DisableAt:        sched.DisableAt,
		DisableLaunchd:   sched.DisableLaunchd,
		ExplicitLaunchd:  sched.ExplicitLaunchd,
		LaunchdDirs:      sched.LaunchdDirs,
		DisablePeriodic:  sched.DisablePeriodic,
		ExplicitPeriodic: sched.ExplicitPeriodic,
		PeriodicDirs:     sched.PeriodicDirs,
		AuditLogger:      sshAuditLogger,
	})
	if err != nil {
		return Options{}, err
	}

	propStore, propErr := core.NewProposalStore(strings.TrimSpace(proposalsPath))
	if propErr != nil && strings.TrimSpace(proposalsPath) != "" {
		return Options{}, fmt.Errorf("proposals store error: %w", propErr)
	}

	if cfgErr != "" {
		if auditErr := core.DefaultSecurityAuditLogger().Emit(core.SecurityAuditInput{
			Event:      core.AuditEventConfigWritePaused,
			Outcome:    core.AuditOutcomeDenied,
			Channel:    core.AuditChannelMCP,
			ReasonCode: "config_malformed",
		}); auditErr != nil {
			cfgWarnings = append(cfgWarnings, fmt.Sprintf("security audit warning (config.write_paused): %s", core.FormatSafeError(auditErr)))
		}
	}

	loader := core.NewProviderLoaderWithHistory(providers, core.NewJournalHistoryProvider())
	preUseWarns := loader.PreUseScopeWarnings()
	for _, p := range providers {
		if wp, ok := p.(core.PreUseScopeWarner); ok && strings.TrimSpace(wp.PreUseScopeWarning()) != "" {
			if auditErr := core.DefaultSecurityAuditLogger().Emit(core.SecurityAuditInput{
				Event:      core.AuditEventK8sPreUse,
				Outcome:    core.AuditOutcomeAttempted,
				Channel:    core.AuditChannelMCP,
				TargetRef:  p.Name(),
				ReasonCode: "scope_warned",
			}); auditErr != nil {
				cfgWarnings = append(cfgWarnings, fmt.Sprintf("security audit warning (k8s.preuse_decision): %s", core.FormatSafeError(auditErr)))
			}
		}
	}
	return Options{
		Version:          version,
		Loader:           loader,
		ProposalStore:    propStore,
		Overrides:        cfgData.Overrides,
		ConfigHosts:      cfgData.Hosts,
		ConfigWarnings:   cfgWarnings,
		PreUseWarnings:   preUseWarns,
		ConfigErr:        cfgErr,
		ConfigPath:       resolvedCfg,
		MCPCronTitleMode: cfgData.MCPCronTitleMode,
	}, nil
}

type snapshotCall struct {
	done chan struct{}
	snap loadedSnapshot
}

// Server wraps the official modelcontextprotocol/go-sdk stdio MCP server
// (read-only timeline tools plus pending-only proposal tools; zero approval,
// export, or execution surface) over core.ProviderLoader with TR-4 last-known
// retention and singleflight load coalescing across concurrent tool calls (M-4).
type Server struct {
	mcpServer        *mcp.Server
	loader           *core.ProviderLoader
	proposalStore    *core.ProposalStore
	overrides        map[core.JobKey]core.JobOverride
	configHosts      []core.HostConfig
	configWarnings   []string
	preUseWarnings   []string
	configErr        string
	configPath       string
	mcpCronTitleMode string
	auditReads       bool
	auditLogger      *core.SecurityAuditLogger
	callTimeout      time.Duration
	nowFn            func() time.Time

	mu       sync.Mutex
	prevJobs []core.JobSpec
	inFlight *snapshotCall
}

// NewServer constructs the Crolendar stdio MCP server registering the six
// read-only timeline/diagnostic/event tools (list_sources, list_jobs,
// next_runs, get_run_history, explain_job, list_events) plus the three
// proposal tools (propose_job, list_proposals, get_proposal).
func NewServer(opts Options) *Server {
	ver := strings.TrimSpace(opts.Version)
	if ver == "" {
		ver = "dev"
	}
	timeout := opts.CallTimeout
	if timeout <= 0 {
		timeout = defaultCallTimeout
	}
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	titleMode, _ := core.NormalizeMCPCronTitleMode(opts.MCPCronTitleMode)
	var auditLogger *core.SecurityAuditLogger
	if opts.AuditReads {
		if auditPath := strings.TrimSpace(opts.AuditLogPath); auditPath != "" {
			auditLogger = core.NewSecurityAuditLogger(auditPath)
		} else {
			auditLogger = core.DefaultSecurityAuditLogger()
		}
	}
	preUseWarns := append([]string(nil), opts.PreUseWarnings...)
	if opts.Loader != nil {
		for _, w := range opts.Loader.PreUseScopeWarnings() {
			dup := false
			for _, ex := range preUseWarns {
				if ex == w {
					dup = true
					break
				}
			}
			if !dup {
				preUseWarns = append(preUseWarns, w)
			}
		}
	}
	s := &Server{
		loader:           opts.Loader,
		proposalStore:    opts.ProposalStore,
		overrides:        opts.Overrides,
		configHosts:      opts.ConfigHosts,
		configWarnings:   opts.ConfigWarnings,
		preUseWarnings:   preUseWarns,
		configErr:        opts.ConfigErr,
		configPath:       strings.TrimSpace(opts.ConfigPath),
		mcpCronTitleMode: titleMode,
		auditReads:       opts.AuditReads,
		auditLogger:      auditLogger,
		callTimeout:      timeout,
		nowFn:            nowFn,
	}

	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "crolendar",
		Title:   "Crolendar Schedule Timeline & Proposal Server",
		Version: ver,
	}, nil)

	boolFalse := false
	boolTrue := true
	readOnlyAnn := &mcp.ToolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: &boolFalse,
		IdempotentHint:  true,
		OpenWorldHint:   &boolTrue,
	}

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_sources",
		Title:       "List Sources",
		Description: "List configured schedule sources (local, SSH hosts, Kubernetes cluster, own jobs) and per-source load status.",
		Annotations: readOnlyAnn,
	}, s.handleListSources)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_jobs",
		Title:       "List Jobs",
		Description: "List structured JobSpecs across sources with optional source, host, cluster, namespace, text filters and bounded limit.",
		Annotations: readOnlyAnn,
	}, s.handleListJobs)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "next_runs",
		Title:       "Next Runs",
		Description: "Compute the next N occurrence instants for one job or all jobs within a bounded horizon using the core occurrence engine.",
		Annotations: readOnlyAnn,
	}, s.handleNextRuns)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "get_run_history",
		Title:       "Get Run History",
		Description: "Return recorded run history where supported (journald systemd/cron, Kubernetes Jobs) and honest empty status where unsupported (plain cron, own jobs).",
		Annotations: readOnlyAnn,
	}, s.handleGetRunHistory)

	s.registerAINativeTools(srv, readOnlyAnn)
	s.registerProposalTools(srv)

	s.mcpServer = srv
	return s
}

// MCPServer exposes the underlying official SDK *mcp.Server (for in-memory or IO transport tests).
func (s *Server) MCPServer() *mcp.Server {
	return s.mcpServer
}

// PreUseWarnings returns bounded pre-use scope warnings (such as Kubernetes
// kubeconfig scope notices) derived before any fetch or credential plugin runs.
func (s *Server) PreUseWarnings() []string {
	if s == nil || len(s.preUseWarnings) == 0 {
		return nil
	}
	out := make([]string, len(s.preUseWarnings))
	copy(out, s.preUseWarnings)
	return out
}

// RunStdio runs the Crolendar MCP server exclusively over stdin/stdout (M-8).
// Standard library logging is directed to stderr so stdout carries only MCP protocol frames.
func (s *Server) RunStdio(ctx context.Context) error {
	log.SetOutput(os.Stderr)
	for _, w := range s.preUseWarnings {
		fmt.Fprintf(os.Stderr, "crolendar mcp notice: %s\n", core.SanitizeText(w))
	}
	return s.mcpServer.Run(ctx, &mcp.StdioTransport{})
}

// RunIO runs the Crolendar MCP server over explicit reader/writer streams (used in tests).
func (s *Server) RunIO(ctx context.Context, r io.ReadCloser, w io.WriteCloser) error {
	return s.mcpServer.Run(ctx, &mcp.IOTransport{Reader: r, Writer: w})
}

type loadedSnapshot struct {
	jobs     []core.JobSpec
	statuses []core.ProviderStatus
	history  core.HistorySummary
	partial  bool
	warnings []string
}

func (s *Server) loadSnapshot(ctx context.Context) loadedSnapshot {
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	if s.inFlight != nil {
		call := s.inFlight
		s.mu.Unlock()
		select {
		case <-call.done:
			return call.snap
		case <-ctx.Done():
			return s.cachedFallbackSnapshot(ctx.Err())
		}
	}
	call := &snapshotCall{done: make(chan struct{})}
	s.inFlight = call
	s.mu.Unlock()

	go func() {
		// Detach from any single caller's cancellation so concurrent waiters share
		// one clean bounded load without colliding on ProviderLoader's busy flag.
		loadCtx, cancel := context.WithTimeout(context.Background(), s.callTimeout)
		defer cancel()
		snap := s.executeLoad(loadCtx)
		call.snap = snap

		s.mu.Lock()
		s.inFlight = nil
		s.mu.Unlock()
		close(call.done)
	}()

	select {
	case <-call.done:
		return call.snap
	case <-ctx.Done():
		return s.cachedFallbackSnapshot(ctx.Err())
	}
}

func (s *Server) resolveMCPCronTitleMode() (string, string) {
	if s.configPath == "" {
		return s.mcpCronTitleMode, ""
	}
	data, _, err := core.LoadConfigFull(s.configPath)
	if err != nil {
		return core.MCPCronTitleProgram, fmt.Sprintf("config: failed to reload mcp_cron_title_mode (%s); failing closed to program-only", core.FormatSafeError(err))
	}
	if data.MCPCronTitleModeCorrupt {
		return core.MCPCronTitleProgram, "config: mcp_cron_title_mode is malformed; failing closed to program-only"
	}
	norm, _ := core.NormalizeMCPCronTitleMode(data.MCPCronTitleMode)
	return norm, ""
}

func (s *Server) cachedFallbackSnapshot(ctxErr error) loadedSnapshot {
	s.mu.Lock()
	cached := make([]core.JobSpec, len(s.prevJobs))
	copy(cached, s.prevJobs)
	s.mu.Unlock()

	titleMode, modeWarn := s.resolveMCPCronTitleMode()
	effective := make([]core.JobSpec, 0, len(cached))
	seenKeys := make(map[core.JobKey]struct{}, len(cached))
	warns := []string{fmt.Sprintf("mcp load cancelled/timed out: %s", core.SanitizeText(ctxErr.Error()))}
	if modeWarn != "" {
		warns = append(warns, modeWarn)
	}
	for _, j := range cached {
		clean, ok := s.prepareJobForMCP(j, titleMode)
		if !ok {
			warns = append(warns, "skipped job with empty sanitized source or id")
			continue
		}
		key := clean.Key()
		if _, dup := seenKeys[key]; dup {
			warns = append(warns, fmt.Sprintf("skipped job with colliding sanitized key (%s/%s)", clean.Source, clean.ID))
			continue
		}
		seenKeys[key] = struct{}{}
		effective = append(effective, clean)
	}
	return loadedSnapshot{
		jobs:     effective,
		partial:  true,
		warnings: capWarnings(warns),
	}
}

func (s *Server) executeLoad(loadCtx context.Context) loadedSnapshot {
	var res core.ProviderLoadResult
	if s.loader != nil {
		res = s.loader.Load(loadCtx)
	}

	s.mu.Lock()
	merged := core.MergeReloadJobs(s.prevJobs, res)
	s.prevJobs = merged
	s.mu.Unlock()

	titleMode, modeWarn := s.resolveMCPCronTitleMode()
	var warnings []string
	partial := false
	for _, w := range s.preUseWarnings {
		warnings = append(warnings, w)
	}
	if s.configErr != "" {
		partial = true
		warnings = append(warnings, "config: "+core.SanitizeText(s.configErr))
	}
	if modeWarn != "" {
		partial = true
		warnings = append(warnings, modeWarn)
	}
	for _, w := range s.configWarnings {
		if clean := core.SanitizeText(w); clean != "" {
			partial = true
			warnings = append(warnings, clean)
		}
	}
	for _, st := range res.Statuses {
		srcName := core.SanitizeText(st.Name)
		if st.Err != nil {
			partial = true
			warnings = append(warnings, fmt.Sprintf("%s: %s", srcName, core.SanitizeText(st.Err.Error())))
		}
		if st.Unavailable {
			partial = true
			if len(st.UnavailableSources) > 0 {
				warnings = append(warnings, fmt.Sprintf("%s: unavailable (no active schedulers: %s)", srcName, core.SanitizeText(strings.Join(st.UnavailableSources, ", "))))
			} else {
				warnings = append(warnings, fmt.Sprintf("%s: source unavailable (scheduler absent or inactive)", srcName))
			}
		} else if len(st.UnavailableSources) > 0 {
			partial = true
			warnings = append(warnings, fmt.Sprintf("%s: unavailable scheduler(s): %s", srcName, core.SanitizeText(strings.Join(st.UnavailableSources, ", "))))
		}
		if st.SkippedCount > 0 {
			partial = true
		}
		for _, w := range st.Warnings {
			if clean := core.SanitizeText(w); clean != "" {
				partial = true
				warnings = append(warnings, clean)
			}
		}
	}
	for _, w := range res.History.Warnings {
		if clean := core.SanitizeText(w); clean != "" {
			partial = true
			warnings = append(warnings, clean)
		}
	}

	// Apply configured display overrides (read-only) and sanitize every JobSpec for M-2.
	effective := make([]core.JobSpec, 0, len(merged))
	seenKeys := make(map[core.JobKey]struct{}, len(merged))
	for _, j := range merged {
		clean, ok := s.prepareJobForMCP(j, titleMode)
		if !ok {
			partial = true
			warnings = append(warnings, "skipped job with empty sanitized source or id")
			continue
		}
		key := clean.Key()
		if _, dup := seenKeys[key]; dup {
			partial = true
			warnings = append(warnings, fmt.Sprintf("skipped job with colliding sanitized key (%s/%s)", clean.Source, clean.ID))
			continue
		}
		seenKeys[key] = struct{}{}
		effective = append(effective, clean)
	}

	return loadedSnapshot{
		jobs:     effective,
		statuses: res.Statuses,
		history:  res.History,
		partial:  partial,
		warnings: capWarnings(warnings),
	}
}

func (s *Server) prepareJobForMCP(j core.JobSpec, titleMode string) (core.JobSpec, bool) {
	var ov core.JobOverride
	var hasOv bool
	if j.HasStableKey() {
		ov, hasOv = s.overrides[j.Key()]
	}
	clean, ok := sanitizeJobSpecForMCP(j, titleMode)
	if !ok {
		return core.JobSpec{}, false
	}
	// Workstation-local user overrides from config.json are operator-authored (not
	// remote-supplied), so overlay them after governing remote-supplied fields.
	if hasOv {
		if ov.HasAlias {
			clean.Alias = truncateBytes(core.SanitizeText(ov.Alias), 1024)
		}
		if ov.Color != "" {
			clean.Color = truncateBytes(core.SanitizeText(ov.Color), 32)
		}
	}
	return clean, true
}

func (s *Server) hostLabelForTarget(target string) string {
	for _, h := range s.configHosts {
		if h.Target == target && strings.TrimSpace(h.Label) != "" {
			return core.SanitizeText(h.Label)
		}
	}
	return ""
}

// -----------------------------------------------------------------------------
// Tool 1: list_sources
// -----------------------------------------------------------------------------

type ListSourcesInput struct{}

type SourceStatusItem struct {
	Name               string               `json:"name"`
	Kind               core.SourceKind      `json:"kind"`
	Label              string               `json:"label,omitempty"`
	Count              int                  `json:"count"`
	SkippedCount       int                  `json:"skipped_count,omitempty"`
	Status             string               `json:"status"`
	UnavailableSources []string             `json:"unavailable_sources,omitempty"`
	Error              string               `json:"error,omitempty"`
	Warnings           []string             `json:"warnings,omitempty"`
	History            *core.HistorySummary `json:"history,omitempty"`
}

type ListSourcesOutput struct {
	SchemaVersion int                 `json:"schema_version"`
	Sources       []SourceStatusItem  `json:"sources"`
	LocalHistory  core.HistorySummary `json:"local_history"`
	Partial       bool                `json:"partial,omitempty"`
	Warnings      []string            `json:"warnings,omitempty"`
}

func (s *Server) emitReadAudit(req *mcp.CallToolRequest, toolName string, callErr error) {
	if s == nil || !s.auditReads || s.auditLogger == nil {
		return
	}
	outcome := core.AuditOutcomeSuccess
	if callErr != nil {
		outcome = core.AuditOutcomeFailure
	}
	_, clientLabel := core.AuditChannelFromActor(proposerIdentityFromRequest(req))
	if err := s.auditLogger.Emit(core.SecurityAuditInput{
		Event:       core.AuditEventMCPToolCalled,
		Outcome:     outcome,
		Channel:     core.AuditChannelMCP,
		ClientLabel: clientLabel,
		TargetRef:   "tool:" + toolName,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "crolendar mcp security audit warning (tool:%s): %s\n", core.SanitizeText(toolName), core.FormatSafeError(err))
	}
}

func (s *Server) handleListSources(ctx context.Context, req *mcp.CallToolRequest, _ ListSourcesInput) (res *mcp.CallToolResult, out ListSourcesOutput, err error) {
	defer func() { s.emitReadAudit(req, "list_sources", err) }()
	snap := s.loadSnapshot(ctx)

	items := make([]SourceStatusItem, 0, len(snap.statuses))
	for _, st := range snap.statuses {
		kind := st.Kind
		if kind == "" {
			kind = core.ClassifySourceKind(st.Name)
		}
		status := "ok"
		errStr := ""
		if st.Err != nil {
			status = "error"
			errStr = truncateBytes(core.SanitizeText(st.Err.Error()), 512)
		} else if st.Unavailable {
			status = "unavailable"
		} else if len(st.UnavailableSources) > 0 || st.SkippedCount > 0 {
			status = "partial"
		} else if len(st.Warnings) > 0 {
			status = "warning"
		}
		var unavailSources []string
		for _, us := range st.UnavailableSources {
			if clean := truncateBytes(core.SanitizeText(us), 128); clean != "" && len(unavailSources) < 16 {
				unavailSources = append(unavailSources, clean)
			}
		}
		label := ""
		if kind == core.SourceKindHost {
			label = s.hostLabelForTarget(strings.TrimPrefix(st.Name, "ssh:"))
		}
		var histCopy *core.HistorySummary
		if st.History != nil {
			h := sanitizeHistoryForMCP(*st.History)
			histCopy = &h
		}
		items = append(items, SourceStatusItem{
			Name:               truncateBytes(core.SanitizeText(st.Name), 256),
			Kind:               kind,
			Label:              truncateBytes(label, 128),
			Count:              st.Count,
			SkippedCount:       st.SkippedCount,
			Status:             status,
			UnavailableSources: unavailSources,
			Error:              errStr,
			Warnings:           capWarnings(st.Warnings),
			History:            histCopy,
		})
	}

	localHist := sanitizeHistoryForMCP(snap.history)
	if localHist.Availability == "" {
		localHist.Availability = core.HistoryUnavailable
	}

	return nil, ListSourcesOutput{
		SchemaVersion: core.CurrentJobSpecSchemaVersion,
		Sources:       items,
		LocalHistory:  localHist,
		Partial:       snap.partial,
		Warnings:      snap.warnings,
	}, nil
}

// -----------------------------------------------------------------------------
// Tool 2: list_jobs
// -----------------------------------------------------------------------------

type ListJobsInput struct {
	Source    string `json:"source,omitempty" jsonschema:"Filter by exact source name (cron, systemd, anacron, at, launchd, periodic, crolendar, ssh:<host>, k8s:<ctx>) or source kind (local, host, cluster)."`
	Host      string `json:"host,omitempty" jsonschema:"Filter by SSH host target or configured host label."`
	Cluster   string `json:"cluster,omitempty" jsonschema:"Filter by Kubernetes cluster context name."`
	Namespace string `json:"namespace,omitempty" jsonschema:"Filter by Kubernetes namespace."`
	Text      string `json:"text,omitempty" jsonschema:"Case-insensitive substring filter across title, alias, id, raw_schedule, and namespace."`
	Limit     int    `json:"limit,omitempty" jsonschema:"Maximum jobs to return (default 100, hard cap 500)."`
}

type ListJobsOutput struct {
	SchemaVersion int            `json:"schema_version"`
	Jobs          []core.JobSpec `json:"jobs"`
	TotalMatched  int            `json:"total_matched"`
	Limit         int            `json:"limit"`
	Truncated     bool           `json:"truncated,omitempty"`
	Partial       bool           `json:"partial,omitempty"`
	Warnings      []string       `json:"warnings,omitempty"`
}

func (s *Server) handleListJobs(ctx context.Context, req *mcp.CallToolRequest, in ListJobsInput) (res *mcp.CallToolResult, out ListJobsOutput, err error) {
	defer func() { s.emitReadAudit(req, "list_jobs", err) }()
	snap := s.loadSnapshot(ctx)

	limit := in.Limit
	if limit <= 0 {
		limit = defaultListJobsLimit
	}
	if limit > maxListJobsLimit {
		limit = maxListJobsLimit
	}

	srcFilter := clampFilter(in.Source)
	hostFilter := clampFilter(in.Host)
	clusterFilter := clampFilter(in.Cluster)
	nsFilter := clampFilter(in.Namespace)
	textFilter := strings.ToLower(clampFilter(in.Text))

	matched := make([]core.JobSpec, 0, min(len(snap.jobs), limit))
	totalMatched := 0
	for _, j := range snap.jobs {
		if !s.matchesJobFilters(j, srcFilter, hostFilter, clusterFilter, nsFilter, textFilter) {
			continue
		}
		totalMatched++
		if len(matched) < limit {
			matched = append(matched, j)
		}
	}

	return nil, ListJobsOutput{
		SchemaVersion: core.CurrentJobSpecSchemaVersion,
		Jobs:          matched,
		TotalMatched:  totalMatched,
		Limit:         limit,
		Truncated:     totalMatched > len(matched),
		Partial:       snap.partial,
		Warnings:      snap.warnings,
	}, nil
}

func (s *Server) matchesJobFilters(j core.JobSpec, srcFilter, hostFilter, clusterFilter, nsFilter, textLower string) bool {
	if srcFilter != "" {
		switch strings.ToLower(srcFilter) {
		case string(core.SourceKindLocal), string(core.SourceKindHost), string(core.SourceKindCluster):
			if string(j.SourceKind()) != strings.ToLower(srcFilter) && j.Source != srcFilter {
				return false
			}
		default:
			if j.Source != srcFilter {
				return false
			}
		}
	}
	if hostFilter != "" {
		if j.SourceKind() != core.SourceKindHost {
			return false
		}
		target := strings.TrimPrefix(j.Source, "ssh:")
		want := strings.TrimPrefix(hostFilter, "ssh:")
		label := s.hostLabelForTarget(target)
		if target != want && !strings.EqualFold(label, want) {
			return false
		}
	}
	if clusterFilter != "" {
		if j.SourceKind() != core.SourceKindCluster {
			return false
		}
		ctxName := strings.TrimPrefix(j.Source, "k8s:")
		want := strings.TrimPrefix(clusterFilter, "k8s:")
		if ctxName != want {
			return false
		}
	}
	if nsFilter != "" && j.Namespace != nsFilter {
		return false
	}
	if textLower != "" {
		haystack := strings.ToLower(strings.Join([]string{j.Title, j.Alias, j.ID, j.RawSchedule, j.Namespace}, "\x00"))
		if !strings.Contains(haystack, textLower) {
			return false
		}
	}
	return true
}

// -----------------------------------------------------------------------------
// Tool 3: next_runs (M-5: core occurrence engine ONLY)
// -----------------------------------------------------------------------------

type NextRunsInput struct {
	Source      string `json:"source,omitempty" jsonschema:"Optional source name filter (e.g. cron, systemd, anacron, at, launchd, periodic, crolendar, ssh:<host>, k8s:<ctx>)."`
	ID          string `json:"id,omitempty" jsonschema:"Optional job ID filter (combine with source to target a single job)."`
	Count       int    `json:"count,omitempty" jsonschema:"Maximum occurrence instants to return (default 20, hard cap 200)."`
	HorizonDays int    `json:"horizon_days,omitempty" jsonschema:"Lookahead horizon in days (default 7, hard cap 90)."`
	From        string `json:"from,omitempty" jsonschema:"Optional RFC3339 start timestamp (defaults to current time)."`
}

type NextRunItem struct {
	RunAt               time.Time `json:"run_at"`
	Source              string    `json:"source"`
	ID                  string    `json:"id"`
	Title               string    `json:"title"`
	Namespace           string    `json:"namespace,omitempty"`
	TimeZone            string    `json:"timezone,omitempty"`
	DeadlineConstrained bool      `json:"deadline_constrained,omitempty"`
}

type NextRunsOutput struct {
	SchemaVersion int           `json:"schema_version"`
	From          time.Time     `json:"from"`
	Until         time.Time     `json:"until"`
	HorizonDays   int           `json:"horizon_days"`
	Runs          []NextRunItem `json:"runs"`
	Truncated     bool          `json:"truncated,omitempty"`
	Partial       bool          `json:"partial,omitempty"`
	Warnings      []string      `json:"warnings,omitempty"`
}

func (s *Server) handleNextRuns(ctx context.Context, req *mcp.CallToolRequest, in NextRunsInput) (res *mcp.CallToolResult, out NextRunsOutput, err error) {
	defer func() { s.emitReadAudit(req, "next_runs", err) }()
	if ctx == nil {
		ctx = context.Background()
	}
	callCtx, cancel := context.WithTimeout(ctx, s.callTimeout)
	defer cancel()

	snap := s.loadSnapshot(callCtx)

	count := in.Count
	if count <= 0 {
		count = defaultNextRunsCount
	}
	if count > maxNextRunsCount {
		count = maxNextRunsCount
	}

	horizonDays := in.HorizonDays
	if horizonDays <= 0 {
		horizonDays = defaultNextRunsHorizonDays
	}
	if horizonDays > maxNextRunsHorizonDays {
		horizonDays = maxNextRunsHorizonDays
	}

	fromTime := s.nowFn()
	if rawFrom := clampFilter(in.From); rawFrom != "" {
		parsed, err := time.Parse(time.RFC3339, rawFrom)
		if err != nil {
			return nil, NextRunsOutput{}, fmt.Errorf("invalid from timestamp (expected RFC3339): %w", err)
		}
		fromTime = parsed
	}
	untilTime := fromTime.AddDate(0, 0, horizonDays)

	srcFilter := clampFilter(in.Source)
	idFilter := clampFilter(in.ID)

	// M-3/M-4/M-5: stream at most count occurrences per job via core.JobSpec.NextNOccurrences,
	// periodically pruning to top-count and tightening effectiveUntil while honoring callCtx.
	runs := make([]NextRunItem, 0, count)
	truncated := false
	partial := snap.partial
	warnings := append([]string{}, snap.warnings...)
	effectiveUntil := untilTime

	sortAndTrim := func() {
		sort.Slice(runs, func(i, j int) bool {
			if !runs[i].RunAt.Equal(runs[j].RunAt) {
				return runs[i].RunAt.Before(runs[j].RunAt)
			}
			if runs[i].Source != runs[j].Source {
				return runs[i].Source < runs[j].Source
			}
			return runs[i].ID < runs[j].ID
		})
		if len(runs) > count {
			truncated = true
			runs = runs[:count]
		}
		if len(runs) == count {
			// Include ties at the boundary instant so deterministic Source/ID tie-breaking stays exact.
			cand := runs[count-1].RunAt.Add(time.Nanosecond)
			if cand.Before(effectiveUntil) {
				effectiveUntil = cand
			}
		}
	}

	for _, j := range snap.jobs {
		if callCtx.Err() != nil {
			partial = true
			truncated = true
			warnings = append(warnings, "next_runs: deadline reached; returning partial earliest occurrences")
			break
		}
		if srcFilter != "" && j.Source != srcFilter {
			continue
		}
		if idFilter != "" && j.ID != idFilter {
			continue
		}
		if j.Suspended || j.Schedule.Kind == core.ScheduleNone || j.Schedule.Kind == "" {
			continue
		}
		occs, jobTrunc := j.NextNOccurrences(fromTime, effectiveUntil, count)
		if jobTrunc {
			truncated = true
		}
		for _, ts := range occs {
			runs = append(runs, NextRunItem{
				RunAt:               ts,
				Source:              j.Source,
				ID:                  j.ID,
				Title:               j.DisplayName(),
				Namespace:           j.Namespace,
				TimeZone:            j.TimeZone,
				DeadlineConstrained: j.IsDeadlineConstrained(),
			})
		}
		if len(runs) >= count*2 {
			sortAndTrim()
		}
	}

	sortAndTrim()

	return nil, NextRunsOutput{
		SchemaVersion: core.CurrentJobSpecSchemaVersion,
		From:          fromTime.UTC(),
		Until:         untilTime.UTC(),
		HorizonDays:   horizonDays,
		Runs:          runs,
		Truncated:     truncated,
		Partial:       partial,
		Warnings:      capWarnings(warnings),
	}, nil
}

// -----------------------------------------------------------------------------
// Tool 4: get_run_history
// -----------------------------------------------------------------------------

type GetRunHistoryInput struct {
	Source string `json:"source,omitempty" jsonschema:"Optional source name filter (e.g. systemd, cron, crolendar, ssh:<host>, k8s:<ctx>)."`
	ID     string `json:"id,omitempty" jsonschema:"Optional job ID filter."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Maximum job history entries to return (default 50, hard cap 200)."`
}

type JobHistoryEntry struct {
	Source             string                   `json:"source"`
	ID                 string                   `json:"id"`
	Title              string                   `json:"title"`
	Namespace          string                   `json:"namespace,omitempty"`
	Availability       core.HistoryAvailability `json:"availability"`
	HistoryState       string                   `json:"history_state"`
	LastRun            *core.RunRecord          `json:"last_run,omitempty"`
	Runs               []core.RunRecord         `json:"runs"`
	LastScheduleTime   *time.Time               `json:"last_schedule_time,omitempty"`
	LastSuccessfulTime *time.Time               `json:"last_successful_time,omitempty"`
}

type GetRunHistoryOutput struct {
	SchemaVersion    int               `json:"schema_version"`
	Entries          []JobHistoryEntry `json:"entries"`
	UnattributedRuns int               `json:"unattributed_runs,omitempty"`
	Truncated        bool              `json:"truncated,omitempty"`
	Partial          bool              `json:"partial,omitempty"`
	Warnings         []string          `json:"warnings,omitempty"`
}

func (s *Server) handleGetRunHistory(ctx context.Context, req *mcp.CallToolRequest, in GetRunHistoryInput) (res *mcp.CallToolResult, out GetRunHistoryOutput, err error) {
	defer func() { s.emitReadAudit(req, "get_run_history", err) }()
	snap := s.loadSnapshot(ctx)

	limit := in.Limit
	if limit <= 0 {
		limit = defaultHistoryLimit
	}
	if limit > maxHistoryLimit {
		limit = maxHistoryLimit
	}

	srcFilter := clampFilter(in.Source)
	idFilter := clampFilter(in.ID)

	statusHist := make(map[string]core.HistorySummary, len(snap.statuses))
	unattrTotal := snap.history.UnattributedRuns
	for _, st := range snap.statuses {
		if st.History != nil {
			statusHist[st.Name] = *st.History
			if st.Name != core.OwnJobsSource {
				unattrTotal += st.History.UnattributedRuns
			}
		}
	}

	histForSource := func(source string) core.HistorySummary {
		if source == core.OwnJobsSource {
			return core.HistorySummary{Availability: core.HistoryUnavailable}
		}
		kind := core.ClassifySourceKind(source)
		if kind == core.SourceKindHost || kind == core.SourceKindCluster {
			if h, ok := statusHist[source]; ok {
				return h
			}
			return core.HistorySummary{Availability: core.HistoryUnavailable}
		}
		if snap.history.Availability == "" {
			return core.HistorySummary{Availability: core.HistoryUnavailable}
		}
		return snap.history
	}

	entries := make([]JobHistoryEntry, 0, min(len(snap.jobs), limit))
	totalMatched := 0
	for _, j := range snap.jobs {
		if srcFilter != "" && j.Source != srcFilter {
			continue
		}
		if idFilter != "" && j.ID != idFilter {
			continue
		}
		totalMatched++
		if len(entries) >= limit {
			continue
		}

		h := histForSource(j.Source)
		schedKind := core.JobSchedulerKind(j)
		suppressRuns := schedKind == "at" || schedKind == "launchd" || schedKind == "periodic"
		if suppressRuns {
			h = core.HistorySummary{Availability: core.HistoryUnavailable}
		}
		avail := h.Availability
		if avail == "" {
			avail = core.HistoryUnavailable
		}

		runs := make([]core.RunRecord, 0, len(j.RecentRuns))
		var lastRun *core.RunRecord
		var lastSchedTime, lastSuccTime *time.Time
		if !suppressRuns {
			lastRun = j.LastRun
			lastSchedTime = j.LastScheduleTime
			lastSuccTime = j.LastSuccessfulTime
			if len(j.RecentRuns) > 0 {
				runs = append(runs, j.RecentRuns...)
			} else if j.LastRun != nil {
				runs = append(runs, *j.LastRun)
			}
		}

		state := classifyHistoryState(j, h)
		entries = append(entries, JobHistoryEntry{
			Source:             j.Source,
			ID:                 j.ID,
			Title:              j.DisplayName(),
			Namespace:          j.Namespace,
			Availability:       avail,
			HistoryState:       state,
			LastRun:            lastRun,
			Runs:               runs,
			LastScheduleTime:   lastSchedTime,
			LastSuccessfulTime: lastSuccTime,
		})
	}

	return nil, GetRunHistoryOutput{
		SchemaVersion:    core.CurrentJobSpecSchemaVersion,
		Entries:          entries,
		UnattributedRuns: unattrTotal,
		Truncated:        totalMatched > len(entries),
		Partial:          snap.partial,
		Warnings:         snap.warnings,
	}, nil
}

func classifyHistoryState(j core.JobSpec, h core.HistorySummary) string {
	if j.Source == core.OwnJobsSource || core.JobSchedulerKind(j) == core.OwnJobsSource {
		return "no_executor"
	}
	if schedKind := core.JobSchedulerKind(j); schedKind == "at" || schedKind == "launchd" || schedKind == "periodic" {
		return "unavailable"
	}
	if j.LastRun != nil || len(j.RecentRuns) > 0 {
		return "recorded"
	}
	if j.HistoryPruned {
		return "pruned"
	}
	if h.Availability == "" || h.Availability == core.HistoryUnavailable {
		return "unavailable"
	}
	if j.HistoryNotCovered || !mcpSourceCovered(j, h) {
		return "partial_uncovered"
	}
	return "no_runs"
}

func mcpSourceCovered(j core.JobSpec, h core.HistorySummary) bool {
	if len(h.CoveredSources) == 0 {
		return false
	}
	want := ""
	switch core.JobSchedulerKind(j) {
	case "systemd":
		want = "systemd"
	case "cron":
		want = "cron"
	case "anacron":
		want = "anacron"
	case "at", "launchd", "periodic":
		return false
	case "k8s":
		want = "kubernetes"
	}
	if want == "" {
		return true
	}
	for _, s := range h.CoveredSources {
		if s == want {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// Defense-in-Depth Sanitization & Bounds (M-2)
// -----------------------------------------------------------------------------

func sanitizeJobSpecForMCP(j core.JobSpec, cronTitleMode string) (core.JobSpec, bool) {
	if j.SchemaVersion == 0 {
		j.SchemaVersion = core.CurrentJobSpecSchemaVersion
	}
	j.ID = truncateBytes(core.SanitizeText(j.ID), 256)
	j.Source = truncateBytes(core.SanitizeText(j.Source), 256)
	if j.ID == "" || j.Source == "" {
		return core.JobSpec{}, false
	}
	// THR-02 / M-2 Branch A: fail-closed title and side-field governance across
	// local cron/anacron and all remote ssh: jobs (regardless of remote-claimed
	// Source/kind) BEFORE MCP filtering/output so redacted arguments cannot be
	// probed via list_jobs text search.
	j = core.ApplyTitleModeForMCP(j, cronTitleMode)
	if j.Title == "" {
		// M-2: an all-control-character hostile title must never break JobSpec.MarshalJSON.
		j.Title = "(sanitized)"
	}
	j.Owner = truncateBytes(core.SanitizeText(j.Owner), 256)
	j.Namespace = truncateBytes(core.SanitizeText(j.Namespace), 256)
	j.RawSchedule = truncateBytes(j.RawSchedule, 1024)
	j.TimeZone = truncateBytes(core.SanitizeText(j.TimeZone), 128)
	if hex, ok := core.NormalizeHexColor(j.Color); ok {
		j.Color = hex
	} else {
		j.Color = ""
	}
	return j, true
}

func sanitizeHistoryForMCP(h core.HistorySummary) core.HistorySummary {
	out := h
	if len(h.CoveredSources) > 0 {
		out.CoveredSources = make([]string, len(h.CoveredSources))
		for i, s := range h.CoveredSources {
			out.CoveredSources[i] = truncateBytes(core.SanitizeText(s), 64)
		}
	}
	if len(h.UnattributedByNamespace) > 0 {
		out.UnattributedByNamespace = make(map[string]int, len(h.UnattributedByNamespace))
		for k, v := range h.UnattributedByNamespace {
			if clean := truncateBytes(core.SanitizeText(k), 256); clean != "" && v >= 0 {
				out.UnattributedByNamespace[clean] = v
			}
		}
	}
	out.Warnings = capWarnings(h.Warnings)
	return out
}

func clampFilter(s string) string {
	return truncateBytes(core.SanitizeText(strings.TrimSpace(s)), maxFilterInputBytes)
}

func capWarnings(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, min(len(raw), maxMCPWarnings)+1)
	suppressed := 0
	for _, w := range raw {
		clean := truncateBytes(core.SanitizeText(w), 512)
		if clean == "" {
			continue
		}
		if len(out) < maxMCPWarnings {
			out = append(out, clean)
		} else {
			suppressed++
		}
	}
	if suppressed > 0 {
		out = append(out, fmt.Sprintf("... and %d more warning(s) suppressed", suppressed))
	}
	return out
}

func truncateBytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) == 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		cut = i
	}
	return s[:cut]
}
