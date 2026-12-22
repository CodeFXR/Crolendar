package mcpserver

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ExplainJobInput identifies one job to explain deterministically (P-6).
type ExplainJobInput struct {
	Source      string `json:"source" jsonschema:"Exact job source (e.g. cron, systemd, ssh:prod-1, k8s:prod)"`
	ID          string `json:"id" jsonschema:"Exact job ID returned by list_jobs"`
	HorizonDays int    `json:"horizon_days,omitempty" jsonschema:"Days ahead to compute upcoming runs (default 14, max 90)"`
}

// ExplainJobOutput wraps core.JobExplanation with honest partial/warning metadata (P-6).
type ExplainJobOutput struct {
	core.JobExplanation
	Partial  bool     `json:"partial"`
	Warnings []string `json:"warnings,omitempty"`
}

// ListEventsInput filters Crolendar's bounded pull-based event stream (P-4).
type ListEventsInput struct {
	Since  string `json:"since,omitempty" jsonschema:"RFC3339 lower bound timestamp (default: 24h ago; max lookback 30d)"`
	Source string `json:"source,omitempty" jsonschema:"Optional source filter (exact source name or tier: local, host, cluster)"`
	Kind   string `json:"kind,omitempty" jsonschema:"Optional category (run, proposal, source) or exact event kind (e.g. run.failed, proposal.exported)"`
	Limit  int    `json:"limit,omitempty" jsonschema:"Maximum events returned (default 50, max 200)"`
}

// ListEventsOutput returns bounded chronological schedule/proposal/source events (P-4).
type ListEventsOutput struct {
	core.EventStreamResult
	Partial  bool     `json:"partial"`
	Warnings []string `json:"warnings,omitempty"`
}

func (s *Server) registerAINativeTools(srv *mcp.Server, readOnlyAnn *mcp.ToolAnnotations) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "explain_job",
		Title:       "Explain Scheduled Job",
		Description: "Return a deterministic explanation of one scheduled job's schedule semantics, timezone/DST rules, upcoming occurrences, and observed run history health.",
		Annotations: readOnlyAnn,
	}, s.handleExplainJob)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_events",
		Title:       "List Schedule & Lifecycle Events",
		Description: "Return a bounded, cursor-addressed chronological stream of recent job runs, proposal lifecycle events (metadata only), and source health anomalies.",
		Annotations: readOnlyAnn,
	}, s.handleListEvents)
}

func (s *Server) handleExplainJob(ctx context.Context, req *mcp.CallToolRequest, in ExplainJobInput) (res *mcp.CallToolResult, out ExplainJobOutput, err error) {
	defer func() { s.emitReadAudit(req, "explain_job", err) }()
	src := clampFilter(in.Source)
	id := clampFilter(in.ID)
	if src == "" || id == "" {
		return nil, ExplainJobOutput{}, fmt.Errorf("explain_job requires both source and id")
	}

	snap := s.loadSnapshot(ctx)
	var found *core.JobSpec
	for i := range snap.jobs {
		if snap.jobs[i].Source == src && snap.jobs[i].ID == id {
			j := snap.jobs[i]
			found = &j
			break
		}
	}
	if found == nil {
		return nil, ExplainJobOutput{}, fmt.Errorf("job %s/%s not found", src, id)
	}

	hist := snap.history
	for _, st := range snap.statuses {
		if st.Name == found.Source && st.History != nil {
			hist = *st.History
			break
		}
	}

	expl := core.ExplainJob(*found, hist, s.nowFn(), in.HorizonDays)
	warns := append([]string(nil), snap.warnings...)
	warns = append(warns, expl.Warnings...)
	out = ExplainJobOutput{
		JobExplanation: expl,
		Partial:        snap.partial,
		Warnings:       capWarnings(warns),
	}
	return nil, out, nil
}

func (s *Server) handleListEvents(ctx context.Context, req *mcp.CallToolRequest, in ListEventsInput) (res *mcp.CallToolResult, out ListEventsOutput, err error) {
	defer func() { s.emitReadAudit(req, "list_events", err) }()
	now := s.nowFn().UTC()

	var since time.Time
	if rawSince := strings.TrimSpace(in.Since); rawSince != "" {
		parsed, err := time.Parse(time.RFC3339, rawSince)
		if err != nil {
			return nil, ListEventsOutput{}, fmt.Errorf("invalid since timestamp %q: expected RFC3339", core.SanitizeText(rawSince))
		}
		since = parsed.UTC()
	}

	snap := s.loadSnapshot(ctx)
	warns := append([]string(nil), snap.warnings...)
	partial := snap.partial

	var proposals []core.Proposal
	if store, err := s.ensureProposalStore(); err == nil && store != nil {
		pCtx, cancel := context.WithTimeout(ctx, mcpProposalToolTimeout)
		defer cancel()
		ps, pWarns, pErr := store.ListContext(pCtx)
		if pErr != nil {
			partial = true
			warns = append(warns, fmt.Sprintf("proposals store: %s", core.FormatSafeError(pErr)))
		} else {
			proposals = ps
			if len(pWarns) > 0 {
				partial = true
				warns = append(warns, pWarns...)
			}
		}
	}

	stream := core.BuildEventStream(snap.jobs, snap.statuses, proposals, core.EventStreamOptions{
		Now:          now,
		Since:        since,
		SourceFilter: clampFilter(in.Source),
		KindFilter:   clampFilter(in.Kind),
		Limit:        in.Limit,
	})

	out = ListEventsOutput{
		EventStreamResult: stream,
		Partial:           partial,
		Warnings:          capWarnings(warns),
	}
	return nil, out, nil
}
