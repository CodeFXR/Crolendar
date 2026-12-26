package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	defaultListProposalsLimit = 50
	maxListProposalsLimit     = 200
)

var mcpProposalToolTimeout = 5 * time.Second

// registerProposalTools registers ONLY agent-safe proposal submission (pending
// state in proposals.json only; no scheduler artifact written) and status
// read-back tools. Approval, rejection, withdrawal, export, and removal exist
// exclusively in operator clients (TUI and CLI; EB-1).
func (s *Server) registerProposalTools(srv *mcp.Server) {
	boolFalse := false

	proposeAnn := &mcp.ToolAnnotations{
		ReadOnlyHint:    false,
		DestructiveHint: &boolFalse,
		IdempotentHint:  false,
		OpenWorldHint:   &boolFalse,
	}
	readProposalsAnn := &mcp.ToolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: &boolFalse,
		IdempotentHint:  true,
		OpenWorldHint:   &boolFalse,
	}

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "propose_job",
		Title:       "Propose Scheduled Job",
		Description: "Submit a pending scheduled-job proposal for interactive terminal review and hash-bound approval in the Crolendar TUI or CLI. Never approves, exports, or executes anything.",
		Annotations: proposeAnn,
	}, s.handleProposeJob)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_proposals",
		Title:       "List Job Proposals",
		Description: "List job proposals and their lifecycle states (waiting on you, done, rejected, failed, withdrawn, drifted, missing, unknown) so an agent can observe approval progress.",
		Annotations: readProposalsAnn,
	}, s.handleListProposals)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "get_proposal",
		Title:       "Get Job Proposal",
		Description: "Read back one job proposal's current status, export metadata, and append-only audit history by proposal_id.",
		Annotations: readProposalsAnn,
	}, s.handleGetProposal)
}

// ProposeJobInput is the strictly validated input schema for propose_job.
// No approval, auto-export, or execution flag exists (EB-1).
type ProposeJobInput struct {
	Title         string   `json:"title" jsonschema:"Human-readable title for the proposed scheduled job"`
	Command       string   `json:"command" jsonschema:"Shell command line to run (cron semantics: executed via /bin/sh -c; newlines/control chars rejected)"`
	Schedule      string   `json:"schedule" jsonschema:"Schedule expression (5-field cron expression or systemd OnCalendar expression)"`
	ScheduleKind  string   `json:"schedule_kind,omitempty" jsonschema:"Schedule kind: 'cron' (default) or 'calendar'"`
	TimeZone      string   `json:"timezone,omitempty" jsonschema:"Optional IANA timezone (e.g. UTC, America/New_York); empty uses machine local time"`
	Target        string   `json:"target" jsonschema:"Export target: 'systemd' (user timer), 'crontab' (user crontab), or 'k8s_yaml' (CronJob YAML file export)"`
	K8sNamespace  string   `json:"k8s_namespace,omitempty" jsonschema:"Optional Kubernetes namespace when target is k8s_yaml (default: default)"`
	K8sImage      string   `json:"k8s_image,omitempty" jsonschema:"Optional container image when target is k8s_yaml (default: busybox:stable)"`
	K8sOutputPath string   `json:"k8s_output_path,omitempty" jsonschema:"Optional suggested YAML output file path when target is k8s_yaml (user confirms at approval)"`
	Reason        string   `json:"reason,omitempty" jsonschema:"Optional free-form rationale explaining why this job is proposed"`
	Calendars     []string `json:"calendars,omitempty" jsonschema:"Optional list of systemd OnCalendar expressions when schedule_kind is calendar"`
}

// ProposeJobOutput is returned when a pending proposal is recorded.
type ProposeJobOutput struct {
	SchemaVersion      int      `json:"schema_version"`
	ProposalID         string   `json:"proposal_id"`
	State              string   `json:"state"`
	UIStatus           string   `json:"ui_status"`
	Proposer           string   `json:"proposer"`
	ProposerTrust      string   `json:"proposer_trust"`
	ProposerUnverified bool     `json:"proposer_unverified"`
	Target             string   `json:"target"`
	ContentHash        string   `json:"content_hash"`
	HumanSchedule      string   `json:"human_schedule"`
	NextRuns           []string `json:"next_runs,omitempty"`
	FirstInPast        bool     `json:"first_in_past,omitempty"`
	Notice             string   `json:"notice"`
}

// ListProposalsInput filters bounded proposal status read-back.
type ListProposalsInput struct {
	State string `json:"state,omitempty" jsonschema:"Optional state filter: pending, exported, rejected, export_failed, withdrawn"`
	Limit int    `json:"limit,omitempty" jsonschema:"Max proposals returned (default 50, max 200)"`
}

// ProposalSummaryItem is a compact status view of one proposal.
type ProposalSummaryItem struct {
	ProposalID         string   `json:"proposal_id"`
	Title              string   `json:"title"`
	State              string   `json:"state"`
	UIStatus           string   `json:"ui_status"`
	Drift              string   `json:"drift,omitempty"`
	Target             string   `json:"target"`
	Proposer           string   `json:"proposer"`
	ProposerTrust      string   `json:"proposer_trust"`
	ProposerUnverified bool     `json:"proposer_unverified"`
	Reason             string   `json:"reason,omitempty"`
	CreatedAt          string   `json:"created_at"`
	ContentHash        string   `json:"content_hash"`
	ArtifactIDs        []string `json:"artifact_ids,omitempty"`
	FailedStep         string   `json:"failed_step,omitempty"`
	FailureError       string   `json:"failure_error,omitempty"`
}

// ListProposalsOutput is the bounded response from list_proposals.
type ListProposalsOutput struct {
	SchemaVersion int                   `json:"schema_version"`
	Proposals     []ProposalSummaryItem `json:"proposals"`
	TotalMatched  int                   `json:"total_matched"`
	Truncated     bool                  `json:"truncated,omitempty"`
	Warnings      []string              `json:"warnings,omitempty"`
}

// GetProposalInput selects one proposal by ID.
type GetProposalInput struct {
	ProposalID string `json:"proposal_id" jsonschema:"Proposal ID returned by propose_job or list_proposals"`
}

// GetProposalOutput returns detailed read-back status and append-only audit history.
type GetProposalOutput struct {
	SchemaVersion int                       `json:"schema_version"`
	Proposal      ProposalSummaryItem       `json:"proposal"`
	HumanSchedule string                    `json:"human_schedule"`
	NextRuns      []string                  `json:"next_runs,omitempty"`
	History       []core.ProposalAuditEvent `json:"history"`
}

func proposerIdentityFromRequest(req *mcp.CallToolRequest) string {
	if req != nil && req.Session != nil {
		if init := req.Session.InitializeParams(); init != nil && init.ClientInfo != nil {
			return core.SanitizeMCPProposerIdentity(init.ClientInfo.Name, init.ClientInfo.Version)
		}
	}
	return "mcp:unknown-client"
}

func (s *Server) ensureProposalStore() (*core.ProposalStore, error) {
	if s.proposalStore != nil {
		return s.proposalStore, nil
	}
	return core.NewProposalStore("")
}

func (s *Server) handleProposeJob(ctx context.Context, req *mcp.CallToolRequest, in ProposeJobInput) (*mcp.CallToolResult, ProposeJobOutput, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	// P1: Enforce an unconditional upper bound on proposal tool execution time.
	ctx, cancel := context.WithTimeout(ctx, mcpProposalToolTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, ProposeJobOutput{}, err
	}
	store, err := s.ensureProposalStore()
	if err != nil {
		return nil, ProposeJobOutput{}, fmt.Errorf("proposals store unavailable: %w", err)
	}

	kind := core.ScheduleCron
	switch strings.ToLower(strings.TrimSpace(in.ScheduleKind)) {
	case "", "cron":
		kind = core.ScheduleCron
	case "calendar":
		kind = core.ScheduleCalendar
	default:
		return nil, ProposeJobOutput{}, fmt.Errorf("unsupported schedule_kind %q (allowed: cron, calendar)", core.SanitizeText(in.ScheduleKind))
	}

	k8sOut := strings.TrimSpace(in.K8sOutputPath)
	if k8sOut != "" && !filepath.IsAbs(k8sOut) {
		return nil, ProposeJobOutput{}, errors.New("k8s_output_path rejected: provide an absolute .yaml/.yml path outside sensitive system/user directories (or omit and set interactively via TUI [o] / set-k8s-output)")
	}

	proposer := proposerIdentityFromRequest(req)
	prop, err := store.ProposeContext(ctx, core.ProposeInput{
		Title:         in.Title,
		Command:       in.Command,
		ScheduleKind:  kind,
		ScheduleExpr:  in.Schedule,
		Calendars:     in.Calendars,
		TimeZone:      in.TimeZone,
		Target:        core.ExportTargetKind(strings.TrimSpace(in.Target)),
		K8sNamespace:  in.K8sNamespace,
		K8sImage:      in.K8sImage,
		K8sOutputPath: k8sOut,
		Proposer:      proposer,
		Channel:       core.AuditChannelMCP,
		Reason:        in.Reason,
	})
	for _, w := range store.ConsumeAuditWarnings() {
		fmt.Fprintf(os.Stderr, "crolendar mcp security audit warning: %s\n", core.SanitizeText(w))
	}
	if err != nil {
		if k8sOut != "" && strings.Contains(strings.ToLower(err.Error()), "k8s_output_path") {
			return nil, ProposeJobOutput{}, errors.New("k8s_output_path rejected: provide an absolute .yaml/.yml path outside sensitive system/user directories (or omit and set interactively via TUI [o] / set-k8s-output)")
		}
		return nil, ProposeJobOutput{}, err
	}

	now := s.nowFn()
	runs, firstInPast := core.NextProposalRuns(prop.Job, now, 3)
	runStrs := make([]string, 0, len(runs))
	for _, r := range runs {
		runStrs = append(runStrs, r.UTC().Format(time.RFC3339))
	}

	out := ProposeJobOutput{
		SchemaVersion:      core.CurrentJobSpecSchemaVersion,
		ProposalID:         prop.ID,
		State:              string(prop.State),
		UIStatus:           core.UIStatusLabel(prop.State, core.DriftNone),
		Proposer:           prop.Proposer,
		ProposerTrust:      core.ProposerTrustLabel(prop.Proposer),
		ProposerUnverified: core.ProposerIsSelfAsserted(prop.Proposer),
		Target:             string(prop.Target),
		ContentHash:        prop.ContentHash,
		HumanSchedule:      core.HumanScheduleSummary(prop.Job),
		NextRuns:           runStrs,
		FirstInPast:        firstInPast,
		Notice:             "Proposal recorded as pending (waiting on you). MCP proposer identity is self-asserted, not authenticated. Approval requires interactive terminal confirmation in the Crolendar TUI or CLI (a friction guard against casual scripting, not proof of a human; an MCP-only agent cannot approve).",
	}
	return nil, out, nil
}

func summarizeProposalWithChecker(ctx context.Context, p core.Proposal, checker *core.DriftChecker) ProposalSummaryItem {
	drift, _ := checker.Check(ctx, p)
	item := ProposalSummaryItem{
		ProposalID:         core.SanitizeText(p.ID),
		Title:              core.SanitizeText(p.Job.Title),
		State:              core.SanitizeText(string(p.State)),
		UIStatus:           core.SanitizeText(core.UIStatusLabel(p.State, drift)),
		Drift:              core.SanitizeText(string(drift)),
		Target:             core.SanitizeText(string(p.Target)),
		Proposer:           core.SanitizeText(p.Proposer),
		ProposerTrust:      core.ProposerTrustLabel(p.Proposer),
		ProposerUnverified: core.ProposerIsSelfAsserted(p.Proposer),
		Reason:             core.SanitizeText(p.Reason),
		CreatedAt:          p.CreatedAt.UTC().Format(time.RFC3339),
		ContentHash:        core.SanitizeText(p.ContentHash),
	}
	if p.Export != nil {
		if len(p.Export.ArtifactIDs) > 0 {
			item.ArtifactIDs = make([]string, 0, len(p.Export.ArtifactIDs))
			for _, id := range p.Export.ArtifactIDs {
				item.ArtifactIDs = append(item.ArtifactIDs, core.SanitizeText(id))
			}
		}
		item.FailedStep = core.SanitizeText(p.Export.FailedStep)
		item.FailureError = core.SanitizeText(p.Export.FailureError)
	}
	return item
}

func sanitizeAuditHistory(hist []core.ProposalAuditEvent) []core.ProposalAuditEvent {
	if len(hist) == 0 {
		return nil
	}
	out := make([]core.ProposalAuditEvent, len(hist))
	for i, ev := range hist {
		out[i] = core.ProposalAuditEvent{
			Timestamp:    ev.Timestamp,
			Action:       core.SanitizeText(ev.Action),
			Actor:        core.SanitizeText(ev.Actor),
			ContentHash:  core.SanitizeText(ev.ContentHash),
			ArtifactHash: core.SanitizeText(ev.ArtifactHash),
			Detail:       core.SanitizeText(ev.Detail),
		}
	}
	return out
}

func (s *Server) handleListProposals(ctx context.Context, req *mcp.CallToolRequest, in ListProposalsInput) (res *mcp.CallToolResult, out ListProposalsOutput, err error) {
	defer func() { s.emitReadAudit(req, "list_proposals", err) }()
	if ctx == nil {
		ctx = context.Background()
	}
	// P1: Enforce an unconditional upper bound on proposal tool execution time.
	ctx, cancel := context.WithTimeout(ctx, mcpProposalToolTimeout)
	defer cancel()
	store, err := s.ensureProposalStore()
	if err != nil {
		return nil, ListProposalsOutput{}, fmt.Errorf("proposals store unavailable: %w", err)
	}
	limit := in.Limit
	if limit <= 0 {
		limit = defaultListProposalsLimit
	}
	if limit > maxListProposalsLimit {
		limit = maxListProposalsLimit
	}
	stateFilter := strings.ToLower(strings.TrimSpace(in.State))

	all, warns, err := store.ListContext(ctx)
	warns = append(warns, store.ConsumeAuditWarnings()...)
	if err != nil {
		return nil, ListProposalsOutput{}, err
	}

	// P1: Filter and apply limit BEFORE running drift subprocesses, and read
	// user crontab at most once per list_proposals call via scoped DriftChecker.
	selected := make([]core.Proposal, 0, min(len(all), limit))
	total := 0
	for _, p := range all {
		if stateFilter != "" && string(p.State) != stateFilter {
			continue
		}
		total++
		if len(selected) < limit {
			selected = append(selected, p)
		}
	}
	truncated := total > len(selected)

	checker := core.NewDriftChecker(core.ExportOptions{})
	matched := make([]ProposalSummaryItem, 0, len(selected))
	for _, p := range selected {
		if err := ctx.Err(); err != nil {
			return nil, ListProposalsOutput{}, fmt.Errorf("list_proposals timed out: %w", err)
		}
		matched = append(matched, summarizeProposalWithChecker(ctx, p, checker))
	}
	out = ListProposalsOutput{
		SchemaVersion: core.CurrentJobSpecSchemaVersion,
		Proposals:     matched,
		TotalMatched:  total,
		Truncated:     truncated,
		Warnings:      warns,
	}
	return nil, out, nil
}

func (s *Server) handleGetProposal(ctx context.Context, req *mcp.CallToolRequest, in GetProposalInput) (res *mcp.CallToolResult, out GetProposalOutput, err error) {
	defer func() { s.emitReadAudit(req, "get_proposal", err) }()
	if ctx == nil {
		ctx = context.Background()
	}
	// P1: Enforce an unconditional upper bound on proposal tool execution time.
	ctx, cancel := context.WithTimeout(ctx, mcpProposalToolTimeout)
	defer cancel()
	store, err := s.ensureProposalStore()
	if err != nil {
		return nil, GetProposalOutput{}, fmt.Errorf("proposals store unavailable: %w", err)
	}
	prop, err := store.GetContext(ctx, strings.TrimSpace(in.ProposalID))
	for _, w := range store.ConsumeAuditWarnings() {
		fmt.Fprintf(os.Stderr, "crolendar mcp security audit warning: %s\n", core.SanitizeText(w))
	}
	if err != nil {
		return nil, GetProposalOutput{}, err
	}
	now := s.nowFn()
	runs, _ := core.NextProposalRuns(prop.Job, now, 3)
	runStrs := make([]string, 0, len(runs))
	for _, r := range runs {
		runStrs = append(runStrs, r.UTC().Format(time.RFC3339))
	}
	out = GetProposalOutput{
		SchemaVersion: core.CurrentJobSpecSchemaVersion,
		Proposal:      summarizeProposalWithChecker(ctx, prop, core.NewDriftChecker(core.ExportOptions{})),
		HumanSchedule: core.HumanScheduleSummary(prop.Job),
		NextRuns:      runStrs,
		History:       sanitizeAuditHistory(prop.History),
	}
	return nil, out, nil
}
