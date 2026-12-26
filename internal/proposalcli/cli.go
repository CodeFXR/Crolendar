package proposalcli

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"
)

// IOOptions configures input/output streams and terminal detection for CLI
// subcommands. IsTTY defaults to checking whether Stdin is a real terminal.
// No CLI bypass flag exists; TTY confirmation is a local friction guard.
type IOOptions struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	IsTTY  func() bool
}

func (o IOOptions) normalized() IOOptions {
	if o.Stdin == nil {
		o.Stdin = os.Stdin
	}
	if o.Stdout == nil {
		o.Stdout = os.Stdout
	}
	if o.Stderr == nil {
		o.Stderr = os.Stderr
	}
	if o.IsTTY == nil {
		if f, ok := o.Stdin.(*os.File); ok {
			o.IsTTY = func() bool { return core.IsTerminalFile(f) }
		} else {
			o.IsTTY = func() bool { return false }
		}
	}
	return o
}

// RunSubcommand dispatches an Export Bridge CLI subcommand using the shared
// internal/core proposal store and native exporters (P-3). prog is the binary
// name ("crolendar" or "crolendar-inbox") used in usage and error messages.
func RunSubcommand(prog, sub string, args []string) int {
	ctx, stop := core.NotifyShutdownContext(context.Background())
	defer stop()
	return RunSubcommandWithOptions(ctx, prog, sub, args, IOOptions{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	})
}

// RunSubcommandIO is the io.Writer-injectable entrypoint for testing and CLI dispatch.
func RunSubcommandIO(ctx context.Context, prog, sub string, args []string, stdout, stderr io.Writer) int {
	return RunSubcommandWithOptions(ctx, prog, sub, args, IOOptions{
		Stdin:  os.Stdin,
		Stdout: stdout,
		Stderr: stderr,
	})
}

// RunSubcommandWithOptions dispatches an Export Bridge CLI subcommand with
// explicit I/O and TTY-detection hooks.
func RunSubcommandWithOptions(ctx context.Context, prog, sub string, args []string, opts IOOptions) int {
	if prog == "" {
		prog = "crolendar"
	}
	if ctx == nil {
		ctx = context.Background()
	}
	opts = opts.normalized()

	switch sub {
	case "proposals":
		return runProposalsList(ctx, prog, args, opts.Stdout, opts.Stderr)
	case "propose":
		return runProposeCLI(ctx, prog, args, opts.Stdout, opts.Stderr)
	case "show-proposal":
		return runShowProposalCLI(ctx, prog, args, opts.Stdout, opts.Stderr)
	case "central-approval":
		return runCentralApprovalCLI(ctx, prog, args, opts)
	case "approve-signed":
		return runApproveSignedCLI(ctx, prog, args, opts)
	case "set-k8s-output":
		return runSetK8sOutputCLI(ctx, prog, args, opts)
	case "approve":
		return runApproveCLI(ctx, prog, args, opts)
	case "reject":
		return runRejectCLI(ctx, prog, args, opts.Stdout, opts.Stderr)
	case "withdraw":
		return runWithdrawCLI(ctx, prog, args, opts.Stdout, opts.Stderr)
	case "remove-export":
		return runRemoveExportCLI(ctx, prog, args, opts)
	case "audit":
		return runAuditCLI(prog, args, opts.Stdout, opts.Stderr)
	default:
		fmt.Fprintf(opts.Stderr, "%s error: unknown subcommand %q\n", prog, core.SanitizeText(sub))
		return 2
	}
}

func auditChannelForProg(prog string) string {
	if prog == "crolendar-inbox" {
		return core.AuditChannelInbox
	}
	return core.AuditChannelCLI
}

func approverClientKindForProg(prog string) string {
	if prog == "crolendar-inbox" {
		return "inbox"
	}
	return "cli"
}

func surfaceStoreAuditWarning(store *core.ProposalStore, stderr io.Writer) {
	if store == nil || stderr == nil {
		return
	}
	for _, w := range store.ConsumeAuditWarnings() {
		fmt.Fprintf(stderr, "WARNING: %s\n", core.SanitizeText(w))
	}
}

func emitCLITTYDenied(prog, propID, reasonCode string, stderr io.Writer) {
	l := core.DefaultSecurityAuditLogger()
	targetRef := ""
	if strings.TrimSpace(propID) != "" {
		targetRef = "proposal:" + core.SanitizeText(strings.TrimSpace(propID))
	}
	if err := l.Emit(core.SecurityAuditInput{
		Event:      core.AuditEventCLITTYDenied,
		Outcome:    core.AuditOutcomeDenied,
		Channel:    auditChannelForProg(prog),
		TargetRef:  targetRef,
		ReasonCode: reasonCode,
	}); err != nil && stderr != nil {
		fmt.Fprintf(stderr, "WARNING: security audit write failed (cli.tty_denied): %s\n", core.FormatSafeError(err))
	}
}

func runAuditCLI(prog string, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintf(stdout, "Usage:\n  %s audit verify [--audit-log <path>]\n  %s audit status [--audit-log <path>]\n", prog, prog)
		return 0
	}
	if args[0] != "verify" && args[0] != "status" {
		fmt.Fprintf(stderr, "%s audit error: unknown subcommand %q (expected: verify or status)\n", prog, core.SanitizeText(args[0]))
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("audit "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	auditPath := fs.String("audit-log", "", "Path to security_audit.jsonl (default: $XDG_CONFIG_HOME/crolendar/security_audit.jsonl)")
	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "%s audit %s error: unexpected positional arguments\n", prog, sub)
		return 2
	}
	resolved, rErr := core.ResolveSecurityAuditPath(*auditPath)
	if rErr != nil {
		fmt.Fprintf(stderr, "%s audit %s error: %s\n", prog, sub, core.FormatSafeError(rErr))
		return 1
	}
	res, err := core.VerifySecurityAuditLog(*auditPath)
	if sub == "status" {
		describeAuditFile := func(p string) string {
			info, lErr := os.Lstat(p)
			if lErr != nil {
				if os.IsNotExist(lErr) {
					return "absent"
				}
				return fmt.Sprintf("unreadable (%s)", core.FormatSafeError(lErr))
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return "REFUSED (symlink)"
			}
			if !info.Mode().IsRegular() {
				return fmt.Sprintf("REFUSED (non-regular %s)", info.Mode().Type().String())
			}
			return fmt.Sprintf("present (%d bytes, mode %04o)", info.Size(), info.Mode().Perm())
		}
		fmt.Fprintf(stdout, "Audit sink:    %s\n", core.SanitizeText(resolved))
		fmt.Fprintf(stdout, "Active log:    %s\n", describeAuditFile(resolved))
		fmt.Fprintf(stdout, "Backup (.1):   %s\n", describeAuditFile(resolved+".1"))
		if err != nil {
			fmt.Fprintf(stderr, "Chain status:  FAILED (%s)\n", core.FormatSafeError(err))
			return 1
		}
		if res.FilesChecked == 0 || res.EventsVerified == 0 {
			fmt.Fprintf(stdout, "Chain status:  OK (no records yet)\n")
			return 0
		}
		fmt.Fprintf(stdout, "Chain status:  OK (%d event(s) across %d file(s), seq %d..%d, orphan_intents=%d; MCP client_label entries are self-asserted, not authenticated)\n",
			res.EventsVerified, res.FilesChecked, res.FirstSeq, res.LastSeq, res.OrphanIntents)
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "%s audit verify FAILED: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	if res.FilesChecked == 0 || res.EventsVerified == 0 {
		fmt.Fprintf(stdout, "OK: no security audit records present yet (%s).\n", core.SanitizeText(resolved))
		return 0
	}
	scopeNote := "unbroken SHA-256 chain from genesis"
	if res.TruncatedHistory {
		scopeNote = fmt.Sprintf("unbroken SHA-256 chain from rotation tombstone seq %d (older archive already rotated out)", res.FirstSeq)
	}
	orphanNote := ""
	if res.OrphanIntents > 0 {
		orphanNote = fmt.Sprintf("; WARNING: %d orphan intent record(s) without completion (possible interrupted action)", res.OrphanIntents)
	}
	fmt.Fprintf(stdout, "OK: verified %d event(s) across %d file(s) (seq %d..%d, %s%s; local tamper-evidence only, verifies consistency not completeness; MCP client_label entries are self-asserted, not authenticated).\n",
		res.EventsVerified, res.FilesChecked, res.FirstSeq, res.LastSeq, scopeNote, orphanNote)
	return 0
}

func requireInteractiveConfirm(prog, action, propPath, propID, prompt string, opts IOOptions) bool {
	_ = propPath
	if !opts.IsTTY() {
		emitCLITTYDenied(prog, propID, "non_tty", opts.Stderr)
		fmt.Fprintf(opts.Stderr, "%s %s error: interactive terminal (TTY) required for confirmation (non-interactive stdin refused; run in a terminal or use the TUI)\n", prog, action)
		return false
	}
	fmt.Fprint(opts.Stderr, prompt)
	r := bufio.NewReader(io.LimitReader(opts.Stdin, 4096))
	line, err := r.ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		emitCLITTYDenied(prog, propID, "operator_declined", opts.Stderr)
		fmt.Fprintf(opts.Stderr, "%s %s aborted: confirmation not given\n", prog, action)
		return false
	}
	if strings.ToLower(strings.TrimSpace(line)) != "yes" {
		emitCLITTYDenied(prog, propID, "operator_declined", opts.Stderr)
		fmt.Fprintf(opts.Stderr, "%s %s aborted: type 'yes' to confirm\n", prog, action)
		return false
	}
	return true
}

func proposalDestinationDisplay(prop core.Proposal, prev *core.ProposalPreview, k8sOutFlag string) string {
	if prev != nil && strings.TrimSpace(prev.ArtifactTitle) != "" {
		return core.SanitizeText(prev.ArtifactTitle)
	}
	switch prop.Target {
	case core.ExportTargetSystemd:
		if prop.Export != nil && len(prop.Export.WrittenPaths) > 0 {
			return strings.Join(sanitizeList(prop.Export.WrittenPaths), ", ")
		}
		return fmt.Sprintf("~/.config/systemd/user/crolendar-%s.{service,timer}", core.SanitizeText(prop.ID))
	case core.ExportTargetCrontab:
		return fmt.Sprintf("user crontab managed block (crolendar:%s)", core.SanitizeText(prop.ID))
	case core.ExportTargetK8sYAML:
		dest := strings.TrimSpace(prop.K8sOutputPath)
		if dest == "" {
			dest = strings.TrimSpace(k8sOutFlag)
		}
		if dest == "" && prop.Export != nil && len(prop.Export.WrittenPaths) > 0 {
			dest = prop.Export.WrittenPaths[0]
		}
		if dest == "" {
			return "<unset>"
		}
		return "Kubernetes CronJob YAML -> " + core.SanitizeText(dest)
	default:
		return core.SanitizeText(string(prop.Target))
	}
}

func formatApproveConfirmPrompt(prop core.Proposal, prev *core.ProposalPreview, prevErr error, hashClean, k8sOutFlag string, forceDrift bool) string {
	schedule := core.HumanScheduleSummary(prop.Job)
	if prev != nil && strings.TrimSpace(prev.HumanSchedule) != "" {
		schedule = prev.HumanSchedule
	}
	forceDriftText := "no (refuse if artifact drifted)"
	if forceDrift {
		forceDriftText = "YES (will overwrite drifted artifact)"
	}
	var b strings.Builder
	b.WriteString("Review and confirm approve + export:\n")
	fmt.Fprintf(&b, "  ID:          %s\n", core.SanitizeText(prop.ID))
	fmt.Fprintf(&b, "  Title:       %s\n", core.SanitizeText(prop.Job.Title))
	fmt.Fprintf(&b, "  Proposer:    %s\n", core.FormatProposerDisplay(prop.Proposer))
	fmt.Fprintf(&b, "  Target:      %s\n", core.SanitizeText(string(prop.Target)))
	fmt.Fprintf(&b, "  Destination: %s\n", proposalDestinationDisplay(prop, prev, k8sOutFlag))
	if prop.Target == core.ExportTargetK8sYAML {
		fmt.Fprintf(&b, "  K8s NS:       %s\n", core.FormatK8sNamespaceDisplay(prop.K8sNamespace))
		fmt.Fprintf(&b, "  K8s Image:    %s\n", core.FormatK8sImageDisplay(prop.K8sImage))
		fmt.Fprintf(&b, "  K8s Defaults: %s\n", core.K8sManifestDefaultsSummary())
	}
	fmt.Fprintf(&b, "  Command:     %s\n", core.SanitizeText(prop.Command))
	fmt.Fprintf(&b, "  Schedule:    %s\n", core.SanitizeText(schedule))
	fmt.Fprintf(&b, "  Hash:        %s\n", core.SanitizeText(hashClean))
	fmt.Fprintf(&b, "  Force-drift: %s\n", forceDriftText)
	if prevErr != nil {
		fmt.Fprintf(&b, "  Preview:     unavailable (%s)\n", core.FormatSafeError(prevErr))
	} else if prev != nil && prev.Drift != core.DriftNone && prev.Drift != core.DriftClean {
		fmt.Fprintf(&b, "  Drift state: %s (%s)\n", core.SanitizeText(string(prev.Drift)), core.SanitizeText(prev.DriftDetail))
	}
	b.WriteString("Type 'yes' to approve and export: ")
	return b.String()
}

func formatRemoveExportConfirmPrompt(prop core.Proposal, drift core.DriftState, driftDetail string, forceDrift bool) string {
	forceDriftText := "no (refuse if artifact drifted)"
	if forceDrift {
		forceDriftText = "YES (will remove drifted artifact)"
	}
	driftText := string(drift)
	if driftText == "" {
		driftText = "none"
	}
	if strings.TrimSpace(driftDetail) != "" {
		driftText = fmt.Sprintf("%s (%s)", driftText, core.SanitizeText(driftDetail))
	}
	var b strings.Builder
	b.WriteString("Review and confirm remove-export:\n")
	fmt.Fprintf(&b, "  ID:          %s\n", core.SanitizeText(prop.ID))
	fmt.Fprintf(&b, "  Title:       %s\n", core.SanitizeText(prop.Job.Title))
	fmt.Fprintf(&b, "  Proposer:    %s\n", core.FormatProposerDisplay(prop.Proposer))
	fmt.Fprintf(&b, "  Target:      %s\n", core.SanitizeText(string(prop.Target)))
	fmt.Fprintf(&b, "  Destination: %s\n", proposalDestinationDisplay(prop, nil, ""))
	if prop.Target == core.ExportTargetK8sYAML {
		fmt.Fprintf(&b, "  K8s NS:       %s\n", core.FormatK8sNamespaceDisplay(prop.K8sNamespace))
		fmt.Fprintf(&b, "  K8s Image:    %s\n", core.FormatK8sImageDisplay(prop.K8sImage))
		fmt.Fprintf(&b, "  K8s Defaults: %s\n", core.K8sManifestDefaultsSummary())
	}
	fmt.Fprintf(&b, "  Command:     %s\n", core.SanitizeText(prop.Command))
	fmt.Fprintf(&b, "  Schedule:    %s\n", core.SanitizeText(core.HumanScheduleSummary(prop.Job)))
	fmt.Fprintf(&b, "  Hash:        %s\n", core.SanitizeText(prop.ContentHash))
	fmt.Fprintf(&b, "  Drift state: %s\n", core.SanitizeText(driftText))
	fmt.Fprintf(&b, "  Force-drift: %s\n", forceDriftText)
	b.WriteString("Type 'yes' to remove exported artifact(s): ")
	return b.String()
}

func formatSetK8sOutputConfirmPrompt(prop core.Proposal, newOutPath string) string {
	curOut := strings.TrimSpace(prop.K8sOutputPath)
	if curOut == "" {
		curOut = "<unset>"
	}
	var b strings.Builder
	b.WriteString("Review and confirm set-k8s-output:\n")
	fmt.Fprintf(&b, "  ID:          %s\n", core.SanitizeText(prop.ID))
	fmt.Fprintf(&b, "  Title:       %s\n", core.SanitizeText(prop.Job.Title))
	fmt.Fprintf(&b, "  Proposer:    %s\n", core.FormatProposerDisplay(prop.Proposer))
	fmt.Fprintf(&b, "  Target:      %s\n", core.SanitizeText(string(prop.Target)))
	fmt.Fprintf(&b, "  K8s NS:       %s\n", core.FormatK8sNamespaceDisplay(prop.K8sNamespace))
	fmt.Fprintf(&b, "  K8s Image:    %s\n", core.FormatK8sImageDisplay(prop.K8sImage))
	fmt.Fprintf(&b, "  K8s Defaults: %s\n", core.K8sManifestDefaultsSummary())
	fmt.Fprintf(&b, "  Command:     %s\n", core.SanitizeText(prop.Command))
	fmt.Fprintf(&b, "  Schedule:    %s\n", core.SanitizeText(core.HumanScheduleSummary(prop.Job)))
	fmt.Fprintf(&b, "  Current Out: %s\n", core.SanitizeText(curOut))
	fmt.Fprintf(&b, "  New Out:     %s\n", core.SanitizeText(newOutPath))
	b.WriteString("Type 'yes' to bind k8s_output_path: ")
	return b.String()
}

func sanitizeMultilineDisplay(s string) string {
	if s == "" {
		return ""
	}
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		clean := core.StripUnsafeInput(strings.TrimRight(line, "\r"))
		clean = strings.ReplaceAll(clean, "\u200C", "")
		clean = strings.ReplaceAll(clean, "\u200D", "")
		lines[i] = clean
	}
	return strings.Join(lines, "\n")
}

func sanitizeList(items []string) []string {
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = core.SanitizeText(item)
	}
	return out
}

func runProposalsList(ctx context.Context, prog string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("proposals", flag.ContinueOnError)
	fs.SetOutput(stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(stderr, "%s proposals error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	ps, warns, err := store.ListContext(ctx)
	surfaceStoreAuditWarning(store, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "%s proposals error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	for _, w := range warns {
		fmt.Fprintf(stderr, "warning: %s\n", core.SanitizeText(w))
	}
	if len(ps) == 0 {
		fmt.Fprintln(stdout, "No proposals.")
		return 0
	}
	checker := core.NewDriftChecker(core.ExportOptions{})
	for _, p := range ps {
		drift, _ := checker.Check(ctx, p)
		status := core.SanitizeText(core.UIStatusLabel(p.State, drift))
		hashShort := core.SanitizeText(p.ContentHash)
		if len(hashShort) > 12 {
			hashShort = hashShort[:12]
		}
		fmt.Fprintf(stdout, "%s\t[%s]\t%s\t%s\t%s\t%s\n",
			core.SanitizeText(p.ID),
			status,
			core.SanitizeText(string(p.Target)),
			core.FormatProposerDisplay(p.Proposer),
			hashShort,
			core.SanitizeText(p.Job.Title),
		)
	}
	return 0
}

func runProposeCLI(ctx context.Context, prog string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("propose", flag.ContinueOnError)
	fs.SetOutput(stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	title := fs.String("title", "", "Job title")
	command := fs.String("command", "", "Shell command line (/bin/sh -c)")
	schedule := fs.String("schedule", "", "Cron or OnCalendar schedule expression")
	schedKind := fs.String("schedule-kind", "cron", "Schedule kind: cron or calendar")
	tz := fs.String("timezone", "", "Optional IANA timezone")
	target := fs.String("target", "", "Export target: systemd, crontab, or k8s_yaml")
	k8sNS := fs.String("k8s-namespace", "", "Optional Kubernetes namespace (k8s_yaml only)")
	k8sImage := fs.String("k8s-image", "", "Optional Kubernetes container image (k8s_yaml only)")
	k8sOut := fs.String("k8s-output", "", "Optional Kubernetes YAML output file path")
	reason := fs.String("reason", "", "Optional reason")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(stderr, "%s propose error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	kind := core.ScheduleCron
	switch strings.ToLower(strings.TrimSpace(*schedKind)) {
	case "", "cron":
		kind = core.ScheduleCron
	case "calendar":
		kind = core.ScheduleCalendar
	default:
		fmt.Fprintf(stderr, "%s propose error: unsupported --schedule-kind %q\n", prog, core.SanitizeText(*schedKind))
		return 2
	}
	prop, err := store.ProposeContext(ctx, core.ProposeInput{
		Title:         *title,
		Command:       *command,
		ScheduleKind:  kind,
		ScheduleExpr:  *schedule,
		TimeZone:      *tz,
		Target:        core.ExportTargetKind(strings.TrimSpace(*target)),
		K8sNamespace:  *k8sNS,
		K8sImage:      *k8sImage,
		K8sOutputPath: *k8sOut,
		Proposer:      "user",
		Channel:       auditChannelForProg(prog),
		Reason:        *reason,
	})
	surfaceStoreAuditWarning(store, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "%s propose error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	fmt.Fprintf(stdout, "Created pending proposal %s (status: %s, hash: %s)\n",
		core.SanitizeText(prop.ID), core.SanitizeText(core.UIStatusLabel(prop.State, core.DriftNone)), core.SanitizeText(prop.ContentHash))
	fmt.Fprintf(stdout, "Review with: %s show-proposal %s\n", prog, core.SanitizeText(prop.ID))
	return 0
}

func runShowProposalCLI(ctx context.Context, prog string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("show-proposal", flag.ContinueOnError)
	fs.SetOutput(stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	cfgPath := fs.String("config", "", "Path to config.json (used with --json for central approval metadata)")
	k8sOut := fs.String("k8s-output", "", "Optional Kubernetes YAML output path preview")
	jsonOut := fs.Bool("json", false, "Emit bounded JSON proposal preview for on-demand workstation signing review")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "usage: %s show-proposal [--proposals path] [--json] <proposal-id>\n", prog)
		return 2
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(stderr, "%s show-proposal error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	prop, err := store.GetContext(ctx, fs.Arg(0))
	surfaceStoreAuditWarning(store, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "%s show-proposal error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	prev, err := core.RenderProposalPreviewContext(ctx, prop, core.ExportOptions{K8sOutputPath: *k8sOut}, time.Now())
	if err != nil {
		fmt.Fprintf(stderr, "%s show-proposal error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	if *jsonOut {
		var cfgData core.ConfigData
		resolvedCfg, rErr := core.ResolveConfigPath(*cfgPath)
		if rErr != nil {
			if strings.TrimSpace(*cfgPath) != "" {
				fmt.Fprintf(stderr, "%s show-proposal error: %s\n", prog, core.FormatSafeError(rErr))
				return 1
			}
		} else {
			loaded, _, lErr := core.LoadConfigFull(resolvedCfg)
			if lErr != nil {
				if strings.TrimSpace(*cfgPath) != "" {
					fmt.Fprintf(stderr, "%s show-proposal error: cannot load config (%s)\n", prog, core.FormatSafeError(lErr))
					return 1
				}
			} else {
				cfgData = loaded
			}
		}
		raw, jErr := formatShowProposalJSON(prop, prev, cfgData)
		if jErr != nil {
			fmt.Fprintf(stderr, "%s show-proposal error: %s\n", prog, core.FormatSafeError(jErr))
			return 1
		}
		fmt.Fprintln(stdout, string(raw))
		return 0
	}
	fmt.Fprintf(stdout, "ID:       %s\n", core.SanitizeText(prop.ID))
	fmt.Fprintf(stdout, "Status:   %s\n", core.SanitizeText(core.UIStatusLabel(prop.State, prev.Drift)))
	fmt.Fprintf(stdout, "Target:   %s\n", core.SanitizeText(string(prop.Target)))
	if prop.Target == core.ExportTargetK8sYAML {
		outDisp := core.SanitizeText(prop.K8sOutputPath)
		if outDisp == "" {
			outDisp = fmt.Sprintf("<unset -- run `%s set-k8s-output <id> <path>` before approving>", prog)
		}
		fmt.Fprintf(stdout, "K8sOut:   %s\n", outDisp)
		fmt.Fprintf(stdout, "K8sNS:    %s\n", core.FormatK8sNamespaceDisplay(prop.K8sNamespace))
		fmt.Fprintf(stdout, "K8sImage: %s\n", core.FormatK8sImageDisplay(prop.K8sImage))
		fmt.Fprintf(stdout, "Defaults: %s\n", core.K8sManifestDefaultsSummary())
	}
	fmt.Fprintf(stdout, "Proposer: %s\n", core.FormatProposerDisplay(prop.Proposer))
	if prop.Reason != "" {
		fmt.Fprintf(stdout, "Reason:   %s\n", core.SanitizeText(prop.Reason))
	}
	fmt.Fprintf(stdout, "Hash:     %s\n", core.SanitizeText(prop.ContentHash))
	fmt.Fprintf(stdout, "Title:    %s\n", core.SanitizeText(prop.Job.Title))
	fmt.Fprintf(stdout, "Command:  %s\n", core.SanitizeText(prop.Command))
	fmt.Fprintf(stdout, "Schedule: %s\n", core.SanitizeText(prev.HumanSchedule))
	if prev.FirstInPast {
		fmt.Fprintln(stdout, "Warning:  first occurrence is already in the past")
	}
	if len(prev.NextRuns) > 0 {
		fmt.Fprintln(stdout, "Next 3 runs:")
		for _, r := range prev.NextRuns {
			fmt.Fprintf(stdout, "  - %s\n", r.Local().Format(time.RFC3339))
		}
	}
	fmt.Fprintln(stdout, "Note:     First run is the next scheduled occurrence (never run on enable).")
	switch prev.Drift {
	case core.DriftDrifted:
		fmt.Fprintf(stdout, "DRIFTED:  %s\n", core.SanitizeText(prev.DriftDetail))
	case core.DriftMissing:
		fmt.Fprintf(stdout, "MISSING:  %s\n", core.SanitizeText(prev.DriftDetail))
	case core.DriftUnknown:
		fmt.Fprintf(stdout, "UNKNOWN:  %s\n", core.SanitizeText(prev.DriftDetail))
	}
	fmt.Fprintf(stdout, "\nExact Artifact (%s):\n%s\n", core.SanitizeText(prev.ArtifactTitle), sanitizeMultilineDisplay(prev.ArtifactText))
	return 0
}

func runSetK8sOutputCLI(ctx context.Context, prog string, args []string, opts IOOptions) int {
	fs := flag.NewFlagSet("set-k8s-output", flag.ContinueOnError)
	fs.SetOutput(opts.Stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintf(opts.Stderr, "usage: %s set-k8s-output [--proposals path] <proposal-id> <output-file-path>\n", prog)
		return 2
	}
	propID := fs.Arg(0)
	outPath := fs.Arg(1)
	if !opts.IsTTY() {
		emitCLITTYDenied(prog, propID, "non_tty", opts.Stderr)
		fmt.Fprintf(opts.Stderr, "%s set-k8s-output error: interactive terminal (TTY) required for confirmation (non-interactive stdin refused; run in a terminal or use the TUI)\n", prog)
		return 1
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "%s set-k8s-output error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	approver, err := core.NewHumanApprover(approverClientKindForProg(prog))
	if err != nil {
		fmt.Fprintf(opts.Stderr, "%s set-k8s-output error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	propToUpdate, err := store.GetContext(ctx, propID)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "%s set-k8s-output error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	prompt := formatSetK8sOutputConfirmPrompt(propToUpdate, outPath)
	if !requireInteractiveConfirm(prog, "set-k8s-output", *propPath, propID, prompt, opts) {
		return 1
	}
	prop, err := store.SetK8sOutputPathContext(ctx, approver, propID, outPath)
	surfaceStoreAuditWarning(store, opts.Stderr)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "%s set-k8s-output error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	fmt.Fprintf(opts.Stdout, "Set k8s_output_path for %s -> %s (updated hash: %s)\n",
		core.SanitizeText(prop.ID), core.SanitizeText(prop.K8sOutputPath), core.SanitizeText(prop.ContentHash))
	fmt.Fprintf(opts.Stdout, "Review with: %s show-proposal %s\n", prog, core.SanitizeText(prop.ID))
	return 0
}

func runApproveCLI(ctx context.Context, prog string, args []string, opts IOOptions) int {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(opts.Stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	expectedHash := fs.String("hash", "", "Required SHA-256 content hash shown by show-proposal (EB-2)")
	k8sOut := fs.String("k8s-output", "", "Confirmed output file path for k8s_yaml target")
	forceDrift := fs.Bool("force-drift", false, "Explicit confirmation to overwrite a drifted artifact (EB-9)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(opts.Stderr, "usage: %s approve --hash <content-hash> [--k8s-output path] [--force-drift] <proposal-id>\n", prog)
		return 2
	}
	hashClean := strings.TrimSpace(*expectedHash)
	if hashClean == "" {
		fmt.Fprintf(opts.Stderr, "%s approve error: --hash is required to bind approval to the reviewed content (run `%s show-proposal <id>` first; EB-2)\n", prog, prog)
		return 2
	}
	propID := fs.Arg(0)
	if !opts.IsTTY() {
		emitCLITTYDenied(prog, propID, "non_tty", opts.Stderr)
		fmt.Fprintf(opts.Stderr, "%s approve error: interactive terminal (TTY) required for confirmation (non-interactive stdin refused; run in a terminal or use the TUI)\n", prog)
		return 1
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "%s approve error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	approver, err := core.NewHumanApprover(approverClientKindForProg(prog))
	if err != nil {
		fmt.Fprintf(opts.Stderr, "%s approve error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	exportOpts := core.ExportOptions{
		K8sOutputPath: *k8sOut,
		ForceDrift:    *forceDrift,
	}
	// T-03: Load and render the exact proposal summary into the interactive
	// confirmation prompt itself so approval is never blind (command, target,
	// destination, schedule, hash, and force-drift state).
	propToConfirm, err := store.GetContext(ctx, propID)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "%s approve error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	prev, prevErr := core.RenderProposalPreviewContext(ctx, propToConfirm, exportOpts, time.Now())
	if prevErr != nil {
		fmt.Fprintf(opts.Stderr, "%s approve error: cannot render proposal preview (%s); refusing to proceed without a complete preview\n", prog, core.FormatSafeError(prevErr))
		return 1
	}
	prompt := formatApproveConfirmPrompt(propToConfirm, &prev, nil, hashClean, *k8sOut, *forceDrift)
	if !requireInteractiveConfirm(prog, "approve", *propPath, propID, prompt, opts) {
		return 1
	}
	prop, err := store.ApproveAndExport(ctx, approver, propID, hashClean, exportOpts)
	surfaceStoreAuditWarning(store, opts.Stderr)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "%s approve/export failed: %s\n", prog, core.FormatSafeError(err))
		if prop.Export != nil && prop.Export.FailedStep != "" {
			fmt.Fprintf(opts.Stderr, "failed step: %s\n", core.SanitizeText(prop.Export.FailedStep))
			if len(prop.Export.WrittenPaths) > 0 {
				fmt.Fprintf(opts.Stderr, "written artifacts: %s\n", strings.Join(sanitizeList(prop.Export.WrittenPaths), ", "))
			}
		}
		return 1
	}
	fmt.Fprintf(opts.Stdout, "Exported %s (status: %s, target: %s, artifacts: %s)\n",
		core.SanitizeText(prop.ID),
		core.SanitizeText(core.UIStatusLabel(prop.State, core.DriftClean)),
		core.SanitizeText(string(prop.Target)),
		strings.Join(sanitizeList(prop.Export.ArtifactIDs), ", "),
	)
	return 0
}

func runRejectCLI(ctx context.Context, prog string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reject", flag.ContinueOnError)
	fs.SetOutput(stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	reason := fs.String("reason", "", "Rejection reason")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "usage: %s reject [--reason text] <proposal-id>\n", prog)
		return 2
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(stderr, "%s reject error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	approver, err := core.NewHumanApprover(approverClientKindForProg(prog))
	if err != nil {
		fmt.Fprintf(stderr, "%s reject error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	prop, err := store.RejectContext(ctx, approver, fs.Arg(0), *reason)
	surfaceStoreAuditWarning(store, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "%s reject error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	fmt.Fprintf(stdout, "Rejected %s (status: %s)\n", core.SanitizeText(prop.ID), core.SanitizeText(core.UIStatusLabel(prop.State, core.DriftNone)))
	return 0
}

func runWithdrawCLI(ctx context.Context, prog string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("withdraw", flag.ContinueOnError)
	fs.SetOutput(stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "usage: %s withdraw <proposal-id>\n", prog)
		return 2
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(stderr, "%s withdraw error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	approver, err := core.NewHumanApprover(approverClientKindForProg(prog))
	if err != nil {
		fmt.Fprintf(stderr, "%s withdraw error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	prop, err := store.WithdrawContext(ctx, approver, fs.Arg(0))
	surfaceStoreAuditWarning(store, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "%s withdraw error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	fmt.Fprintf(stdout, "Withdrew %s (status: %s)\n", core.SanitizeText(prop.ID), core.SanitizeText(core.UIStatusLabel(prop.State, core.DriftNone)))
	return 0
}

func runRemoveExportCLI(ctx context.Context, prog string, args []string, opts IOOptions) int {
	fs := flag.NewFlagSet("remove-export", flag.ContinueOnError)
	fs.SetOutput(opts.Stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	forceDrift := fs.Bool("force-drift", false, "Explicit confirmation to remove a drifted artifact (EB-9)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(opts.Stderr, "usage: %s remove-export [--force-drift] <proposal-id>\n", prog)
		return 2
	}
	propID := fs.Arg(0)
	if !opts.IsTTY() {
		emitCLITTYDenied(prog, propID, "non_tty", opts.Stderr)
		fmt.Fprintf(opts.Stderr, "%s remove-export error: interactive terminal (TTY) required for confirmation (non-interactive stdin refused; run in a terminal or use the TUI)\n", prog)
		return 1
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "%s remove-export error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	approver, err := core.NewHumanApprover(approverClientKindForProg(prog))
	if err != nil {
		fmt.Fprintf(opts.Stderr, "%s remove-export error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	propToRemove, err := store.GetContext(ctx, propID)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "%s remove-export error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	driftState, driftDetail := core.CheckDrift(ctx, propToRemove, core.ExportOptions{})
	prompt := formatRemoveExportConfirmPrompt(propToRemove, driftState, driftDetail, *forceDrift)
	if !requireInteractiveConfirm(prog, "remove-export", *propPath, propID, prompt, opts) {
		return 1
	}
	_, summary, err := store.RemoveExport(ctx, approver, propID, core.ExportOptions{ForceDrift: *forceDrift})
	surfaceStoreAuditWarning(store, opts.Stderr)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "%s remove-export error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	fmt.Fprintln(opts.Stdout, core.SanitizeText(summary))
	return 0
}
