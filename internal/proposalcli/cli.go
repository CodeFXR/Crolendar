package proposalcli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"
)

// RunSubcommand dispatches an Export Bridge CLI subcommand using the shared
// internal/core proposal store and native exporters (P-3). prog is the binary
// name ("crolendar" or "crolendar-inbox") used in usage and error messages.
func RunSubcommand(prog, sub string, args []string) int {
	ctx, stop := core.NotifyShutdownContext(context.Background())
	defer stop()
	return RunSubcommandIO(ctx, prog, sub, args, os.Stdout, os.Stderr)
}

// RunSubcommandIO is the io.Writer-injectable entrypoint for testing and CLI dispatch.
func RunSubcommandIO(ctx context.Context, prog, sub string, args []string, stdout, stderr io.Writer) int {
	if prog == "" {
		prog = "crolendar"
	}
	if ctx == nil {
		ctx = context.Background()
	}

	switch sub {
	case "proposals":
		return runProposalsList(ctx, prog, args, stdout, stderr)
	case "propose":
		return runProposeCLI(prog, args, stdout, stderr)
	case "show-proposal":
		return runShowProposalCLI(prog, args, stdout, stderr)
	case "set-k8s-output":
		return runSetK8sOutputCLI(prog, args, stdout, stderr)
	case "approve":
		return runApproveCLI(ctx, prog, args, stdout, stderr)
	case "reject":
		return runRejectCLI(prog, args, stdout, stderr)
	case "withdraw":
		return runWithdrawCLI(prog, args, stdout, stderr)
	case "remove-export":
		return runRemoveExportCLI(ctx, prog, args, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "%s error: unknown subcommand %q\n", prog, core.SanitizeText(sub))
		return 2
	}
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
		fmt.Fprintf(stderr, "%s proposals error: %v\n", prog, err)
		return 1
	}
	ps, warns, err := store.List()
	if err != nil {
		fmt.Fprintf(stderr, "%s proposals error: %v\n", prog, err)
		return 1
	}
	for _, w := range warns {
		fmt.Fprintf(stderr, "warning: %s\n", w)
	}
	if len(ps) == 0 {
		fmt.Fprintln(stdout, "No proposals.")
		return 0
	}
	for _, p := range ps {
		drift, _ := core.CheckDrift(ctx, p, core.ExportOptions{})
		status := core.UIStatusLabel(p.State, drift)
		hashShort := p.ContentHash
		if len(hashShort) > 12 {
			hashShort = hashShort[:12]
		}
		fmt.Fprintf(stdout, "%s\t[%s]\t%s\t%s\t%s\t%s\n", p.ID, status, p.Target, p.Proposer, hashShort, core.SanitizeText(p.Job.Title))
	}
	return 0
}

func runProposeCLI(prog string, args []string, stdout, stderr io.Writer) int {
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
		fmt.Fprintf(stderr, "%s propose error: %v\n", prog, err)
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
	prop, err := store.Propose(core.ProposeInput{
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
		Reason:        *reason,
	})
	if err != nil {
		fmt.Fprintf(stderr, "%s propose error: %v\n", prog, err)
		return 1
	}
	fmt.Fprintf(stdout, "Created pending proposal %s (status: %s, hash: %s)\n", prop.ID, core.UIStatusLabel(prop.State, core.DriftNone), prop.ContentHash)
	fmt.Fprintf(stdout, "Review with: %s show-proposal %s\n", prog, prop.ID)
	return 0
}

func runShowProposalCLI(prog string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("show-proposal", flag.ContinueOnError)
	fs.SetOutput(stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	k8sOut := fs.String("k8s-output", "", "Optional Kubernetes YAML output path preview")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "usage: %s show-proposal [--proposals path] <proposal-id>\n", prog)
		return 2
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(stderr, "%s show-proposal error: %v\n", prog, err)
		return 1
	}
	prop, err := store.Get(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "%s show-proposal error: %v\n", prog, err)
		return 1
	}
	prev, err := core.RenderProposalPreview(prop, core.ExportOptions{K8sOutputPath: *k8sOut}, time.Now())
	if err != nil {
		fmt.Fprintf(stderr, "%s show-proposal error: %v\n", prog, err)
		return 1
	}
	fmt.Fprintf(stdout, "ID:       %s\n", prop.ID)
	fmt.Fprintf(stdout, "Status:   %s\n", core.UIStatusLabel(prop.State, prev.Drift))
	fmt.Fprintf(stdout, "Target:   %s\n", prop.Target)
	if prop.Target == core.ExportTargetK8sYAML {
		outDisp := prop.K8sOutputPath
		if outDisp == "" {
			outDisp = fmt.Sprintf("<unset — run `%s set-k8s-output <id> <path>` before approving>", prog)
		}
		fmt.Fprintf(stdout, "K8sOut:   %s\n", outDisp)
	}
	fmt.Fprintf(stdout, "Proposer: %s\n", prop.Proposer)
	if prop.Reason != "" {
		fmt.Fprintf(stdout, "Reason:   %s\n", core.SanitizeText(prop.Reason))
	}
	fmt.Fprintf(stdout, "Hash:     %s\n", prop.ContentHash)
	fmt.Fprintf(stdout, "Title:    %s\n", core.SanitizeText(prop.Job.Title))
	fmt.Fprintf(stdout, "Command:  %s\n", core.SanitizeText(prop.Command))
	fmt.Fprintf(stdout, "Schedule: %s\n", prev.HumanSchedule)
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
		fmt.Fprintf(stdout, "DRIFTED:  %s\n", prev.DriftDetail)
	case core.DriftMissing:
		fmt.Fprintf(stdout, "MISSING:  %s\n", prev.DriftDetail)
	}
	fmt.Fprintf(stdout, "\nExact Artifact (%s):\n%s\n", prev.ArtifactTitle, prev.ArtifactText)
	return 0
}

func runSetK8sOutputCLI(prog string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("set-k8s-output", flag.ContinueOnError)
	fs.SetOutput(stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintf(stderr, "usage: %s set-k8s-output [--proposals path] <proposal-id> <output-file-path>\n", prog)
		return 2
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(stderr, "%s set-k8s-output error: %v\n", prog, err)
		return 1
	}
	approver, err := core.NewHumanApprover("cli")
	if err != nil {
		fmt.Fprintf(stderr, "%s set-k8s-output error: %v\n", prog, err)
		return 1
	}
	prop, err := store.SetK8sOutputPath(approver, fs.Arg(0), fs.Arg(1))
	if err != nil {
		fmt.Fprintf(stderr, "%s set-k8s-output error: %v\n", prog, err)
		return 1
	}
	fmt.Fprintf(stdout, "Set k8s_output_path for %s -> %s (updated hash: %s)\n", prop.ID, prop.K8sOutputPath, prop.ContentHash)
	fmt.Fprintf(stdout, "Review with: %s show-proposal %s\n", prog, prop.ID)
	return 0
}

func runApproveCLI(ctx context.Context, prog string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(stderr)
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
		fmt.Fprintf(stderr, "usage: %s approve --hash <content-hash> [--k8s-output path] [--force-drift] <proposal-id>\n", prog)
		return 2
	}
	if strings.TrimSpace(*expectedHash) == "" {
		fmt.Fprintf(stderr, "%s approve error: --hash is required to bind approval to the reviewed content (run `%s show-proposal <id>` first; EB-2)\n", prog, prog)
		return 2
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(stderr, "%s approve error: %v\n", prog, err)
		return 1
	}
	approver, err := core.NewHumanApprover("cli")
	if err != nil {
		fmt.Fprintf(stderr, "%s approve error: %v\n", prog, err)
		return 1
	}
	opts := core.ExportOptions{
		K8sOutputPath: *k8sOut,
		ForceDrift:    *forceDrift,
	}
	prop, err := store.ApproveAndExport(ctx, approver, fs.Arg(0), strings.TrimSpace(*expectedHash), opts)
	if err != nil {
		fmt.Fprintf(stderr, "%s approve/export failed: %v\n", prog, err)
		if prop.Export != nil && prop.Export.FailedStep != "" {
			fmt.Fprintf(stderr, "failed step: %s\n", prop.Export.FailedStep)
			if len(prop.Export.WrittenPaths) > 0 {
				fmt.Fprintf(stderr, "written artifacts: %s\n", strings.Join(prop.Export.WrittenPaths, ", "))
			}
		}
		return 1
	}
	fmt.Fprintf(stdout, "Exported %s (status: %s, target: %s, artifacts: %s)\n",
		prop.ID, core.UIStatusLabel(prop.State, core.DriftClean), prop.Target, strings.Join(prop.Export.ArtifactIDs, ", "))
	return 0
}

func runRejectCLI(prog string, args []string, stdout, stderr io.Writer) int {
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
		fmt.Fprintf(stderr, "%s reject error: %v\n", prog, err)
		return 1
	}
	approver, err := core.NewHumanApprover("cli")
	if err != nil {
		fmt.Fprintf(stderr, "%s reject error: %v\n", prog, err)
		return 1
	}
	prop, err := store.Reject(approver, fs.Arg(0), *reason)
	if err != nil {
		fmt.Fprintf(stderr, "%s reject error: %v\n", prog, err)
		return 1
	}
	fmt.Fprintf(stdout, "Rejected %s (status: %s)\n", prop.ID, core.UIStatusLabel(prop.State, core.DriftNone))
	return 0
}

func runWithdrawCLI(prog string, args []string, stdout, stderr io.Writer) int {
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
		fmt.Fprintf(stderr, "%s withdraw error: %v\n", prog, err)
		return 1
	}
	approver, err := core.NewHumanApprover("cli")
	if err != nil {
		fmt.Fprintf(stderr, "%s withdraw error: %v\n", prog, err)
		return 1
	}
	prop, err := store.Withdraw(approver, fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "%s withdraw error: %v\n", prog, err)
		return 1
	}
	fmt.Fprintf(stdout, "Withdrew %s (status: %s)\n", prop.ID, core.UIStatusLabel(prop.State, core.DriftNone))
	return 0
}

func runRemoveExportCLI(ctx context.Context, prog string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("remove-export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	forceDrift := fs.Bool("force-drift", false, "Explicit confirmation to remove a drifted artifact (EB-9)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "usage: %s remove-export [--force-drift] <proposal-id>\n", prog)
		return 2
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(stderr, "%s remove-export error: %v\n", prog, err)
		return 1
	}
	approver, err := core.NewHumanApprover("cli")
	if err != nil {
		fmt.Fprintf(stderr, "%s remove-export error: %v\n", prog, err)
		return 1
	}
	_, summary, err := store.RemoveExport(ctx, approver, fs.Arg(0), core.ExportOptions{ForceDrift: *forceDrift})
	if err != nil {
		fmt.Fprintf(stderr, "%s remove-export error: %v\n", prog, err)
		return 1
	}
	fmt.Fprintln(stdout, summary)
	return 0
}
