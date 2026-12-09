package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"
)

func runProposalSubcommand(sub string, args []string) int {
	ctx, stop := core.NotifyShutdownContext(context.Background())
	defer stop()

	switch sub {
	case "proposals":
		return runProposalsList(ctx, args)
	case "propose":
		return runProposeCLI(args)
	case "show-proposal":
		return runShowProposalCLI(args)
	case "set-k8s-output":
		return runSetK8sOutputCLI(args)
	case "approve":
		return runApproveCLI(ctx, args)
	case "reject":
		return runRejectCLI(args)
	case "withdraw":
		return runWithdrawCLI(args)
	case "remove-export":
		return runRemoveExportCLI(ctx, args)
	default:
		fmt.Fprintf(os.Stderr, "crolendar error: unknown subcommand %q\n", core.SanitizeText(sub))
		return 2
	}
}

func runProposalsList(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("proposals", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar proposals error: %v\n", err)
		return 1
	}
	ps, warns, err := store.List()
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar proposals error: %v\n", err)
		return 1
	}
	for _, w := range warns {
		fmt.Fprintf(os.Stderr, "warning: %s\n", w)
	}
	if len(ps) == 0 {
		fmt.Println("No proposals.")
		return 0
	}
	for _, p := range ps {
		drift, _ := core.CheckDrift(ctx, p, core.ExportOptions{})
		status := core.UIStatusLabel(p.State, drift)
		hashShort := p.ContentHash
		if len(hashShort) > 12 {
			hashShort = hashShort[:12]
		}
		fmt.Printf("%s\t[%s]\t%s\t%s\t%s\t%s\n", p.ID, status, p.Target, p.Proposer, hashShort, core.SanitizeText(p.Job.Title))
	}
	return 0
}

func runProposeCLI(args []string) int {
	fs := flag.NewFlagSet("propose", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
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
		fmt.Fprintf(os.Stderr, "crolendar propose error: %v\n", err)
		return 1
	}
	kind := core.ScheduleCron
	switch strings.ToLower(strings.TrimSpace(*schedKind)) {
	case "", "cron":
		kind = core.ScheduleCron
	case "calendar":
		kind = core.ScheduleCalendar
	default:
		fmt.Fprintf(os.Stderr, "crolendar propose error: unsupported --schedule-kind %q\n", core.SanitizeText(*schedKind))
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
		fmt.Fprintf(os.Stderr, "crolendar propose error: %v\n", err)
		return 1
	}
	fmt.Printf("Created pending proposal %s (status: %s, hash: %s)\n", prop.ID, core.UIStatusLabel(prop.State, core.DriftNone), prop.ContentHash)
	fmt.Printf("Review with: crolendar show-proposal %s\n", prop.ID)
	return 0
}

func runShowProposalCLI(args []string) int {
	fs := flag.NewFlagSet("show-proposal", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	k8sOut := fs.String("k8s-output", "", "Optional Kubernetes YAML output path preview")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: crolendar show-proposal [--proposals path] <proposal-id>")
		return 2
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar show-proposal error: %v\n", err)
		return 1
	}
	prop, err := store.Get(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar show-proposal error: %v\n", err)
		return 1
	}
	prev, err := core.RenderProposalPreview(prop, core.ExportOptions{K8sOutputPath: *k8sOut}, time.Now())
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar show-proposal error: %v\n", err)
		return 1
	}
	fmt.Printf("ID:       %s\n", prop.ID)
	fmt.Printf("Status:   %s\n", core.UIStatusLabel(prop.State, prev.Drift))
	fmt.Printf("Target:   %s\n", prop.Target)
	if prop.Target == core.ExportTargetK8sYAML {
		outDisp := prop.K8sOutputPath
		if outDisp == "" {
			outDisp = "<unset — run `crolendar set-k8s-output <id> <path>` before approving>"
		}
		fmt.Printf("K8sOut:   %s\n", outDisp)
	}
	fmt.Printf("Proposer: %s\n", prop.Proposer)
	if prop.Reason != "" {
		fmt.Printf("Reason:   %s\n", core.SanitizeText(prop.Reason))
	}
	fmt.Printf("Hash:     %s\n", prop.ContentHash)
	fmt.Printf("Title:    %s\n", core.SanitizeText(prop.Job.Title))
	fmt.Printf("Command:  %s\n", core.SanitizeText(prop.Command))
	fmt.Printf("Schedule: %s\n", prev.HumanSchedule)
	if prev.FirstInPast {
		fmt.Println("Warning:  first occurrence is already in the past")
	}
	if len(prev.NextRuns) > 0 {
		fmt.Println("Next 3 runs:")
		for _, r := range prev.NextRuns {
			fmt.Printf("  - %s\n", r.Local().Format(time.RFC3339))
		}
	}
	fmt.Println("Note:     First run is the next scheduled occurrence (never run on enable).")
	switch prev.Drift {
	case core.DriftDrifted:
		fmt.Printf("DRIFTED:  %s\n", prev.DriftDetail)
	case core.DriftMissing:
		fmt.Printf("MISSING:  %s\n", prev.DriftDetail)
	}
	fmt.Printf("\nExact Artifact (%s):\n%s\n", prev.ArtifactTitle, prev.ArtifactText)
	return 0
}

func runSetK8sOutputCLI(args []string) int {
	fs := flag.NewFlagSet("set-k8s-output", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "usage: crolendar set-k8s-output [--proposals path] <proposal-id> <output-file-path>")
		return 2
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar set-k8s-output error: %v\n", err)
		return 1
	}
	approver, err := core.NewHumanApprover("cli")
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar set-k8s-output error: %v\n", err)
		return 1
	}
	prop, err := store.SetK8sOutputPath(approver, fs.Arg(0), fs.Arg(1))
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar set-k8s-output error: %v\n", err)
		return 1
	}
	fmt.Printf("Set k8s_output_path for %s -> %s (updated hash: %s)\n", prop.ID, prop.K8sOutputPath, prop.ContentHash)
	fmt.Printf("Review with: crolendar show-proposal %s\n", prop.ID)
	return 0
}

func runApproveCLI(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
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
		fmt.Fprintln(os.Stderr, "usage: crolendar approve --hash <content-hash> [--k8s-output path] [--force-drift] <proposal-id>")
		return 2
	}
	if strings.TrimSpace(*expectedHash) == "" {
		fmt.Fprintln(os.Stderr, "crolendar approve error: --hash is required to bind approval to the reviewed content (run `crolendar show-proposal <id>` first; EB-2)")
		return 2
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar approve error: %v\n", err)
		return 1
	}
	approver, err := core.NewHumanApprover("cli")
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar approve error: %v\n", err)
		return 1
	}
	opts := core.ExportOptions{
		K8sOutputPath: *k8sOut,
		ForceDrift:    *forceDrift,
	}
	prop, err := store.ApproveAndExport(ctx, approver, fs.Arg(0), strings.TrimSpace(*expectedHash), opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar approve/export failed: %v\n", err)
		if prop.Export != nil && prop.Export.FailedStep != "" {
			fmt.Fprintf(os.Stderr, "failed step: %s\n", prop.Export.FailedStep)
			if len(prop.Export.WrittenPaths) > 0 {
				fmt.Fprintf(os.Stderr, "written artifacts: %s\n", strings.Join(prop.Export.WrittenPaths, ", "))
			}
		}
		return 1
	}
	fmt.Printf("Exported %s (status: %s, target: %s, artifacts: %s)\n",
		prop.ID, core.UIStatusLabel(prop.State, core.DriftClean), prop.Target, strings.Join(prop.Export.ArtifactIDs, ", "))
	return 0
}

func runRejectCLI(args []string) int {
	fs := flag.NewFlagSet("reject", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	reason := fs.String("reason", "", "Rejection reason")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: crolendar reject [--reason text] <proposal-id>")
		return 2
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar reject error: %v\n", err)
		return 1
	}
	approver, err := core.NewHumanApprover("cli")
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar reject error: %v\n", err)
		return 1
	}
	prop, err := store.Reject(approver, fs.Arg(0), *reason)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar reject error: %v\n", err)
		return 1
	}
	fmt.Printf("Rejected %s (status: %s)\n", prop.ID, core.UIStatusLabel(prop.State, core.DriftNone))
	return 0
}

func runWithdrawCLI(args []string) int {
	fs := flag.NewFlagSet("withdraw", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: crolendar withdraw <proposal-id>")
		return 2
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar withdraw error: %v\n", err)
		return 1
	}
	approver, err := core.NewHumanApprover("cli")
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar withdraw error: %v\n", err)
		return 1
	}
	prop, err := store.Withdraw(approver, fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar withdraw error: %v\n", err)
		return 1
	}
	fmt.Printf("Withdrew %s (status: %s)\n", prop.ID, core.UIStatusLabel(prop.State, core.DriftNone))
	return 0
}

func runRemoveExportCLI(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("remove-export", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	forceDrift := fs.Bool("force-drift", false, "Explicit confirmation to remove a drifted artifact (EB-9)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: crolendar remove-export [--force-drift] <proposal-id>")
		return 2
	}
	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar remove-export error: %v\n", err)
		return 1
	}
	approver, err := core.NewHumanApprover("cli")
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar remove-export error: %v\n", err)
		return 1
	}
	_, summary, err := store.RemoveExport(ctx, approver, fs.Arg(0), core.ExportOptions{ForceDrift: *forceDrift})
	if err != nil {
		fmt.Fprintf(os.Stderr, "crolendar remove-export error: %v\n", err)
		return 1
	}
	fmt.Println(summary)
	return 0
}
