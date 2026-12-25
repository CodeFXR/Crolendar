package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/CodeFXR/Crolendar/internal/core"
	"github.com/CodeFXR/Crolendar/internal/proposalcli"
)

// version is overridden at release build time via -ldflags "-X main.version=...".
var version = "dev"

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "crolendar-inbox — host-local Export Bridge CLI (no TUI, no MCP, no Kubernetes client, no SSH)")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  crolendar-inbox --version")
	fmt.Fprintln(w, "  crolendar-inbox proposals [--proposals <path>]")
	fmt.Fprintln(w, "  crolendar-inbox propose --title <t> --command <cmd> --schedule <expr> --target <systemd|crontab|k8s_yaml> [flags]")
	fmt.Fprintln(w, "  crolendar-inbox show-proposal [--proposals <path>] [--json] <proposal-id>")
	fmt.Fprintln(w, "  crolendar-inbox set-k8s-output [--proposals <path>] <proposal-id> <output-file-path>")
	fmt.Fprintln(w, "  crolendar-inbox approve --hash <sha256> [--k8s-output <path>] [--force-drift] <proposal-id>")
	fmt.Fprintln(w, "  crolendar-inbox approve-signed [--proposals <path>] [--config <path>] [--file <path|->]")
	fmt.Fprintln(w, "  crolendar-inbox central-approval status|enable|rotate|disable [--config <path>] [--pubkey <ed25519:...>]")
	fmt.Fprintln(w, "  crolendar-inbox reject [--reason <text>] <proposal-id>")
	fmt.Fprintln(w, "  crolendar-inbox withdraw <proposal-id>")
	fmt.Fprintln(w, "  crolendar-inbox remove-export [--force-drift] <proposal-id>")
	fmt.Fprintln(w, "  crolendar-inbox audit verify|status [--audit-log <path>]")
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithOptions(args, proposalcli.IOOptions{
		Stdin:  os.Stdin,
		Stdout: stdout,
		Stderr: stderr,
	})
}

func runWithOptions(args []string, opts proposalcli.IOOptions) int {
	if len(args) == 0 {
		printUsage(opts.Stderr)
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		printUsage(opts.Stdout)
		return 0
	case "--version", "-version", "version":
		if len(args) > 1 {
			fmt.Fprintln(opts.Stderr, "crolendar-inbox error: --version takes no arguments")
			return 2
		}
		fmt.Fprintf(opts.Stdout, "crolendar-inbox %s\n", core.ResolveVersion(version))
		return 0
	case "proposals", "propose", "show-proposal", "set-k8s-output", "approve", "approve-signed", "central-approval", "reject", "withdraw", "remove-export", "audit":
		ctx, stop := core.NotifyShutdownContext(context.Background())
		defer stop()
		return proposalcli.RunSubcommandWithOptions(ctx, "crolendar-inbox", args[0], args[1:], opts)
	default:
		fmt.Fprintf(opts.Stderr, "crolendar-inbox error: unknown command %q\n", core.SanitizeText(args[0]))
		printUsage(opts.Stderr)
		return 2
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
