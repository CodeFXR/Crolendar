package main

import (
	"context"

	"github.com/CodeFXR/Crolendar/internal/core"
	"github.com/CodeFXR/Crolendar/internal/proposalcli"
)

func runProposalSubcommand(sub string, args []string) int {
	return proposalcli.RunSubcommand("crolendar", sub, args)
}

func runProposalSubcommandWithOptions(sub string, args []string, opts proposalcli.IOOptions) int {
	ctx, stop := core.NotifyShutdownContext(context.Background())
	defer stop()
	return proposalcli.RunSubcommandWithOptions(ctx, "crolendar", sub, args, opts)
}
