package main

import "github.com/CodeFXR/Crolendar/internal/proposalcli"

func runProposalSubcommand(sub string, args []string) int {
	return proposalcli.RunSubcommand("crolendar", sub, args)
}
