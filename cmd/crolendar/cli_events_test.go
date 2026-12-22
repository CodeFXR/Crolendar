package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CodeFXR/Crolendar/internal/core"
)

func TestAuditFix_L2_CLIEventsTitleModeAndCursorValidation(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	workDir := t.TempDir()
	propPath := filepath.Join(workDir, "proposals.json")
	cfgPath := filepath.Join(workDir, "config.json")
	jobsPath := filepath.Join(workDir, "jobs.json")

	store, err := core.NewProposalStore(propPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Propose(core.ProposeInput{
		Title:        "TOKEN=cli_events_secret_999 deploy",
		Command:      "SECRET=cmd_secret_888 /usr/bin/true",
		ScheduleKind: core.ScheduleCron,
		ScheduleExpr: "0 4 * * *",
		Target:       core.ExportTargetSystemd,
		Proposer:     "user",
		Channel:      core.AuditChannelCLI,
	}); err != nil {
		t.Fatal(err)
	}

	// Default title-mode (program) must scrub proposal titles and never leak raw commands.
	var stdout, stderr bytes.Buffer
	rc := runEventsSubcommandIO(context.Background(), []string{
		"--json", "--kind", "proposal",
		"--config", cfgPath,
		"--jobs", jobsPath,
		"--proposals", propPath,
	}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("events --json failed rc=%d stderr=%s", rc, stderr.String())
	}
	var res core.EventStreamResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("decode events JSON failed: %v\n%s", err, stdout.String())
	}
	if len(res.Events) != 1 {
		t.Fatalf("expected 1 proposal event, got %+v", res.Events)
	}
	if strings.Contains(stdout.String(), "cli_events_secret_999") || strings.Contains(stdout.String(), "cmd_secret_888") {
		t.Fatalf("L-2: secret leaked in default CLI events --json output:\n%s", stdout.String())
	}

	// Invalid --cursor and invalid --title-mode must exit 2 cleanly.
	stdout.Reset()
	stderr.Reset()
	if rcBad := runEventsSubcommandIO(context.Background(), []string{"--cursor", "not-a-valid-cursor"}, &stdout, &stderr); rcBad != 2 {
		t.Fatalf("expected exit 2 for malformed --cursor, got %d", rcBad)
	}
	stdout.Reset()
	stderr.Reset()
	if rcBad := runEventsSubcommandIO(context.Background(), []string{"--title-mode", "bogus"}, &stdout, &stderr); rcBad != 2 {
		t.Fatalf("expected exit 2 for malformed --title-mode, got %d", rcBad)
	}
}
