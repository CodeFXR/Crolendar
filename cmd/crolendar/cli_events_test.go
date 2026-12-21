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

func TestPhase5_P4_CLIEventsJSONAndTextOutput(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	jobsPath := filepath.Join(dir, "jobs.json")
	propPath := filepath.Join(dir, "proposals.json")

	if err := core.SaveConfigFull(cfgPath, core.ConfigData{KubeContext: "off"}); err != nil {
		t.Fatal(err)
	}
	store, err := core.NewProposalStore(propPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Propose(core.ProposeInput{
		Title:        "CLI Events Test Proposal",
		Command:      "SECRET=never_show /usr/bin/true",
		ScheduleKind: core.ScheduleCron,
		ScheduleExpr: "0 5 * * *",
		Target:       core.ExportTargetSystemd,
		Proposer:     "user",
	})
	if err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	rc := runEventsSubcommandIO(context.Background(), []string{
		"--config", cfgPath,
		"--jobs", jobsPath,
		"--proposals", propPath,
		"--kind", "proposal",
		"--since", "24h",
		"--json",
	}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("crolendar events --json failed: rc=%d stderr=%s", rc, errBuf.String())
	}
	if strings.Contains(out.String(), "never_show") {
		t.Fatalf("P-4: CLI events leaked raw proposal command:\n%s", out.String())
	}
	var parsed core.EventStreamResult
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON from crolendar events --json: %v\n%s", err, out.String())
	}
	if len(parsed.Events) != 1 || parsed.Events[0].Kind != "proposal.proposed" {
		t.Fatalf("expected 1 proposal.proposed event, got %+v", parsed)
	}
}
