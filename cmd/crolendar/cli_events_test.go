package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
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

func TestAuditFix_R2_CLIEventsSSHPollAuditMalformedConfigAndListWarnings(t *testing.T) {
	t.Run("malformed_default_config_errors_loudly_and_audits", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", xdg)
		cfgDir := filepath.Join(xdg, "crolendar")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), []byte(`{"version":2,"hosts":"not-an-array"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		rc := runEventsSubcommandIO(context.Background(), []string{"--json"}, &stdout, &stderr)
		if rc == 0 {
			t.Fatalf("R-2: expected non-zero exit on malformed default config, got rc=0 stdout=%s", stdout.String())
		}
		if !strings.Contains(stderr.String(), "malformed config") {
			t.Fatalf("R-2: expected loud malformed config error on stderr, got: %q", stderr.String())
		}
		auditPath, _ := core.ResolveSecurityAuditPath("")
		raw, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatalf("R-2: expected config.write_paused audit record: %v", err)
		}
		if !strings.Contains(string(raw), `"event":"config.write_paused"`) || !strings.Contains(string(raw), `"channel":"cli"`) {
			t.Fatalf("R-2: expected cli config.write_paused record:\n%s", string(raw))
		}
	})

	t.Run("failing_ssh_host_emits_ssh_poll_failed_and_surfaces_quarantine_warnings", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("shell ssh stub is unix-specific")
		}
		xdg := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", xdg)
		workDir := t.TempDir()

		// Stub ssh binary in PATH that fails immediately with host-key error.
		binDir := filepath.Join(workDir, "bin")
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		sshStub := filepath.Join(binDir, "ssh")
		if err := os.WriteFile(sshStub, []byte("#!/bin/sh\necho 'Host key verification failed.' >&2\nexit 255\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		cfgPath := filepath.Join(workDir, "config.json")
		if err := os.WriteFile(cfgPath, []byte(`{"version":2,"hosts":[{"target":"prod-fail","label":"Prod Fail"}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		propPath := filepath.Join(workDir, "proposals.json")
		if err := os.WriteFile(propPath, []byte(`{"schema_version":1,"proposals":[{"id":"p-bad999","state":"bogus"}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		jobsPath := filepath.Join(workDir, "jobs.json")

		var stdout, stderr bytes.Buffer
		rc := runEventsSubcommandIO(context.Background(), []string{
			"--json", "--config", cfgPath, "--proposals", propPath, "--jobs", jobsPath,
		}, &stdout, &stderr)
		if rc != 0 {
			t.Fatalf("events --json failed rc=%d stderr=%s", rc, stderr.String())
		}
		var res core.EventStreamResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("decode events JSON: %v\n%s", err, stdout.String())
		}
		// Must surface ListContext quarantine warning.
		joinedWarns := strings.Join(res.Warnings, "\n")
		if !strings.Contains(joinedWarns, "p-bad999") {
			t.Fatalf("R-2: expected quarantined proposal warning in events output, got warnings=%v", res.Warnings)
		}
		// Must have emitted ssh.poll_failed for prod-fail to canonical audit sink.
		auditPath, _ := core.ResolveSecurityAuditPath("")
		raw, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatalf("R-2: expected ssh.poll_failed in audit log: %v", err)
		}
		if !strings.Contains(string(raw), `"event":"ssh.poll_failed"`) || !strings.Contains(string(raw), `"target_ref":"host:prod-fail"`) {
			t.Fatalf("R-2: expected ssh.poll_failed for host:prod-fail in audit log:\n%s", string(raw))
		}
	})
}
