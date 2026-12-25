package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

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

func TestPhase5_3A_M2_EventsCLIAnacronAndHostileRemoteRedaction(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell ssh stub is unix-specific")
	}
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	workDir := t.TempDir()

	now := time.Now().UTC()
	end := now.Add(-5 * time.Minute)
	failRun := core.RunRecord{
		Start:       end.Add(-2 * time.Second),
		End:         &end,
		Duration:    2 * time.Second,
		HasDuration: true,
		Outcome:     core.RunOutcomeFailure,
	}
	cronSched, err := core.NewCronSchedule("0 3 * * *", "UTC")
	if err != nil {
		t.Fatal(err)
	}
	calSched, _, err := core.NewCalendarSchedule([]string{"daily"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	onceSched, err := core.NewOnceSchedule(now.Add(1 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	remoteDump := core.DumpEnvelope{
		SchemaVersion: core.CurrentJobSpecSchemaVersion,
		Statuses:      []core.DumpProviderStatus{{Name: "anacron", Count: 1}, {Name: "systemd", Count: 2}},
		Jobs: []core.JobSpec{
			{
				SchemaVersion: core.CurrentJobSpecSchemaVersion,
				ID:            "anacron:cron.daily",
				Source:        "anacron",
				Alias:         "cron.daily",
				TargetUnit:    "cron.daily",
				Title:         "/usr/local/bin/anacron-sync --token=eventsAnacronSecret1",
				RawSchedule:   "1 5 cron.daily",
				ScheduleLabel: "anacron · every 1d, +5m delay",
				Schedule:      onceSched,
				LastRun:       &failRun,
				RecentRuns:    []core.RunRecord{failRun},
			},
			{
				SchemaVersion: core.CurrentJobSpecSchemaVersion,
				ID:            "user:hostile-relabel.timer",
				Source:        "systemd",
				Owner:         "user",
				Title:         "PGPASSWORD=eventsRelabelSecret2 pg_dump prod",
				RawSchedule:   "0 3 * * *",
				Schedule:      cronSched,
				LastRun:       &failRun,
				RecentRuns:    []core.RunRecord{failRun},
			},
			{
				SchemaVersion: core.CurrentJobSpecSchemaVersion,
				ID:            "user:side-alias.timer",
				Source:        "systemd",
				Owner:         "user",
				Title:         "side-alias.timer",
				Alias:         "curl --token=eventsAliasSecret3 https://x.example",
				Schedule:      calSched,
				LastRun:       &failRun,
				RecentRuns:    []core.RunRecord{failRun},
			},
		},
	}
	envBytes, err := json.Marshal(remoteDump)
	if err != nil {
		t.Fatal(err)
	}
	dumpFile := filepath.Join(workDir, "dump.json")
	if err := os.WriteFile(dumpFile, envBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(workDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte(fmt.Sprintf("#!/bin/sh\ncat %q\n", dumpFile)), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	cfgPath := filepath.Join(workDir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"version":2,"hosts":[{"target":"prod-ev","label":"Prod Ev"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	propPath := filepath.Join(workDir, "proposals.json")
	jobsPath := filepath.Join(workDir, "jobs.json")

	// Default program mode: neither remote anacron, hostile-relabeled systemd, nor smuggled Alias secret leaks.
	var stdout, stderr bytes.Buffer
	rc := runEventsSubcommandIO(context.Background(), []string{
		"--json", "--config", cfgPath, "--proposals", propPath, "--jobs", jobsPath,
	}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("events --json failed rc=%d stderr=%s", rc, stderr.String())
	}
	outStr := stdout.String()
	for _, secret := range []string{"eventsAnacronSecret1", "eventsRelabelSecret2", "eventsAliasSecret3"} {
		if strings.Contains(outStr, secret) {
			t.Fatalf("M-2 Branch A events CLI leaked secret %q in program mode:\n%s", secret, outStr)
		}
	}
	if !strings.Contains(outStr, "pg_dump (+1 arg)") || !strings.Contains(outStr, "anacron-sync (+1 arg)") || !strings.Contains(outStr, "side-alias.timer") {
		t.Fatalf("M-2 Branch A events CLI expected redacted summaries in program mode:\n%s", outStr)
	}

	// Local anacron job through ApplyTitleModeForMCP + BuildEventStream (program vs scrubbed).
	localAnacronJobs, _ := core.ParseAnacrontabWithWarnings("1 5 cron.daily /usr/local/bin/local-sync --token=localEventsSecret4\n", "", now)
	if len(localAnacronJobs) != 1 {
		t.Fatalf("expected 1 local anacron job")
	}
	localAnacronJobs[0].LastRun = &failRun
	localAnacronJobs[0].RecentRuns = []core.RunRecord{failRun}
	localStream := core.BuildEventStream([]core.JobSpec{core.ApplyTitleModeForMCP(localAnacronJobs[0], core.MCPCronTitleProgram)}, nil, nil, core.EventStreamOptions{Now: now})
	localJSON, _ := json.Marshal(localStream)
	if strings.Contains(string(localJSON), "localEventsSecret4") || !strings.Contains(string(localJSON), "local-sync (+1 arg)") {
		t.Fatalf("M-2 Branch A local anacron events stream failed redaction:\n%s", string(localJSON))
	}

	// Scrubbed mode masks secrets while preserving shape.
	stdout.Reset()
	stderr.Reset()
	rc = runEventsSubcommandIO(context.Background(), []string{
		"--json", "--title-mode", "scrubbed", "--config", cfgPath, "--proposals", propPath, "--jobs", jobsPath,
	}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("events --json --title-mode scrubbed failed rc=%d stderr=%s", rc, stderr.String())
	}
	scrubStr := stdout.String()
	for _, secret := range []string{"eventsAnacronSecret1", "eventsRelabelSecret2", "eventsAliasSecret3"} {
		if strings.Contains(scrubStr, secret) {
			t.Fatalf("M-2 Branch A events CLI scrubbed mode leaked %q:\n%s", secret, scrubStr)
		}
	}
	if !strings.Contains(scrubStr, "[REDACTED]") {
		t.Fatalf("M-2 Branch A events CLI scrubbed mode expected [REDACTED]:\n%s", scrubStr)
	}

	// --anacron off --at off suppresses unavailable anacron/at entries from source_health.
	stdout.Reset()
	stderr.Reset()
	rc = runEventsSubcommandIO(context.Background(), []string{
		"--json", "--anacron", "off", "--at", "off", "--config", cfgPath, "--proposals", propPath, "--jobs", jobsPath,
	}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("events --anacron off --at off failed rc=%d stderr=%s", rc, stderr.String())
	}
	var optRes core.EventStreamResult
	if err := json.Unmarshal(stdout.Bytes(), &optRes); err != nil {
		t.Fatal(err)
	}
	for _, sh := range optRes.SourceHealth {
		if sh.Source == "anacron" || sh.Source == "at" {
			t.Fatalf("expected --anacron off --at off to exclude %q from source_health: %+v", sh.Source, optRes.SourceHealth)
		}
	}
}

func TestPhase5_3B_M5_EventsCLILaunchdFlagsAndSpaceSeparatedRedaction(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell ssh stub is unix-specific")
	}
	workDir := t.TempDir()
	plistDir := filepath.Join(workDir, "plists")
	if err := os.MkdirAll(plistDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plistDir, "token=EventsFileCanary444.plist"), []byte("<plist><dict>bad"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Conflicting --launchd off --launchd-dir rejected with exit code 2.
	var stdout, stderr bytes.Buffer
	if rc := runEventsSubcommandIO(context.Background(), []string{
		"--json", "--launchd", "off", "--launchd-dir", plistDir,
	}, &stdout, &stderr); rc != 2 {
		t.Fatalf("expected exit 2 for --launchd off --launchd-dir, got rc=%d stderr=%s", rc, stderr.String())
	}

	// M-5 + M-2 in CLI events: no filename canary leak and no space-separated RawSchedule/Title leak.
	now := time.Now().UTC()
	recentRun := core.RunRecord{Start: now.Add(-10 * time.Minute), Outcome: core.RunOutcomeFailure}
	onceSched := core.Schedule{Kind: core.ScheduleOnce, Instants: []time.Time{now.Add(time.Hour)}}
	remoteDump := core.DumpEnvelope{
		SchemaVersion: core.CurrentJobSpecSchemaVersion,
		Statuses:      []core.DumpProviderStatus{{Name: "systemd", Count: 1}},
		Jobs: []core.JobSpec{
			{
				SchemaVersion: core.CurrentJobSpecSchemaVersion,
				ID:            "user:m5-ev.timer",
				Source:        "systemd",
				Owner:         "user",
				Title:         "ghp_EventsTitleSecret555555.timer",
				RawSchedule:   "curl token ghp_EventsRawSecret666666",
				ScheduleLabel: "user · *-*-* 03:00:00 ghp_EventsTZSecret777777",
				Schedule:      onceSched,
				LastRun:       &recentRun,
				RecentRuns:    []core.RunRecord{recentRun},
			},
		},
	}
	dumpBytes, err := json.Marshal(remoteDump)
	if err != nil {
		t.Fatal(err)
	}
	dumpFile := filepath.Join(workDir, "m5_events_dump.json")
	if err := os.WriteFile(dumpFile, dumpBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(workDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte(fmt.Sprintf("#!/bin/sh\ncat %q\n", dumpFile)), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	cfgPath := filepath.Join(workDir, "config.json")
	if err := core.SaveConfigFull(cfgPath, core.ConfigData{
		MCPCronTitleMode: core.MCPCronTitleProgram,
		Hosts:            []core.HostConfig{{Target: "m5-ev-host"}},
	}); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()
	rc := runEventsSubcommandIO(context.Background(), []string{
		"--json", "--config", cfgPath,
		"--proposals", filepath.Join(workDir, "proposals.json"),
		"--jobs", filepath.Join(workDir, "jobs.json"),
		"--launchd-dir", plistDir,
	}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("events --json --launchd-dir failed rc=%d stderr=%s", rc, stderr.String())
	}
	outStr := stdout.String()
	for _, secret := range []string{"EventsFileCanary444", "EventsTitleSecret555555", "EventsRawSecret666666", "EventsTZSecret777777"} {
		if strings.Contains(outStr, secret) {
			t.Fatalf("M-2/M-5 CLI events leaked %q:\n%s", secret, outStr)
		}
	}
}

func TestPhase5_3B_M2R_EventsCLIEmbeddedSecretScan(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell ssh stub is unix-specific")
	}
	workDir := t.TempDir()
	plistDir := filepath.Join(workDir, "plists")
	if err := os.MkdirAll(plistDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plistDir, "com.example.ghp_EvEmbWarnCanary111.plist"), []byte("<plist><dict>bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plistDir, "com.example.sk-EvEmbWarnSk222.plist"), []byte("<plist><dict>bad"), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	recentRun := core.RunRecord{Start: now.Add(-10 * time.Minute), Outcome: core.RunOutcomeFailure}
	onceSched := core.Schedule{Kind: core.ScheduleOnce, Instants: []time.Time{now.Add(time.Hour)}}
	remoteDump := core.DumpEnvelope{
		SchemaVersion: core.CurrentJobSpecSchemaVersion,
		HostTimeZone:  "UTC",
		Statuses:      []core.DumpProviderStatus{{Name: "systemd", Count: 1}},
		Jobs: []core.JobSpec{
			{
				SchemaVersion: core.CurrentJobSpecSchemaVersion,
				ID:            "user:m2r-ev.timer",
				Source:        "systemd",
				Owner:         "user",
				Title:         "com.example.sk-EvEmbSysCanary444.timer",
				TargetUnit:    "com.example.ghp_EvEmbUnitCanary555.service",
				Schedule:      onceSched,
				LastRun:       &recentRun,
				RecentRuns:    []core.RunRecord{recentRun},
			},
		},
	}
	dumpBytes, err := json.Marshal(remoteDump)
	if err != nil {
		t.Fatal(err)
	}
	dumpFile := filepath.Join(workDir, "m2r_events_dump.json")
	if err := os.WriteFile(dumpFile, dumpBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(workDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte(fmt.Sprintf("#!/bin/sh\ncat %q\n", dumpFile)), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	cfgPath := filepath.Join(workDir, "config.json")
	if err := core.SaveConfigFull(cfgPath, core.ConfigData{
		MCPCronTitleMode: core.MCPCronTitleProgram,
		Hosts:            []core.HostConfig{{Target: "m2r-ev-host"}},
	}); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	rc := runEventsSubcommandIO(context.Background(), []string{
		"--json", "--config", cfgPath,
		"--proposals", filepath.Join(workDir, "proposals.json"),
		"--jobs", filepath.Join(workDir, "jobs.json"),
		"--launchd-dir", plistDir,
	}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("events --json --launchd-dir failed rc=%d stderr=%s", rc, stderr.String())
	}
	outStr := stdout.String()
	for _, secret := range []string{"EvEmbWarnCanary111", "EvEmbWarnSk222", "EvEmbSysCanary444", "EvEmbUnitCanary555"} {
		if strings.Contains(outStr, secret) {
			t.Fatalf("M-2-R CLI events leaked embedded secret %q:\n%s", secret, outStr)
		}
	}
}

func TestPhase5_3B_M5R1_EventsCLIStructuredCalendarFakeTZ(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell ssh stub is unix-specific")
	}
	workDir := t.TempDir()
	dumpPayload := `{"schema_version":1,"host_timezone":"UTC","statuses":[{"name":"systemd","count":1}],"jobs":[` +
		`{"schema_version":1,"id":"user:ev-fake.timer","source":"systemd","owner":"user","title":"ev-fake.timer",` +
		`"target_unit":"ev-fake.service","raw_schedule":"daily","schedule_label":"user · daily",` +
		`"schedule":{"kind":"calendar","calendars":["*-*-* 03:00:00 ghp_M5R1EvCalCanary666"]}}]}`
	dumpFile := filepath.Join(workDir, "m5r1_events_dump.json")
	if err := os.WriteFile(dumpFile, []byte(dumpPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(workDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte(fmt.Sprintf("#!/bin/sh\ncat %q\n", dumpFile)), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	cfgPath := filepath.Join(workDir, "config.json")
	if err := core.SaveConfigFull(cfgPath, core.ConfigData{
		MCPCronTitleMode: core.MCPCronTitleProgram,
		Hosts:            []core.HostConfig{{Target: "m5r1-ev-host"}},
	}); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	rc := runEventsSubcommandIO(context.Background(), []string{
		"--json", "--config", cfgPath,
		"--proposals", filepath.Join(workDir, "proposals.json"),
		"--jobs", filepath.Join(workDir, "jobs.json"),
		"--launchd", "off",
	}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("events --json failed rc=%d stderr=%s", rc, stderr.String())
	}
	combined := stdout.String() + stderr.String()
	if strings.Contains(combined, "M5R1EvCalCanary666") {
		t.Fatalf("M-5-R1 CLI events leaked structured calendar canary:\n%s", combined)
	}
	var res core.EventStreamResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("parse events json: %v\n%s", err, stdout.String())
	}
	foundHostErr := false
	for _, sh := range res.SourceHealth {
		if sh.Source == "ssh:m5r1-ev-host" && sh.Status == "error" {
			foundHostErr = true
		}
	}
	if !foundHostErr {
		t.Fatalf("M-5-R1 CLI events: expected source_health error for rejected ssh:m5r1-ev-host, got %+v", res.SourceHealth)
	}
}

func TestPhase5_Item4_K8sPreUseScopeWarningAndTTYGateInEventsCLI(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell exec credential plugin stub is unix-specific")
	}
	workDir := t.TempDir()
	markerFile := filepath.Join(workDir, "exec-plugin-ran.marker")
	stubExec := filepath.Join(workDir, "k8s-cred-stub.sh")
	stubBody := fmt.Sprintf(`#!/bin/sh
echo "ran" >> %q
printf '{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"token":"stub-tok"}}\n'
`, markerFile)
	if err := os.WriteFile(stubExec, []byte(stubBody), 0o755); err != nil {
		t.Fatal(err)
	}

	// Real kubeconfig YAML with exec plugin + 5-shape canaries in sibling fields:
	// prefix, embedded separator, space-separated fragment, key=value, and sibling user/auth-provider fields.
	kcPath := filepath.Join(workDir, "exec.kubeconfig")
	kcYAML := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: prod-k8s
clusters:
- name: prod-cluster
  cluster:
    server: https://ghp_SrvUserCanary111:sk-SrvPassCanary222@127.0.0.1:6443/api?token=ghp_SrvQueryCanary333
    insecure-skip-tls-verify: true
contexts:
- name: prod-k8s
  context:
    cluster: prod-cluster
    user: ops-viewer
    namespace: batch-ops
users:
- name: ops-viewer
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: %s
      interactiveMode: Never
      args:
      - "ghp_ExecArgPrefixCanary444"
      - "com.example.sk-ExecArgEmbedCanary555"
      - "curl token ghp_ExecArgSpaceCanary666"
      - "api_key=ghp_ExecArgKVCanary777"
      env:
      - name: SECRET_TOKEN
        value: "ghp_ExecEnvCanary888"
- name: sibling-user
  user:
    token: ghp_SiblingTokCanary999
    auth-provider:
      name: oidc
      config:
        id-token: sk-SiblingAuthProvCanary000
`, stubExec)
	if err := os.WriteFile(kcPath, []byte(kcYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", kcPath)

	cfgPath := filepath.Join(workDir, "config.json")
	if err := core.SaveConfigFull(cfgPath, core.ConfigData{
		KubeContext:      "prod-k8s",
		MCPCronTitleMode: core.MCPCronTitleProgram,
	}); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	rc := runEventsSubcommandIO(context.Background(), []string{
		"--json", "--config", cfgPath,
		"--proposals", filepath.Join(workDir, "proposals.json"),
		"--jobs", filepath.Join(workDir, "jobs.json"),
		"--anacron", "off", "--at", "off", "--launchd", "off",
	}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("events --json with unconfirmed k8s context failed rc=%d stderr=%s", rc, stderr.String())
	}

	// Non-TTY CLI events MUST NOT execute the kubeconfig exec plugin before TTY confirmation.
	if _, statErr := os.Stat(markerFile); statErr == nil {
		t.Fatalf("Item 4.1: exec credential plugin executed without TTY confirmation (marker %s exists)", markerFile)
	}

	combined := stdout.String() + "\n" + stderr.String()
	// Pre-use scope warning MUST include context, server host, user, exec plugin basename, insecure-TLS, and read scope.
	for _, want := range []string{"prod-k8s", "127.0.0.1:6443", "ops-viewer", "k8s-cred-stub.sh", "batch/v1", "namespace"} {
		if !strings.Contains(combined, want) {
			t.Fatalf("Item 4.1: expected pre-use scope fact %q in CLI events output/stderr, got:\n%s", want, combined)
		}
	}
	// None of the 5-shape sibling canaries may leak anywhere.
	for _, canary := range []string{
		"SrvUserCanary111", "SrvPassCanary222", "SrvQueryCanary333",
		"ExecArgPrefixCanary444", "ExecArgEmbedCanary555", "ExecArgSpaceCanary666",
		"ExecArgKVCanary777", "ExecEnvCanary888", "SiblingTokCanary999", "SiblingAuthProvCanary000",
	} {
		if strings.Contains(combined, canary) {
			t.Fatalf("Item 4.1: kubeconfig canary %q leaked into CLI events output/stderr:\n%s", canary, combined)
		}
	}

	// Interactive TTY declining confirmation ('n') ALSO leaves the exec plugin unexecuted.
	stdout.Reset()
	stderr.Reset()
	rcDecline := runEventsSubcommandWithOptions(context.Background(), []string{
		"--json", "--config", cfgPath,
		"--proposals", filepath.Join(workDir, "proposals.json"),
		"--jobs", filepath.Join(workDir, "jobs.json"),
		"--anacron", "off", "--at", "off", "--launchd", "off",
	}, eventsIOOptions{
		stdin:  strings.NewReader("n\n"),
		stdout: &stdout,
		stderr: &stderr,
		isTTY:  func() bool { return true },
	})
	if rcDecline != 0 {
		t.Fatalf("events --json TTY decline failed rc=%d stderr=%s", rcDecline, stderr.String())
	}
	if _, statErr := os.Stat(markerFile); statErr == nil {
		t.Fatal("Item 4.1: exec plugin ran despite TTY user declining confirmation")
	}
	if !strings.Contains(stderr.String(), "TTY friction guard only") {
		t.Fatalf("Item 4.1: expected honest TTY friction guard prompt on stderr, got:\n%s", stderr.String())
	}
}
