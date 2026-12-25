package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRC4_THR02_FormatCronTitleForMCPModes(t *testing.T) {
	secretCmd := `PGPASSWORD=supersecret /usr/bin/pg_dump -h db.prod -U admin app`

	// Default / empty / unrecognized mode fails closed to program-only.
	for _, mode := range []string{"", MCPCronTitleProgram, "invalid-mode"} {
		got := FormatCronTitleForMCP(secretCmd, mode)
		if got != "pg_dump (+5 args)" {
			t.Fatalf("mode=%q: expected %q, got %q", mode, "pg_dump (+5 args)", got)
		}
		if strings.Contains(got, "supersecret") || strings.Contains(got, "PGPASSWORD") || strings.Contains(got, "db.prod") {
			t.Fatalf("mode=%q: program-only leaked args/env: %q", mode, got)
		}
	}

	// Leading `env KEY=secret` wrapper skips env and env assignments.
	envWrap := `env API_KEY=sk-live1234567890abcdef /usr/local/bin/sync-data.sh --nightly`
	if got := FormatCronTitleForMCP(envWrap, MCPCronTitleProgram); got != "sync-data.sh (+1 arg)" {
		t.Fatalf("expected env-wrapped program-only %q, got %q", "sync-data.sh (+1 arg)", got)
	}
	if got := FormatCronTitleForMCP("SECRET_TOKEN=xyz123", MCPCronTitleProgram); got != "(env-only)" {
		t.Fatalf("expected env-only fallback, got %q", got)
	}
	if got := FormatCronTitleForMCP("/usr/local/bin/heartbeat.sh", MCPCronTitleProgram); got != "heartbeat.sh" {
		t.Fatalf("expected bare basename, got %q", got)
	}

	// Scrubbed mode masks secrets while preserving readable command structure.
	cases := []struct {
		name      string
		in        string
		wantSub   []string
		forbidSub []string
	}{
		{
			name:      "env secret + pg_dump",
			in:        secretCmd,
			wantSub:   []string{"PGPASSWORD=[REDACTED]", "/usr/bin/pg_dump", "-h db.prod"},
			forbidSub: []string{"supersecret"},
		},
		{
			name:      "curl bearer header and query api_key",
			in:        `curl -s -H "Authorization: Bearer ghp_1234567890abcdef1234" https://hooks.example.com/run?api_key=mysecretkey&env=prod`,
			wantSub:   []string{"curl", `"Authorization: Bearer [REDACTED]"`, "api_key=[REDACTED]", "env=prod"},
			forbidSub: []string{"ghp_1234567890abcdef1234", "mysecretkey"},
		},
		{
			name:      "url userinfo and --token flag",
			in:        `myjob --token=tok_value_123 --password mypass postgres://admin:dbpass99@db.internal:5432/app`,
			wantSub:   []string{"--token=[REDACTED]", "--password [REDACTED]", "postgres://[REDACTED]@db.internal:5432/app"},
			forbidSub: []string{"tok_value_123", "mypass", "dbpass99"},
		},
		{
			name:      "curl -u user:pass and standalone AWS/JWT tokens",
			in:        `curl -u svc:topsecret https://example.com AKIAIOSFODNN7EXAMPLE eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.signature123`,
			wantSub:   []string{"-u svc:[REDACTED]", "[REDACTED]"},
			forbidSub: []string{"topsecret", "AKIAIOSFODNN7EXAMPLE", "eyJhbGciOiJIUzI1NiJ9"},
		},
	}
	for _, tc := range cases {
		got := FormatCronTitleForMCP(tc.in, MCPCronTitleScrubbed)
		for _, w := range tc.wantSub {
			if !strings.Contains(got, w) {
				t.Errorf("%s: scrubbed output %q missing expected %q", tc.name, got, w)
			}
		}
		for _, f := range tc.forbidSub {
			if strings.Contains(got, f) {
				t.Errorf("%s: scrubbed output %q leaked forbidden secret %q", tc.name, got, f)
			}
		}
	}

	// Full mode returns sanitized full command.
	if got := FormatCronTitleForMCP(secretCmd, MCPCronTitleFull); got != secretCmd {
		t.Fatalf("full mode mismatch: got %q, want %q", got, secretCmd)
	}
}

func TestRC4_THR02_ConfigMCPCronTitleModePersistenceAndMalformedGuard(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")

	// Default omitted loads cleanly as "program".
	if err := SaveConfigFull(cfgPath, ConfigData{MCPCronTitleMode: MCPCronTitleProgram}); err != nil {
		t.Fatal(err)
	}
	loaded, warns, err := LoadConfigFull(cfgPath)
	if err != nil || len(warns) > 0 || loaded.MCPCronTitleMode != MCPCronTitleProgram || loaded.MCPCronTitleModeCorrupt {
		t.Fatalf("expected clean program default, got loaded=%+v warns=%v err=%v", loaded, warns, err)
	}

	// Scrubbed and full persist cleanly.
	for _, want := range []string{MCPCronTitleScrubbed, MCPCronTitleFull} {
		if err := SaveConfigFull(cfgPath, ConfigData{MCPCronTitleMode: want}); err != nil {
			t.Fatal(err)
		}
		d, w, err := LoadConfigFull(cfgPath)
		if err != nil || len(w) > 0 || d.MCPCronTitleMode != want || d.MCPCronTitleModeCorrupt {
			t.Fatalf("expected %q persisted cleanly, got loaded=%+v warns=%v err=%v", want, d, w, err)
		}
	}

	// Invalid enum value pauses disk writes (HM-2) and fails closed to "program".
	if err := os.WriteFile(cfgPath, []byte(`{"version":2,"overrides":[],"mcp_cron_title_mode":"unsafe_raw"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := NewConfigStore(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	app := NewAppState(nil, nil)
	app.AttachConfigStore(store)
	if !app.ConfigLoadFailed || app.MCPCronTitleMode != MCPCronTitleProgram {
		t.Fatalf("expected invalid mcp_cron_title_mode to pause writes and default to program, got failed=%v mode=%q err=%q",
			app.ConfigLoadFailed, app.MCPCronTitleMode, app.ConfigErr)
	}
}

func TestPhase5_3B_M2R_SegmentAwareLooksLikeSecretToken(t *testing.T) {
	positives := []string{
		// Whole-token prefix forms
		"ghp_1234567890abcdef",
		"github_pat_1234567890",
		"sk-1234567890abcdef",
		"xoxb-1234567890-abcdef",
		"AKIAIOSFODNN7EXAMPLE",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.signature123",
		// Embedded across all declared separators ('.', '-', '_', '@', ':', '/')
		"com.example.ghp_Canary1234",
		"com-example-sk-Canary1234",
		"com_example_github_pat_Canary1234",
		"svc@xoxb-Canary1234",
		"scope:glpat-Canary1234",
		"/etc/cron.d/com.example.SG.Canary1234.part2",
		"com.example.AKIAIOSFODNN7EXAMPLE",
		"com.example.eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.signature123",
		"com.example.AIzaSyCanary1234",
	}
	for _, tok := range positives {
		if !looksLikeSecretToken(tok) {
			t.Errorf("M-2-R: expected looksLikeSecretToken(%q) = true", tok)
		}
	}

	negatives := []string{
		"com.example.backup",
		"org.mozilla.firefox",
		"com.apple.mdworker.shared.01",
		"com.example.my-app_v2-2026",
		"com.desk-manager.app_01",  // interior "sk-" not at segment boundary
		"com.task-runner.daily",    // interior "sk-" not at segment boundary
		"com.disk-cleanup.service", // interior "sk-" not at segment boundary
		"com.example.sk-v2.backup", // short 2-char suffix before dot (<6 payload chars)
		"com.example.hf_01.sync",   // short 2-char suffix before dot (<6 payload chars)
		"com.example.AKIA12345",    // too short for 20-char AWS key
		"com.example.eyJshort.a.b", // too short for JWT
	}
	for _, tok := range negatives {
		if looksLikeSecretToken(tok) {
			t.Errorf("M-2-R honest regression: expected looksLikeSecretToken(%q) = false", tok)
		}
	}
}

func TestPhase5_3B_Low_RunningAtScheduleLabelAndTypicalDurationSuppression(t *testing.T) {
	// Low: running `at` ScheduleLabel with `(queue =)` must pass unredacted in program mode.
	now := time.Date(2026, time.June, 14, 12, 0, 0, 0, time.UTC)
	runningAt := JobSpec{
		SchemaVersion:     CurrentJobSpecSchemaVersion,
		ID:                "at:at:77",
		Source:            "ssh:at-host",
		Owner:             "at/alice",
		Title:             "at job #77 (running)",
		RawSchedule:       "2026-06-14 12:00:00",
		ScheduleLabel:     "at · running 2026-06-14 12:00 (queue =)",
		RawSourceRef:      "at-host:atq",
		Duration:          5 * time.Minute,
		HistoryNotCovered: true,
		Schedule:          Schedule{Kind: ScheduleOnce, Instants: []time.Time{now}},
	}
	got := ApplyTitleModeForMCP(runningAt, MCPCronTitleProgram)
	if got.ScheduleLabel != "at · running 2026-06-14 12:00 (queue =)" {
		t.Fatalf("running at label over-redacted: got %q", got.ScheduleLabel)
	}
	// Hostile `=` smuggling under `at · ` must still fail closed.
	hostileAt := runningAt
	hostileAt.ScheduleLabel = "at · running 2026-06-14 12:00 (queue =) TOKEN=secret"
	gotBad := ApplyTitleModeForMCP(hostileAt, MCPCronTitleProgram)
	if gotBad.ScheduleLabel != "[redacted]" {
		t.Fatalf("hostile at label with '=' must fail closed, got %q", gotBad.ScheduleLabel)
	}
	// Low: fabricated Duration must not surface as TypicalDuration for at/launchd in ExplainJob.
	expl := ExplainJob(got, HistorySummary{Availability: HistoryAvailable}, now, 7)
	if expl.RunHistory.TypicalDuration != "" {
		t.Fatalf("expected TypicalDuration suppressed for at job, got %q", expl.RunHistory.TypicalDuration)
	}
}
