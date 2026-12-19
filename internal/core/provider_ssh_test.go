package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSSHTransportTR1HostKeyVerificationStrict(t *testing.T) {
	args, err := BuildSSHArgs("prod-web-1")
	if err != nil {
		t.Fatalf("BuildSSHArgs failed: %v", err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "StrictHostKeyChecking=yes") {
		t.Fatalf("TR-1 violated: missing StrictHostKeyChecking=yes in %v", args)
	}
	if !strings.Contains(joined, "UpdateHostKeys=no") {
		t.Fatalf("F2 violated: missing UpdateHostKeys=no in %v", args)
	}
	lower := strings.ToLower(joined)
	if strings.Contains(lower, "stricthostkeychecking=no") || strings.Contains(lower, "accept-new") || strings.Contains(lower, "userknownhostsfile=/dev/null") {
		t.Fatalf("TR-1 violated: weakened host key check in %v", args)
	}

	p, err := NewSSHProvider("prod-web-1")
	if err != nil {
		t.Fatal(err)
	}
	p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		return nil, false, "@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@\nHost key verification failed.\n", 255, errors.New("exit status 255")
	}
	res, err := p.ListJobs(context.Background())
	if err == nil || len(res.Jobs) != 0 {
		t.Fatalf("TR-1 violated: expected fail-closed host key error, got jobs=%d err=%v", len(res.Jobs), err)
	}
	if !strings.Contains(err.Error(), "host key verification failed") {
		t.Fatalf("TR-1 expected clear host key diagnostic, got: %v", err)
	}
}

func TestSSHTransportTR2NoCommandOrAliasInjection(t *testing.T) {
	badHosts := []string{
		"",
		"-oProxyCommand=id",
		"-i/etc/passwd",
		"user@-host",
		"host; rm -rf /",
		"host && id",
		"host$(whoami)",
		"host`id`",
		"host\nProxyCommand id",
		"host\x1b[31mred",
		"host/path",
		"a@b@c",
		"@host",
		"user@",
		".",
		"..",
		strings.Repeat("a", maxSSHHostLen+1),
	}
	for _, h := range badHosts {
		if err := ValidateSSHHost(h); err == nil {
			t.Fatalf("TR-2 violated: ValidateSSHHost accepted hostile input %q", h)
		}
		if _, err := BuildSSHArgs(h); err == nil {
			t.Fatalf("TR-2 violated: BuildSSHArgs accepted hostile input %q", h)
		}
		if _, err := NewSSHProvider(h); err == nil {
			t.Fatalf("TR-2 violated: NewSSHProvider accepted hostile input %q", h)
		}
	}

	goodHosts := []string{"prod-1", "ops@10.0.0.5", "deploy@web_01.example.com", "[::1]", "box:22"}
	for _, h := range goodHosts {
		args, err := BuildSSHArgs(h)
		if err != nil {
			t.Fatalf("BuildSSHArgs rejected valid host %q: %v", h, err)
		}
		n := len(args)
		if n < 3 || args[n-3] != "--" || args[n-2] != h || args[n-1] != sshRemoteCoreCommand {
			t.Fatalf("TR-2 violated: expected trailing [--, %q, %q], got %v", h, sshRemoteCoreCommand, args)
		}
		fbArgs, err := BuildSSHFallbackArgs(h)
		if err != nil {
			t.Fatalf("BuildSSHFallbackArgs rejected valid host %q: %v", h, err)
		}
		fn := len(fbArgs)
		if fn < 3 || fbArgs[fn-3] != "--" || fbArgs[fn-2] != h || fbArgs[fn-1] != sshRemoteFallbackCommand {
			t.Fatalf("TR-2 violated: expected fallback trailing [--, %q, %q], got %v", h, sshRemoteFallbackCommand, fbArgs)
		}
	}
}

func TestSSHTransportTR3TimeoutAndOversizedRejectNeverTruncatedParse(t *testing.T) {
	// 1. Slow/dead host cancels cleanly within ProviderLoader timeout.
	slow, err := NewSSHProvider("slow-box")
	if err != nil {
		t.Fatal(err)
	}
	slow.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		<-ctx.Done()
		return nil, false, "", -1, ctx.Err()
	}
	loader := NewProviderLoader([]JobProvider{slow})
	start := time.Now()
	tCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	res := loader.Load(tCtx)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("TR-3 violated: slow host stalled loader for %v", elapsed)
	}
	if len(res.Statuses) != 1 || res.Statuses[0].Err == nil {
		t.Fatalf("TR-3 expected timeout error status, got %+v", res.Statuses)
	}

	// 2. Oversized stdout is REJECTED outright, never truncated-and-parsed.
	big, err := NewSSHProvider("big-box")
	if err != nil {
		t.Fatal(err)
	}
	validBlob, err := EncodeDumpEnvelope(DumpEnvelope{
		SchemaVersion: CurrentDumpSchemaVersion,
		HostTimeZone:  "UTC",
		Jobs:          []JobSpec{},
	})
	if err != nil {
		t.Fatal(err)
	}
	big.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		// Even if the prefix looks like valid JSON, truncated=true MUST fail.
		return validBlob, true, "", 0, nil
	}
	if _, err := big.ListJobs(context.Background()); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("TR-3 violated: oversized output must be rejected, got err=%v", err)
	}

	// Also verify DecodeDumpEnvelope directly rejects >4 MiB payloads.
	huge := make([]byte, maxDumpJSONBytes+1)
	for i := range huge {
		huge[i] = ' '
	}
	if _, err := DecodeDumpEnvelope(huge); err == nil {
		t.Fatal("TR-3 violated: DecodeDumpEnvelope accepted >4 MiB payload")
	}
}

func TestSSHTransportTR4PartialFailureRetentionAndWarningCap(t *testing.T) {
	localCron := &stubNamedProvider{
		name: "cron",
		jobs: []JobSpec{{ID: "local-1", Title: "local job", Schedule: NewNoneSchedule()}},
	}

	var hostBFail atomic.Bool
	hostA, _ := NewSSHProvider("host-a")
	hostA.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		manyWarns := make([]string, 30)
		for i := range manyWarns {
			manyWarns[i] = fmt.Sprintf("warn-%d \x1b[31mred\x1b[0m", i)
		}
		blob, err := EncodeDumpEnvelope(DumpEnvelope{
			SchemaVersion: CurrentDumpSchemaVersion,
			HostTimeZone:  "UTC",
			Jobs: []JobSpec{{
				SchemaVersion: CurrentJobSpecSchemaVersion,
				ID:            "a1",
				Source:        "cron",
				Title:         "host-a backup",
				Schedule:      mustCron(t, "0 3 * * *", "UTC"),
			}},
			Warnings: manyWarns,
		})
		return blob, false, "", 0, err
	}

	hostB, _ := NewSSHProvider("host-b")
	hostB.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		if hostBFail.Load() {
			return nil, false, "ssh: connect to host host-b port 22: Connection refused\n", 255, errors.New("exit status 255")
		}
		blob, err := EncodeDumpEnvelope(DumpEnvelope{
			SchemaVersion: CurrentDumpSchemaVersion,
			HostTimeZone:  "UTC",
			Jobs: []JobSpec{{
				SchemaVersion: CurrentJobSpecSchemaVersion,
				ID:            "b1",
				Source:        "cron",
				Title:         "host-b sync",
				Schedule:      mustCron(t, "0 4 * * *", "UTC"),
			}},
		})
		return blob, false, "", 0, err
	}

	loader := NewProviderLoader([]JobProvider{localCron, hostA, hostB})
	first := loader.Load(context.Background())
	if len(first.Jobs) != 3 {
		t.Fatalf("expected 3 initial jobs (local + host-a + host-b), got %d", len(first.Jobs))
	}
	// Verify warnings from host-a are ANSI-sanitized and capped with suppressed count.
	var hostAStatus ProviderStatus
	for _, st := range first.Statuses {
		if st.Name == "ssh:host-a" {
			hostAStatus = st
		}
	}
	if len(hostAStatus.Warnings) != maxProviderWarnings+1 {
		t.Fatalf("TR-4 expected %d capped warnings (+suppressed), got %d", maxProviderWarnings+1, len(hostAStatus.Warnings))
	}
	for _, w := range hostAStatus.Warnings {
		if strings.Contains(w, "\x1b") {
			t.Fatalf("TR-4 unsanitized ANSI escape in warning: %q", w)
		}
	}

	// Now fail host-b on reload: local and host-a must refresh normally while host-b retains stale b1.
	hostBFail.Store(true)
	localCron.jobs = []JobSpec{{ID: "local-2", Title: "local refreshed", Schedule: NewNoneSchedule()}}
	second := loader.Load(context.Background())
	merged := MergeReloadJobs(first.Jobs, second)
	seen := make(map[JobKey]bool, len(merged))
	for _, j := range merged {
		seen[j.Key()] = true
	}
	if !seen[JobKey{Source: "cron", ID: "local-2"}] {
		t.Fatalf("TR-4 expected refreshed local-2, got %v", seen)
	}
	if !seen[JobKey{Source: "ssh:host-a", ID: "cron:a1"}] {
		t.Fatalf("TR-4 expected healthy host-a job, got %v", seen)
	}
	if !seen[JobKey{Source: "ssh:host-b", ID: "cron:b1"}] {
		t.Fatalf("TR-4 expected stale host-b job retained on partial failure, got %v", seen)
	}
}

func TestSSHTransportTR5SchemaSkewAndMalformedDumpRejected(t *testing.T) {
	badPayloads := []struct {
		name string
		body string
	}{
		{"empty", ""},
		{"not_json", "Warning: MOTD banner\nnot json"},
		{"schema_0", `{"schema_version":0,"jobs":[]}`},
		{"schema_2", `{"schema_version":2,"jobs":[]}`},
		{"missing_jobs", `{"schema_version":1}`},
		{"null_jobs", `{"schema_version":1,"jobs":null}`},
		{"unknown_job_field", `{"schema_version":1,"jobs":[{"schema_version":1,"id":"a","source":"cron","title":"t","schedule":{"kind":"none"},"extra":true}]}`},
		{"trailing_garbage", `{"schema_version":1,"jobs":[]} {}`},
		{"dup_key", `{"schema_version":1,"schema_version":2,"jobs":[]}`},
		{"dup_key_case_folded", `{"schema_version":999,"Schema_Version":1,"jobs":[]}`},
		{"local_host_tz", `{"schema_version":1,"host_timezone":"Local","jobs":[]}`},
		{"invalid_host_tz", `{"schema_version":1,"host_timezone":"Mars/Olympus","jobs":[]}`},
		{"bad_job_schema", `{"schema_version":1,"jobs":[{"schema_version":99,"id":"a","source":"cron","title":"t","schedule":{"kind":"none"}}]}`},
		{"job_local_tz", `{"schema_version":1,"jobs":[{"schema_version":1,"id":"a","source":"cron","title":"t","timezone":"Local","schedule":{"kind":"none"}}]}`},
	}
	for _, tc := range badPayloads {
		p, _ := NewSSHProvider("skew-box")
		payload := []byte(tc.body)
		p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
			return payload, false, "", 0, nil
		}
		if res, err := p.ListJobs(context.Background()); err == nil || len(res.Jobs) != 0 {
			t.Fatalf("TR-5 violated (%s): expected rejection, got jobs=%d err=%v", tc.name, len(res.Jobs), err)
		}
	}

	// Missing remote binary diagnostic check.
	missingBin, _ := NewSSHProvider("nobin-box")
	missingBin.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		return nil, false, "bash: line 1: crolendar: command not found\n", 127, errors.New("exit status 127")
	}
	if _, err := missingBin.ListJobs(context.Background()); err == nil || !strings.Contains(err.Error(), "crolendar binary not found") {
		t.Fatalf("expected clear missing-binary diagnostic, got: %v", err)
	}

	// IN-3 forward compatibility: unknown top-level envelope fields from newer probes
	// are ignored rather than failing the decode, while missing proposals summary maps
	// to ProposalsSummaryUnknown (never 0).
	fwd, _ := NewSSHProvider("future-box")
	fwd.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		return []byte(`{"schema_version":1,"jobs":[],"future_envelope_field":{"v":2}}`), false, "", 0, nil
	}
	res, err := fwd.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("IN-3 expected unknown top-level envelope field to be ignored, got err=%v", err)
	}
	if res.Proposals == nil || res.Proposals.State != ProposalsSummaryUnknown {
		t.Fatalf("IN-3 expected ProposalsSummaryUnknown when proposals field is omitted, got %#v", res.Proposals)
	}
}

func TestSSHTransportTR6HostNamespacedIdentityNoCollisions(t *testing.T) {
	identicalDump := func(t *testing.T) []byte {
		t.Helper()
		blob, err := EncodeDumpEnvelope(DumpEnvelope{
			SchemaVersion: CurrentDumpSchemaVersion,
			HostTimeZone:  "UTC",
			Jobs: []JobSpec{
				{
					SchemaVersion: CurrentJobSpecSchemaVersion,
					ID:            "same-id",
					Source:        "cron",
					Title:         "nightly backup",
					Schedule:      mustCron(t, "0 2 * * *", "UTC"),
				},
				{
					SchemaVersion: CurrentJobSpecSchemaVersion,
					ID:            "same-id",
					Source:        "systemd",
					Title:         "nightly.timer",
					Schedule:      mustCron(t, "0 2 * * *", "UTC"),
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return blob
	}(t)

	h1, _ := NewSSHProvider("box-alpha")
	h2, _ := NewSSHProvider("box-beta")
	h1.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		return identicalDump, false, "", 0, nil
	}
	h2.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		return identicalDump, false, "", 0, nil
	}

	res := NewProviderLoader([]JobProvider{h1, h2}).Load(context.Background())
	if len(res.Jobs) != 4 {
		t.Fatalf("TR-6 violated: expected 4 distinct namespaced jobs across 2 hosts x 2 sources, got %d", len(res.Jobs))
	}
	keys := make(map[JobKey]bool, len(res.Jobs))
	for _, j := range res.Jobs {
		if len(j.ID) > maxJobKeyBytes || len(j.Source) > maxJobKeyBytes {
			t.Fatalf("TR-6 key exceeds 256-byte invariant: %+v", j.Key())
		}
		if keys[j.Key()] {
			t.Fatalf("TR-6 duplicate JobKey: %+v", j.Key())
		}
		keys[j.Key()] = true
	}
	for _, want := range []JobKey{
		{Source: "ssh:box-alpha", ID: "cron:same-id"},
		{Source: "ssh:box-alpha", ID: "systemd:same-id"},
		{Source: "ssh:box-beta", ID: "cron:same-id"},
		{Source: "ssh:box-beta", ID: "systemd:same-id"},
	} {
		if !keys[want] {
			t.Fatalf("TR-6 missing expected namespaced key %+v in %v", want, keys)
		}
	}
}

func TestSSHTransportTR7RemoteTimezonePreservedUnderDecisionB(t *testing.T) {
	berlinLoc, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skipf("tzdata unavailable: %v", err)
	}

	// Build a remote dump on a simulated Europe/Berlin host containing:
	// (1) a cron job with NO CRON_TZ (inherits remote host TZ = Europe/Berlin)
	// (2) a timezone-less OnCalendar timer (inherits remote host TZ = Europe/Berlin)
	// (3) a mixed-rule OnCalendar timer (explicit UTC + local Europe/Berlin)
	// (4) a cron job with explicit CRON_TZ=UTC (stays UTC)
	cronJobs := ParseCrontab(strings.Join([]string{
		"0 9 * * * /usr/bin/berlin-local-cron",
		"CRON_TZ=UTC",
		"0 9 * * * /usr/bin/utc-explicit-cron",
	}, "\n"))
	calLocal, _, err := NewCalendarSchedule([]string{"*-*-* 08:00:00"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	calMixed, _, err := NewCalendarSchedule([]string{"*-*-* 00:00:00 UTC", "*-*-* 06:00:00"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	remoteJobs := append(cronJobs,
		JobSpec{
			SchemaVersion: CurrentJobSpecSchemaVersion,
			ID:            "user:berlin-local.timer",
			Source:        "systemd",
			Title:         "berlin-local.timer",
			Schedule:      calLocal,
		},
		JobSpec{
			SchemaVersion: CurrentJobSpecSchemaVersion,
			ID:            "user:mixed.timer",
			Source:        "systemd",
			Title:         "mixed.timer",
			Schedule:      calMixed,
		},
	)

	env, err := BuildDumpEnvelope(ProviderLoadResult{Jobs: remoteJobs}, "Europe/Berlin", time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	blob, err := EncodeDumpEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}

	p, _ := NewSSHProvider("berlin-box")
	p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		return blob, false, "", 0, nil
	}
	res, err := p.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("ListJobs failed: %v", err)
	}

	// Query in summer (2026-06-15, CEST = UTC+2) regardless of viewer's time.Local!
	dayStart := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)
	dayEnd := dayStart.Add(24 * time.Hour)
	byTitle := make(map[string]JobSpec, len(res.Jobs))
	for _, j := range res.Jobs {
		byTitle[j.Title] = j
	}

	// 1. Berlin local cron 09:00 CEST == 07:00 UTC
	if occs := byTitle["/usr/bin/berlin-local-cron"].OccurrencesInRange(dayStart, dayEnd); len(occs) != 1 || !occs[0].Equal(time.Date(2026, 6, 15, 9, 0, 0, 0, berlinLoc)) {
		t.Fatalf("TR-7 berlin-local-cron expected 09:00 CEST (07:00 UTC), got %v", occs)
	}
	// 1b. Remote crontab with explicit CRON_TZ=Local must normalize to Europe/Berlin (not fail DecodeDumpEnvelope).
	localCron := ParseCrontab("CRON_TZ=Local\n0 9 * * * /usr/bin/explicit-local-cron\n")
	envLocal, err := BuildDumpEnvelope(ProviderLoadResult{Jobs: localCron}, "Europe/Berlin", time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	blobLocal, err := EncodeDumpEnvelope(envLocal)
	if err != nil {
		t.Fatalf("EncodeDumpEnvelope(CRON_TZ=Local) failed: %v", err)
	}
	decodedLocal, err := DecodeDumpEnvelope(blobLocal)
	if err != nil {
		t.Fatalf("DecodeDumpEnvelope(CRON_TZ=Local) failed: %v", err)
	}
	if len(decodedLocal.Jobs) != 1 || decodedLocal.Jobs[0].TimeZone != "Europe/Berlin" {
		t.Fatalf("expected CRON_TZ=Local normalized to Europe/Berlin, got %+v", decodedLocal.Jobs)
	}
	if occs := decodedLocal.Jobs[0].OccurrencesInRange(dayStart, dayEnd); len(occs) != 1 || !occs[0].Equal(time.Date(2026, 6, 15, 9, 0, 0, 0, berlinLoc)) {
		t.Fatalf("TR-7 CRON_TZ=Local expected 09:00 CEST, got %v", occs)
	}
	// 2. Explicit UTC cron 09:00 UTC
	if occs := byTitle["/usr/bin/utc-explicit-cron"].OccurrencesInRange(dayStart, dayEnd); len(occs) != 1 || !occs[0].Equal(time.Date(2026, 6, 15, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("TR-7 utc-explicit-cron expected 09:00 UTC, got %v", occs)
	}
	// 3. Berlin local OnCalendar 08:00 CEST == 06:00 UTC
	if occs := byTitle["berlin-local.timer"].OccurrencesInRange(dayStart, dayEnd); len(occs) != 1 || !occs[0].Equal(time.Date(2026, 6, 15, 8, 0, 0, 0, berlinLoc)) {
		t.Fatalf("TR-7 berlin-local.timer expected 08:00 CEST (06:00 UTC), got %v", occs)
	}
	// 4. Mixed OnCalendar: 00:00 UTC AND 06:00 CEST (04:00 UTC)
	mixedOccs := byTitle["mixed.timer"].OccurrencesInRange(dayStart, dayEnd)
	want0 := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)
	want1 := time.Date(2026, 6, 15, 6, 0, 0, 0, berlinLoc)
	if len(mixedOccs) != 2 || !mixedOccs[0].Equal(want0) || !mixedOccs[1].Equal(want1) {
		t.Fatalf("TR-7 mixed.timer expected [00:00 UTC, 06:00 CEST (04:00 UTC)], got %v", mixedOccs)
	}
}

func TestSSHTransportTR8BatchModeNoInteractivePrompt(t *testing.T) {
	args, err := BuildSSHArgs("secure-box")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, must := range []string{"BatchMode=yes", "RequestTTY=no", "ClearAllForwardings=yes", "ForwardAgent=no", "ForwardX11=no", " -T ", " -n "} {
		if !strings.Contains(joined, must) {
			t.Fatalf("TR-8 violated: missing %q in ssh args %v", must, args)
		}
	}

	p, _ := NewSSHProvider("secure-box")
	p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
		return nil, false, "Permission denied (publickey,password).\n", 255, errors.New("exit status 255")
	}
	_, err = p.ListJobs(context.Background())
	if err == nil || !strings.Contains(err.Error(), "non-interactive SSH authentication failed") {
		t.Fatalf("TR-8 expected clear non-interactive auth failure, got: %v", err)
	}
}

func TestSSHTransportTR9ConcurrentPerHostIsolation(t *testing.T) {
	const numHosts = 6
	providers := make([]JobProvider, 0, numHosts)
	for i := 0; i < numHosts; i++ {
		idx := i
		p, err := NewSSHProvider(fmt.Sprintf("node-%d", idx))
		if err != nil {
			t.Fatal(err)
		}
		p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
			if idx == 0 {
				// One dead/hanging node must not block or poison nodes 1..5.
				<-ctx.Done()
				return nil, false, "", -1, ctx.Err()
			}
			blob, err := EncodeDumpEnvelope(DumpEnvelope{
				SchemaVersion: CurrentDumpSchemaVersion,
				HostTimeZone:  "UTC",
				Jobs: []JobSpec{{
					SchemaVersion: CurrentJobSpecSchemaVersion,
					ID:            fmt.Sprintf("job-%d", idx),
					Source:        "cron",
					Title:         fmt.Sprintf("work-%d", idx),
					Schedule:      mustCron(t, "0 1 * * *", "UTC"),
				}},
			})
			return blob, false, "", 0, err
		}
		providers = append(providers, p)
	}

	loader := NewProviderLoader(providers)

	var wg sync.WaitGroup
	for round := 0; round < 3; round++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tCtx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
			defer cancel()
			res := loader.Load(tCtx)
			if len(res.Statuses) != numHosts {
				t.Errorf("TR-9 expected %d statuses, got %d", numHosts, len(res.Statuses))
			}
		}()
	}
	wg.Wait()

	finalCtx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	final := loader.Load(finalCtx)
	if len(final.Jobs) != numHosts-1 {
		t.Fatalf("TR-9 expected %d healthy remote jobs despite 1 dead node, got %d", numHosts-1, len(final.Jobs))
	}
}

func TestRunDumpDemoRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := RunDump(context.Background(), nil, true, &buf); err != nil {
		t.Fatalf("RunDump(--demo) failed: %v", err)
	}
	env, err := DecodeDumpEnvelope(buf.Bytes())
	if err != nil {
		t.Fatalf("DecodeDumpEnvelope failed: %v", err)
	}
	if env.SchemaVersion != CurrentDumpSchemaVersion {
		t.Fatalf("expected schema_version=%d, got %d", CurrentDumpSchemaVersion, env.SchemaVersion)
	}
	if len(env.Jobs) != len(DemoJobs()) {
		t.Fatalf("expected %d demo jobs, got %d", len(DemoJobs()), len(env.Jobs))
	}
	// Ensure re-marshaling every dumped job succeeds under strict wire contract.
	for _, j := range env.Jobs {
		if _, err := json.Marshal(j); err != nil {
			t.Fatalf("dumped job %q failed MarshalJSON: %v", j.ID, err)
		}
	}
}

func TestProviderLoaderAggregateTotalJobCap(t *testing.T) {
	makeBulk := func(name string, n int) *stubNamedProvider {
		jobs := make([]JobSpec, n)
		for i := 0; i < n; i++ {
			jobs[i] = JobSpec{
				SchemaVersion: CurrentJobSpecSchemaVersion,
				ID:            fmt.Sprintf("j-%d", i),
				Title:         "bulk",
				Schedule:      NewNoneSchedule(),
			}
		}
		return &stubNamedProvider{name: name, jobs: jobs}
	}
	loader := NewProviderLoader([]JobProvider{
		makeBulk("h1", 4000),
		makeBulk("h2", 4000),
		makeBulk("h3", 4000),
	})
	res := loader.Load(context.Background())
	if len(res.Jobs) != maxTotalLoadedJobs {
		t.Fatalf("expected aggregate job cap %d, got %d", maxTotalLoadedJobs, len(res.Jobs))
	}
	foundWarn := false
	for _, st := range res.Statuses {
		for _, w := range st.Warnings {
			if strings.Contains(w, "total job cap") {
				foundWarn = true
			}
		}
	}
	if !foundWarn {
		t.Fatalf("expected total job cap warning in statuses, got %+v", res.Statuses)
	}
}

func TestSSHTransportCoreFirstFallbackAndNoCrolendar(t *testing.T) {
	validPayload, err := EncodeDumpEnvelope(DumpEnvelope{
		SchemaVersion: CurrentDumpSchemaVersion,
		HostTimeZone:  "UTC",
		Jobs: []JobSpec{{
			SchemaVersion: CurrentJobSpecSchemaVersion,
			ID:            "nightly",
			Source:        "cron",
			Title:         "nightly backup",
			Schedule:      mustCron(t, "0 2 * * *", "UTC"),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Core-only remote: succeeds on first call ("crolendar-core --dump"), zero fallback calls.
	t.Run("core_only_single_call", func(t *testing.T) {
		p, err := NewSSHProvider("core-host")
		if err != nil {
			t.Fatal(err)
		}
		var seenCmds []string
		p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
			seenCmds = append(seenCmds, args[len(args)-1])
			return validPayload, false, "", 0, nil
		}
		res, err := p.ListJobs(context.Background())
		if err != nil || len(res.Jobs) != 1 {
			t.Fatalf("expected 1 job from core-only host, got len=%d err=%v", len(res.Jobs), err)
		}
		if len(seenCmds) != 1 || seenCmds[0] != "crolendar-core --dump" {
			t.Fatalf("expected single core probe call, got %v", seenCmds)
		}
	})

	// 2. Full-only remote: exit 127 on crolendar-core falls back to crolendar --dump.
	t.Run("full_only_fallback_on_127", func(t *testing.T) {
		p, err := NewSSHProvider("full-host")
		if err != nil {
			t.Fatal(err)
		}
		var seenCmds []string
		p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
			cmd := args[len(args)-1]
			seenCmds = append(seenCmds, cmd)
			if cmd == "crolendar-core --dump" {
				return nil, false, "sh: 1: crolendar-core: not found\n", 127, errors.New("exit status 127")
			}
			return validPayload, false, "", 0, nil
		}
		res, err := p.ListJobs(context.Background())
		if err != nil || len(res.Jobs) != 1 {
			t.Fatalf("expected fallback to succeed with 1 job, got len=%d err=%v", len(res.Jobs), err)
		}
		if len(seenCmds) != 2 || seenCmds[0] != "crolendar-core --dump" || seenCmds[1] != "crolendar --dump" {
			t.Fatalf("expected [core, full] command sequence, got %v", seenCmds)
		}
	})

	// 3. Neither installed: both return 127 -> classified SSHTestNoCrolendar ("no-crolendar").
	t.Run("neither_installed_classified_no_crolendar", func(t *testing.T) {
		var seenCmds []string
		res := testSSHHostWithRunner(context.Background(), "bare-host", func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
			cmd := args[len(args)-1]
			seenCmds = append(seenCmds, cmd)
			return nil, false, fmt.Sprintf("sh: 1: %s: not found\n", strings.Fields(cmd)[0]), 127, errors.New("exit status 127")
		})
		if res.Kind != SSHTestNoCrolendar {
			t.Fatalf("expected SSHTestNoCrolendar, got kind=%q summary=%q err=%v", res.Kind, res.Summary, res.Err)
		}
		if len(seenCmds) != 2 || seenCmds[0] != "crolendar-core --dump" || seenCmds[1] != "crolendar --dump" {
			t.Fatalf("expected both binaries tried, got %v", seenCmds)
		}
	})

	// 4. Non-127 failures NEVER trigger fallback (fail closed in 1 call).
	noFallbackCases := []struct {
		name      string
		truncated bool
		stderr    string
		exitCode  int
		runErr    error
		wantKind  SSHTestKind
	}{
		{"host_key_255", false, "Host key verification failed.\n", 255, errors.New("exit status 255"), SSHTestHostKey},
		{"auth_failed_255", false, "Permission denied (publickey).\n", 255, errors.New("exit status 255"), SSHTestAuthFailed},
		{"unreachable_255", false, "Connection refused\n", 255, errors.New("exit status 255"), SSHTestUnreachable},
		{"core_runtime_err_1", false, "crolendar-core dump error: boom\n", 1, errors.New("exit status 1"), SSHTestFailed},
		{"core_not_found_runtime_err_1", false, "crolendar-core error: kubeconfig context prod not found\n", 1, errors.New("exit status 1"), SSHTestFailed},
		{"oversized_truncated", true, "", 127, errors.New("exit status 127"), SSHTestBadOutput},
	}
	for _, tc := range noFallbackCases {
		t.Run("no_fallback_"+tc.name, func(t *testing.T) {
			calls := 0
			res := testSSHHostWithRunner(context.Background(), "edge-host", func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
				calls++
				return nil, tc.truncated, tc.stderr, tc.exitCode, tc.runErr
			})
			if calls != 1 {
				t.Fatalf("%s: expected 1 call without fallback, got %d", tc.name, calls)
			}
			if res.Kind != tc.wantKind {
				t.Fatalf("%s: expected kind=%q, got %q (err=%v)", tc.name, tc.wantKind, res.Kind, res.Err)
			}
		})
	}

	// 5. Fallback honors remaining ctx deadline without hanging.
	t.Run("fallback_honors_timeout_no_hang", func(t *testing.T) {
		p, _ := NewSSHProvider("slow-fallback")
		calls := 0
		p.runner = func(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
			calls++
			if calls == 1 {
				return nil, false, "sh: crolendar-core: not found", 127, errors.New("exit status 127")
			}
			<-ctx.Done()
			return nil, false, "", -1, ctx.Err()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := p.ListJobs(ctx)
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("fallback hung past ctx deadline: %v", elapsed)
		}
		if ClassifySSHErrorKind(err) != SSHTestTimeout {
			t.Fatalf("expected SSHTestTimeout, got kind=%q err=%v", ClassifySSHErrorKind(err), err)
		}
	})
}
