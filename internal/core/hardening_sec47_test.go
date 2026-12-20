package core

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSubprocessEnvPinsCLocaleWithoutMutatingProcessEnv(t *testing.T) {
	t.Setenv("LC_ALL", "fr_FR.UTF-8")
	t.Setenv("LC_MESSAGES", "de_DE.UTF-8")
	t.Setenv("LANGUAGE", "fr:de")
	t.Setenv("LANG", "es_ES.UTF-8")

	env := subprocessEnvWithCLocale()
	if os.Getenv("LC_ALL") != "fr_FR.UTF-8" {
		t.Fatalf("subprocessEnvWithCLocale mutated process-global LC_ALL: %q", os.Getenv("LC_ALL"))
	}

	got := make(map[string]string)
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if k == "LC_ALL" || k == "LANG" || k == "LC_MESSAGES" || k == "LANGUAGE" {
			got[k] = v
		}
	}
	if got["LC_ALL"] != "C" || got["LANG"] != "C" {
		t.Fatalf("expected LC_ALL=C and LANG=C in child env, got %v", got)
	}
	if _, has := got["LC_MESSAGES"]; has {
		t.Fatalf("expected LC_MESSAGES stripped from child env, got %v", got)
	}
	if _, has := got["LANGUAGE"]; has {
		t.Fatalf("expected LANGUAGE stripped from child env, got %v", got)
	}

	// Live subprocess drill on Unix: under LC_ALL=fr_FR.UTF-8, stub crontab emits English
	// "no crontab for user" only when LC_ALL=C is passed to child env (else French stderr).
	if runtime.GOOS != "windows" {
		binDir := t.TempDir()
		stub := `#!/bin/sh
if [ "${LC_ALL:-}" = "C" ]; then
  echo "no crontab for tester" >&2
  exit 1
fi
echo "aucune crontab pour tester" >&2
exit 1
`
		if err := os.WriteFile(filepath.Join(binDir, "crontab"), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
		raw, unavail, err := readSystemCrontab(context.Background())
		if err != nil || unavail || raw != "" {
			t.Fatalf("expected LC_ALL=C child env to classify empty crontab cleanly under fr_FR parent locale, got raw=%q unavail=%v err=%v", raw, unavail, err)
		}
	}
}

func TestOwnJobsUPG0664Warning0666RefusalAndOver1MiBCap(t *testing.T) {
	dir := privateTempDir(t)
	now := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)

	if runtime.GOOS != "windows" {
		// 1. 0664 own-group (UPG umask 0002) loads cleanly WITH a warning.
		upgPath := filepath.Join(dir, "upg-jobs.json")
		payload := `{"schema_version":1,"host_timezone":"UTC","jobs":[{"schema_version":1,"id":"upg-1","source":"crolendar","title":"UPG Job","timezone":"UTC","schedule":{"kind":"cron","cron_expr":"0 6 * * *","timezone":"UTC"}}]}`
		if err := os.WriteFile(upgPath, []byte(payload), 0o664); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(upgPath, 0o664); err != nil {
			t.Fatal(err)
		}
		jobs, skipped, warns := LoadOwnJobs(upgPath, now)
		if len(jobs) != 1 || skipped != 0 || jobs[0].ID != "upg-1" {
			t.Fatalf("expected 0664 UPG jobs.json to load, got jobs=%d skipped=%d warns=%v", len(jobs), skipped, warns)
		}
		foundGW := false
		for _, w := range warns {
			if strings.Contains(w, "group-writable") {
				foundGW = true
			}
		}
		if !foundGW {
			t.Fatalf("expected group-writable warning for 0664 UPG jobs.json, got warns=%v", warns)
		}

		// 2. 0666 world-writable is STILL hard-refused.
		if err := os.Chmod(upgPath, 0o666); err != nil {
			t.Fatal(err)
		}
		wwJobs, _, wwWarns := LoadOwnJobs(upgPath, now)
		if len(wwJobs) != 0 || len(wwWarns) == 0 || !strings.Contains(strings.Join(wwWarns, " "), "world-writable") {
			t.Fatalf("expected 0666 world-writable jobs.json refused, got jobs=%d warns=%v", len(wwJobs), wwWarns)
		}
	}

	// 3. Valid >1 MiB (<4 MiB) jobs.json loads cleanly (was previously capped at 1 MiB).
	largePath := filepath.Join(dir, "large-jobs.json")
	var b strings.Builder
	b.WriteString(`{"schema_version":1,"host_timezone":"UTC","jobs":[`)
	// ~1500 jobs x ~850 bytes each ~= 1.27 MiB (> 1 MiB config cap, < 4 MiB own-jobs cap).
	padTitle := strings.Repeat("a", 700)
	for i := 0; i < 1500; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"schema_version":1,"id":"big-%04d","source":"crolendar","title":"%s-%04d","timezone":"UTC","schedule":{"kind":"cron","cron_expr":"0 1 * * *","timezone":"UTC"}}`, i, padTitle, i)
	}
	b.WriteString(`]}`)
	if b.Len() <= maxConfigBytes || b.Len() >= maxOwnJobsFileBytes {
		t.Fatalf("expected test fixture size between 1 MiB and 4 MiB, got %d bytes", b.Len())
	}
	if err := os.WriteFile(largePath, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	bigJobs, bigSkip, bigWarns := LoadOwnJobs(largePath, now)
	if len(bigJobs) != 1500 || bigSkip != 0 || len(bigWarns) != 0 {
		t.Fatalf("expected >1 MiB valid jobs.json to load all 1500 jobs cleanly, got len=%d skip=%d warns=%v", len(bigJobs), bigSkip, bigWarns)
	}
}

func TestDemoJobsNonPanicAndCommonFlagValidation(t *testing.T) {
	jobs := DemoJobs()
	if len(jobs) == 0 {
		t.Fatal("expected non-empty DemoJobs")
	}
	for _, j := range jobs {
		if j.Schedule.Kind != ScheduleCron {
			t.Fatalf("expected valid cron schedule for demo job %q, got %q", j.ID, j.Schedule.Kind)
		}
	}

	if _, err := ValidateCommonDumpFlags("invalid-scope", "", false); err == nil {
		t.Fatal("expected ValidateCommonDumpFlags to reject invalid systemd scope")
	}
	if _, err := ValidateCommonDumpFlags("auto", "bad context with spaces", false); err == nil {
		t.Fatal("expected ValidateCommonDumpFlags to reject invalid kube context")
	}
	if _, err := ValidateCommonDumpFlags("auto", "prod", true); err == nil {
		t.Fatal("expected ValidateCommonDumpFlags to reject --demo + --kube-context")
	}
	if ctx, err := ValidateCommonDumpFlags("user", "  prod-cluster  ", false); err != nil || ctx != "prod-cluster" {
		t.Fatalf("expected valid trimmed kube context, got ctx=%q err=%v", ctx, err)
	}
}
