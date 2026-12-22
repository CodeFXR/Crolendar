//go:build unix

package core

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPhase5_3A_AnacronProviderSecuritySymlinkFIFOUnreadableSpoolAndCapBeforeWork(t *testing.T) {
	tmp := t.TempDir()

	// 1. Symlinked anacrontab must be refused.
	realTab := filepath.Join(tmp, "real.anacrontab")
	if err := os.WriteFile(realTab, []byte("1 5 daily /bin/true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symTab := filepath.Join(tmp, "sym.anacrontab")
	if err := os.Symlink(realTab, symTab); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAnacronProvider(symTab, tmp).ListJobs(context.Background()); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected symlinked anacrontab refusal, got err=%v", err)
	}

	// 2. FIFO as anacrontab must be refused without blocking.
	fifoTab := filepath.Join(tmp, "fifo.anacrontab")
	if err := syscall.Mkfifo(fifoTab, 0o600); err != nil {
		t.Fatalf("mkfifo failed: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := NewAnacronProvider(fifoTab, tmp).ListJobs(ctx); err == nil || !strings.Contains(strings.ToLower(err.Error()), "non-regular") {
		t.Fatalf("expected non-regular refusal on FIFO anacrontab without hang, got err=%v", err)
	}

	// 3. Symlinked spool file and FIFO spool file must be refused cleanly with warning,
	//    without hanging or failing the whole load.
	spoolDir := filepath.Join(tmp, "spool")
	if err := os.MkdirAll(spoolDir, 0o755); err != nil {
		t.Fatal(err)
	}
	targetSpool := filepath.Join(tmp, "outside")
	if err := os.WriteFile(targetSpool, []byte("20260101\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetSpool, filepath.Join(spoolDir, "symjob")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(spoolDir, "fifojob"), 0o600); err != nil {
		t.Fatal(err)
	}
	tab2 := filepath.Join(tmp, "tab2")
	if err := os.WriteFile(tab2, []byte("1 5 symjob /bin/true\n1 5 fifojob /bin/true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p2 := NewAnacronProvider(tab2, spoolDir)
	p2.nowFn = func() time.Time { return time.Date(2026, 2, 15, 10, 0, 0, 0, time.UTC) }
	res2, err := p2.ListJobs(ctx)
	if err != nil {
		t.Fatalf("hostile spool files must warn non-fatally, got err=%v", err)
	}
	if len(res2.Jobs) != 2 {
		t.Fatalf("expected 2 jobs with hostile spool fallback, got %d", len(res2.Jobs))
	}
	for _, j := range res2.Jobs {
		if j.LastRun != nil {
			t.Fatalf("hostile spool for %s must not populate LastRun: %+v", j.ID, j.LastRun)
		}
		if !strings.Contains(j.ScheduleLabel, "spool unreadable") {
			t.Fatalf("expected spool unreadable label for %s, got %q", j.ID, j.ScheduleLabel)
		}
	}
	if len(res2.Warnings) < 2 {
		t.Fatalf("expected warnings for symlink + FIFO spool files, got %v", res2.Warnings)
	}

	// 4. Cap-before-work: >500 entries stops at 500 BEFORE touching entry #501's symlink spool!
	capSpool := filepath.Join(tmp, "cap-spool")
	if err := os.MkdirAll(capSpool, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetSpool, filepath.Join(capSpool, "job501")); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for i := 1; i <= maxAnacronJobs+5; i++ {
		fmt.Fprintf(&b, "1 5 job%03d /bin/true\n", i)
	}
	capTab := filepath.Join(tmp, "cap.anacrontab")
	if err := os.WriteFile(capTab, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	capRes, err := NewAnacronProvider(capTab, capSpool).ListJobs(ctx)
	if err != nil {
		t.Fatalf("cap test failed: %v", err)
	}
	if len(capRes.Jobs) != maxAnacronJobs {
		t.Fatalf("expected exactly %d jobs at cap, got %d", maxAnacronJobs, len(capRes.Jobs))
	}
	if capRes.SkippedCount != 5 {
		t.Fatalf("expected SkippedCount=5 for 5 entries beyond cap, got %d", capRes.SkippedCount)
	}
	for _, w := range capRes.Warnings {
		if strings.Contains(w, "job501") {
			t.Fatalf("cap-before-work violated: probed spool for entry past cap: %v", capRes.Warnings)
		}
	}

	// 5. Unreadable spool permission denied emits warning alongside spool unreadable label.
	if os.Geteuid() != 0 {
		permSpool := filepath.Join(tmp, "perm-spool")
		if err := os.MkdirAll(permSpool, 0o755); err != nil {
			t.Fatal(err)
		}
		locked := filepath.Join(permSpool, "locked.job")
		if err := os.WriteFile(locked, []byte("20260101\n"), 0o000); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(locked, 0o600)
		permTab := filepath.Join(tmp, "perm.anacrontab")
		if err := os.WriteFile(permTab, []byte("1 5 locked.job /bin/true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		permRes, err := NewAnacronProvider(permTab, permSpool).ListJobs(ctx)
		if err != nil || len(permRes.Jobs) != 1 {
			t.Fatalf("expected 1 job on EACCES spool, got res=%+v err=%v", permRes, err)
		}
		if !strings.Contains(strings.Join(permRes.Warnings, "\n"), "permission denied") {
			t.Fatalf("expected permission denied warning for 0000 spool file, got %v", permRes.Warnings)
		}
	}
}
