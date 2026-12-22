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

func TestPhase5_3B_LaunchdProviderSymlinkFIFOOversizedAndCapBeforeWork(t *testing.T) {
	tmp := t.TempDir()
	dir := filepath.Join(tmp, "LaunchAgents")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	validPlist := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>com.example.ok</string><key>StartInterval</key><integer>60</integer></dict></plist>`
	outside := filepath.Join(tmp, "outside.plist")
	if err := os.WriteFile(outside, []byte(validPlist), 0o600); err != nil {
		t.Fatal(err)
	}
	// 1. Symlinked plist -> non-fatal warning, skipped.
	if err := os.Symlink(outside, filepath.Join(dir, "01-sym.plist")); err != nil {
		t.Fatal(err)
	}
	// 2. FIFO plist -> non-fatal warning, skipped without blocking.
	if err := syscall.Mkfifo(filepath.Join(dir, "02-fifo.plist"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 3. Oversized (>256 KiB) plist -> non-fatal warning, skipped.
	big := strings.Repeat(" ", maxPlistBytes+10)
	if err := os.WriteFile(filepath.Join(dir, "03-big.plist"), []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	// 4. Valid plist still loaded!
	if err := os.WriteFile(filepath.Join(dir, "04-valid.plist"), []byte(validPlist), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	res, err := NewLaunchdProvider([]string{dir}).ListJobs(ctx)
	if err != nil {
		t.Fatalf("hostile plists must warn non-fatally, got err=%v", err)
	}
	if len(res.Jobs) != 1 || res.Jobs[0].Title != "com.example.ok" {
		t.Fatalf("expected only valid plist loaded, got %+v", res.Jobs)
	}
	if res.SkippedCount != 3 || len(res.Warnings) < 3 {
		t.Fatalf("expected SkippedCount=3 and >=3 warnings, got skipped=%d warns=%v", res.SkippedCount, res.Warnings)
	}

	// 5. Cap-before-work: >500 valid plists stops opening files at 500 BEFORE touching #501's symlink!
	capDir := filepath.Join(tmp, "CapAgents")
	if err := os.MkdirAll(capDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= maxLaunchdJobs; i++ {
		body := fmt.Sprintf(`<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key><string>com.example.job%04d</string><key>StartInterval</key><integer>60</integer></dict></plist>`, i)
		if err := os.WriteFile(filepath.Join(capDir, fmt.Sprintf("%04d.plist", i)), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Entry #501..#505 are symlinks; if cap-before-work holds, NONE are opened (zero symlink warnings!).
	for i := maxLaunchdJobs + 1; i <= maxLaunchdJobs+5; i++ {
		if err := os.Symlink(outside, filepath.Join(capDir, fmt.Sprintf("%04d.plist", i))); err != nil {
			t.Fatal(err)
		}
	}
	capRes, err := NewLaunchdProvider([]string{capDir}).ListJobs(ctx)
	if err != nil {
		t.Fatalf("cap test failed: %v", err)
	}
	if len(capRes.Jobs) != maxLaunchdJobs || capRes.SkippedCount != 5 {
		t.Fatalf("expected %d jobs and SkippedCount=5, got jobs=%d skipped=%d", maxLaunchdJobs, len(capRes.Jobs), capRes.SkippedCount)
	}
	for _, w := range capRes.Warnings {
		if strings.Contains(w, "symlink") || strings.Contains(w, "0501") {
			t.Fatalf("cap-before-work violated: opened symlink plist past 500-job cap: %v", capRes.Warnings)
		}
	}
}
