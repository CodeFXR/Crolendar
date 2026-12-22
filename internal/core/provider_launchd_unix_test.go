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

func TestPhase5_3B_M1_StreamingDirCapSymlinkedDirsAndPartialAutoDisappearance(t *testing.T) {
	tmp := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. M-1 streaming directory enumeration cap: directory with >maxLaunchdDirEntries (2000)
	//    entries MUST stop enumerating at 2000 (never enumerating all 2200 entries),
	//    report truncation warning, and increment SkippedCount.
	hugeDir := filepath.Join(tmp, "HugeDir")
	if err := os.MkdirAll(hugeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	const totalEntries = maxLaunchdDirEntries + 200
	for i := 0; i < totalEntries; i++ {
		if err := os.WriteFile(filepath.Join(hugeDir, fmt.Sprintf("e%05d.txt", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pHuge := NewLaunchdProvider([]string{hugeDir})
	hugeRes, err := pHuge.ListJobs(ctx)
	if err != nil {
		t.Fatalf("hugeDir scan failed: %v", err)
	}
	pHuge.mu.Lock()
	enumerated := pHuge.lastEntriesEnumerated
	pHuge.mu.Unlock()
	if enumerated != maxLaunchdDirEntries {
		t.Fatalf("M-1: expected streaming enumeration to stop at %d entries, got %d", maxLaunchdDirEntries, enumerated)
	}
	if hugeRes.SkippedCount < 1 || !strings.Contains(strings.Join(hugeRes.Warnings, "\n"), "truncated directory scan") {
		t.Fatalf("M-1: expected truncation warning and SkippedCount>=1, got skipped=%d warns=%v", hugeRes.SkippedCount, hugeRes.Warnings)
	}

	// Exact-cap directory (== maxLaunchdDirEntries) MUST NOT falsely report truncation!
	exactDir := filepath.Join(tmp, "ExactDir")
	if err := os.MkdirAll(exactDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxLaunchdDirEntries; i++ {
		if err := os.WriteFile(filepath.Join(exactDir, fmt.Sprintf("x%05d.txt", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	exactRes, err := NewLaunchdProvider([]string{exactDir}).ListJobs(ctx)
	if err != nil {
		t.Fatalf("exactDir scan failed: %v", err)
	}
	if exactRes.SkippedCount != 0 || len(exactRes.Warnings) != 0 {
		t.Fatalf("M-1 exact-cap directory must not falsely report truncation, got skipped=%d warns=%v", exactRes.SkippedCount, exactRes.Warnings)
	}

	// 2. M-1 symlinked auto-discovery dir pointing at a populated dir MUST be refused
	//    (never scanned under nominal scope) AND its warning preserved even when Unavailable=true.
	realTarget := filepath.Join(tmp, "RealTarget")
	if err := os.MkdirAll(realTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	validPlist := `<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key><string>com.example.sneaky</string><key>StartInterval</key><integer>60</integer></dict></plist>`
	if err := os.WriteFile(filepath.Join(realTarget, "com.example.sneaky.plist"), []byte(validPlist), 0o600); err != nil {
		t.Fatal(err)
	}
	symAutoDir := filepath.Join(tmp, "SymlinkedLaunchAgents")
	if err := os.Symlink(realTarget, symAutoDir); err != nil {
		t.Fatal(err)
	}
	pAutoSym := NewLaunchdProvider(nil)
	pAutoSym.defaultDirs = func() []LaunchdDir {
		return []LaunchdDir{{Path: symAutoDir, Scope: "user-agent"}}
	}
	symRes, err := pAutoSym.ListJobs(ctx)
	if err != nil {
		t.Fatalf("symlinked auto dir should warn and return Unavailable=true, got err=%v", err)
	}
	if !symRes.Unavailable || len(symRes.Jobs) != 0 || !strings.Contains(strings.Join(symRes.Warnings, "\n"), "symlink") {
		t.Fatalf("M-1: symlinked auto-discovery dir must be refused with warning preserved, got res=%+v", symRes)
	}

	// Explicit --launchd-dir pointing to a symlink MUST also fail closed (no path echo).
	if _, err := NewLaunchdProvider([]string{symAutoDir}).ListJobs(ctx); err == nil || !strings.Contains(err.Error(), "symlink") || strings.Contains(err.Error(), symAutoDir) {
		t.Fatalf("M-1/M-2: symlinked explicit dir must fail closed without echoing path, got err=%v", err)
	}

	// 3. Low (DeepSeek F6): Single auto-discovery directory disappearing while another
	//    remains MUST emit an explicit warning, preserved across CarryOverStateFrom.
	dirA := filepath.Join(tmp, "AutoUser")
	dirB := filepath.Join(tmp, "AutoGlobal")
	if err := os.MkdirAll(dirA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dirB, 0o755); err != nil {
		t.Fatal(err)
	}
	pMulti := NewLaunchdProvider(nil)
	pMulti.defaultDirs = func() []LaunchdDir {
		return []LaunchdDir{{Path: dirA, Scope: "user-agent"}, {Path: dirB, Scope: "global-agent"}}
	}
	if _, err := pMulti.ListJobs(ctx); err != nil {
		t.Fatalf("initial multi-dir auto scan failed: %v", err)
	}
	if err := os.RemoveAll(dirA); err != nil {
		t.Fatal(err)
	}
	pRebuilt := NewLaunchdProvider(nil)
	pRebuilt.defaultDirs = pMulti.defaultDirs
	pRebuilt.CarryOverStateFrom(pMulti)
	resLostOne, err := pRebuilt.ListJobs(ctx)
	if err != nil {
		t.Fatalf("partial auto dir loss should warn non-fatally while dirB remains, got err=%v", err)
	}
	if !strings.Contains(strings.Join(resLostOne.Warnings, "\n"), "no longer exists (previously readable)") {
		t.Fatalf("expected warning when previously readable user-agent dir disappeared, got warns=%v", resLostOne.Warnings)
	}
}
