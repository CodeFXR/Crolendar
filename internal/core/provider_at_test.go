package core

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPhase5_3A_AtProviderParsingGNUISORunningQueueAndHistoryNotCovered(t *testing.T) {
	sample := strings.Join([]string{
		"42\tTue Dec 22 09:15:00 2026 a jvm",
		"7\tWed Dec  2 14:30:05 2026 = root",
		"108\t2026-12-23 08:00 b ops",
		"109\t2026-12-24 23:59:59 c deploy",
		"not-a-number\tTue Dec 22 09:15:00 2026 a jvm",
		"0\t2026-12-22 09:15 a jvm",
		"55\t2026-12-22 09:15 badqueue jvm",
		"99\t\x1b[31mhostile\x1b[0m line",
		"",
	}, "\n")

	p := NewAtProvider()
	p.locFn = func() *time.Location { return time.UTC }
	p.runCmd = func(ctx context.Context) (string, bool, error) {
		return sample, false, nil
	}

	res, err := p.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("AtProvider.ListJobs failed: %v", err)
	}
	if res.Unavailable {
		t.Fatalf("expected Unavailable=false")
	}
	if len(res.Jobs) != 4 {
		t.Fatalf("expected 4 valid at jobs, got %d: %+v", len(res.Jobs), res.Jobs)
	}
	if res.SkippedCount != 4 {
		t.Fatalf("expected SkippedCount=4, got %d (warnings=%v)", res.SkippedCount, res.Warnings)
	}

	byID := make(map[string]JobSpec, len(res.Jobs))
	for _, j := range res.Jobs {
		byID[j.ID] = j
		if !j.HistoryNotCovered {
			t.Fatalf("Decision A3: at job %s must set HistoryNotCovered=true", j.ID)
		}
		if j.Schedule.Kind != ScheduleOnce || len(j.Schedule.Instants) != 1 {
			t.Fatalf("at job %s expected ScheduleOnce with 1 instant, got %+v", j.ID, j.Schedule)
		}
	}

	j42 := byID["at:42"]
	want42 := time.Date(2026, time.December, 22, 9, 15, 0, 0, time.UTC)
	if j42.NextRun == nil || !j42.NextRun.Equal(want42) {
		t.Fatalf("at:42 NextRun=%v want %v", j42.NextRun, want42)
	}
	if j42.Title != "at job #42 (queue a)" || j42.Owner != "jvm" {
		t.Fatalf("at:42 Title=%q Owner=%q", j42.Title, j42.Owner)
	}
	if j42.ScheduleLabel != "at · once 2026-12-22 09:15 (queue a)" {
		t.Fatalf("at:42 ScheduleLabel=%q", j42.ScheduleLabel)
	}

	j7 := byID["at:7"]
	want7 := time.Date(2026, time.December, 2, 14, 30, 5, 0, time.UTC)
	if j7.NextRun == nil || !j7.NextRun.Equal(want7) {
		t.Fatalf("at:7 NextRun=%v want %v", j7.NextRun, want7)
	}
	if j7.Title != "at job #7 (running)" || !strings.Contains(j7.ScheduleLabel, "at · running 2026-12-02 14:30 (queue =)") {
		t.Fatalf("at:7 unexpected running metadata: Title=%q ScheduleLabel=%q", j7.Title, j7.ScheduleLabel)
	}

	j108 := byID["at:108"]
	if j108.NextRun == nil || !j108.NextRun.Equal(time.Date(2026, time.December, 23, 8, 0, 0, 0, time.UTC)) {
		t.Fatalf("at:108 NextRun=%v", j108.NextRun)
	}
	j109 := byID["at:109"]
	if j109.NextRun == nil || !j109.NextRun.Equal(time.Date(2026, time.December, 24, 23, 59, 59, 0, time.UTC)) {
		t.Fatalf("at:109 NextRun=%v", j109.NextRun)
	}
}

func TestPhase5_3A_AtProviderUnavailableEverSucceededCarryOverCapAndErrors(t *testing.T) {
	// 1. Initial missing atq -> Unavailable=true, err=nil.
	present := false
	p := NewAtProvider()
	p.locFn = func() *time.Location { return time.UTC }
	p.runCmd = func(ctx context.Context) (string, bool, error) {
		if !present {
			return "", true, nil
		}
		return "1\t2026-12-22 09:15 a jvm\n", false, nil
	}
	res1, err := p.ListJobs(context.Background())
	if err != nil || !res1.Unavailable {
		t.Fatalf("expected Unavailable=true on initial missing atq, got res=%+v err=%v", res1, err)
	}

	// 2. Becomes available -> succeeds and latches everSucceeded.
	present = true
	res2, err := p.ListJobs(context.Background())
	if err != nil || res2.Unavailable || len(res2.Jobs) != 1 {
		t.Fatalf("expected 1 job when atq available, got res=%+v err=%v", res2, err)
	}

	// 3. Disappears later -> fails loudly instead of silently returning Unavailable=true.
	present = false
	res3, err := p.ListJobs(context.Background())
	if err == nil || res3.Unavailable || !strings.Contains(err.Error(), "previously available") {
		t.Fatalf("disappearance after success must error loudly, got res=%+v err=%v", res3, err)
	}

	// 4. CarryOverStateFrom preserves everSucceeded across RebuildProviders.
	rebuilt := NewAtProvider()
	rebuilt.runCmd = p.runCmd
	rebuilt.CarryOverStateFrom(p)
	if res4, err := rebuilt.ListJobs(context.Background()); err == nil || res4.Unavailable {
		t.Fatalf("rebuilt AtProvider must preserve everSucceeded guard, got res=%+v err=%v", res4, err)
	}

	// 5. Non-zero exit / error surfaces loudly.
	pErr := NewAtProvider()
	pErr.runCmd = func(ctx context.Context) (string, bool, error) {
		return "", false, errors.New("atq failed: permission denied")
	}
	if _, err := pErr.ListJobs(context.Background()); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("expected atq failure error, got %v", err)
	}

	// 6. Cap-before-work at maxAtJobs (1000).
	var b strings.Builder
	for i := 1; i <= maxAtJobs+25; i++ {
		fmt.Fprintf(&b, "%d\t2026-12-22 09:15 a jvm\n", i)
	}
	pCap := NewAtProvider()
	pCap.locFn = func() *time.Location { return time.UTC }
	pCap.runCmd = func(ctx context.Context) (string, bool, error) {
		return b.String(), false, nil
	}
	capRes, err := pCap.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("cap test failed: %v", err)
	}
	if len(capRes.Jobs) != maxAtJobs {
		t.Fatalf("expected exactly %d jobs at cap, got %d", maxAtJobs, len(capRes.Jobs))
	}
	if capRes.SkippedCount == 0 || len(capRes.Warnings) == 0 {
		t.Fatalf("expected truncation warning + SkippedCount>0, got skipped=%d warns=%v", capRes.SkippedCount, capRes.Warnings)
	}
}

func TestPhase5_3A_AtProviderRealSubprocessTruncationAndNeverInvokesAtC(t *testing.T) {
	// 1. Static AST guard (Decision A3): provider_at.go must ONLY invoke "atq",
	//    NEVER "at" or "-c".
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "provider_at.go", nil, 0)
	if err != nil {
		t.Fatalf("parse provider_at.go: %v", err)
	}
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "Command" && sel.Sel.Name != "CommandContext") {
			return true
		}
		for _, arg := range call.Args {
			if lit, ok := arg.(*ast.BasicLit); ok {
				val := strings.Trim(lit.Value, `"`)
				if val == "at" || val == "-c" {
					t.Fatalf("Decision A3 violation: provider_at.go invokes forbidden command/flag %q", val)
				}
			}
		}
		return true
	})

	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub skipped on Windows")
	}

	// 2. Real subprocess truncation guard: stdout > maxAtqBytes must return error,
	//    never silently truncate.
	binDir := t.TempDir()
	stub := filepath.Join(binDir, "atq")
	script := "#!/bin/sh\nawk 'BEGIN { for (i = 1; i <= 20000; i++) printf \"%d\\tTue Dec 22 09:15:00 2026 a jvm\\n\", i }'\n"
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("awk not installed")
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	if _, err := NewAtProvider().ListJobs(context.Background()); err == nil || !strings.Contains(err.Error(), "512 KiB") {
		t.Fatalf("expected 512 KiB stdout overflow refusal from real atq stub, got err=%v", err)
	}
}

func FuzzParseAtqOutput(f *testing.F) {
	f.Add("42\tTue Dec 22 09:15:00 2026 a jvm\n")
	f.Add("7\tWed Dec  2 14:30:05 2026 = root\n")
	f.Add("108\t2026-12-23 08:00 b ops\n")
	f.Add("bad\tline\n")
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 64*1024 {
			return
		}
		jobs, _ := ParseAtqOutputWithWarnings(input, time.UTC)
		for _, j := range jobs {
			if _, err := j.MarshalJSON(); err != nil {
				t.Fatalf("at JobSpec failed MarshalJSON: %v (job=%+v)", err, j)
			}
		}
	})
}
