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
	if capRes.SkippedCount != 25 || len(capRes.Warnings) == 0 {
		t.Fatalf("expected truncation warning + exact SkippedCount=25, got skipped=%d warns=%v", capRes.SkippedCount, capRes.Warnings)
	}
}

func TestPhase5_3A_AtProviderRealSubprocessTruncationAndNeverInvokesAtC(t *testing.T) {
	// 1. Package-wide AST guard (Decision A3): scan every non-test .go file in
	//    internal/core, resolve os/exec imports/aliases, positively verify that
	//    provider_at.go ONLY invokes CommandContext(ctx, "atq") with zero extra
	//    args, and ensure no file invokes "at" or "-c".
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	atExecCalls := 0
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		execAliases := make(map[string]bool)
		for _, imp := range f.Imports {
			if strings.Trim(imp.Path.Value, `"`) == "os/exec" {
				if imp.Name != nil {
					execAliases[imp.Name.Name] = true
				} else {
					execAliases["exec"] = true
				}
			}
		}
		if len(execAliases) == 0 {
			continue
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
			recv, ok := sel.X.(*ast.Ident)
			if !ok || !execAliases[recv.Name] {
				return true
			}
			cmdArgIdx := 0
			if sel.Sel.Name == "CommandContext" {
				cmdArgIdx = 1
			}
			if name == "provider_at.go" {
				atExecCalls++
				if sel.Sel.Name != "CommandContext" || len(call.Args) != 2 {
					t.Fatalf("Decision A3: provider_at.go must only call CommandContext(ctx, \"atq\") with zero extra args, got %d args", len(call.Args))
				}
				lit, ok := call.Args[cmdArgIdx].(*ast.BasicLit)
				if !ok || strings.Trim(lit.Value, `"`) != "atq" {
					t.Fatalf("Decision A3: provider_at.go invoked non-atq command: %v", call.Args[cmdArgIdx])
				}
			}
			if len(call.Args) > cmdArgIdx {
				if lit, ok := call.Args[cmdArgIdx].(*ast.BasicLit); ok && strings.Trim(lit.Value, `"`) == "at" {
					t.Fatalf("Decision A3: %s invokes forbidden 'at' command", name)
				}
			}
			return true
		})
	}
	if atExecCalls != 1 {
		t.Fatalf("Decision A3: expected exactly 1 exec.CommandContext call in provider_at.go, found %d", atExecCalls)
	}

	// 2. Weekday mismatch, year-0, and bad-username rejection.
	badSamples := strings.Join([]string{
		"1\tMon Dec 22 09:15:00 2026 a jvm",  // 2026-12-22 is Tuesday, not Monday!
		"2\t0000-01-01 00:00 a jvm",          // pre-1970 / zero-year
		"3\t2026-12-22 09:15 a root/evil",    // invalid username charset
		"4\tTue Dec 22 09:15:00 2026 a good", // valid
	}, "\n")
	validJobs, warns := ParseAtqOutputWithWarnings(badSamples, time.UTC)
	if len(validJobs) != 1 || validJobs[0].ID != "at:4" || len(warns) != 3 {
		t.Fatalf("expected only at:4 valid with 3 warnings for weekday/year/user, got jobs=%+v warns=%v", validJobs, warns)
	}

	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub skipped on Windows")
	}

	// 3. Real subprocess drills: missing binary, empty queue + LC_ALL=C, bounded stderr, stdout overflow.
	origPath := os.Getenv("PATH")
	emptyPathDir := t.TempDir()
	t.Setenv("PATH", emptyPathDir)
	if res, err := NewAtProvider().ListJobs(context.Background()); err != nil || !res.Unavailable {
		t.Fatalf("expected Unavailable=true when atq absent from PATH, got res=%+v err=%v", res, err)
	}

	binDir := t.TempDir()
	stub := filepath.Join(binDir, "atq")
	// Empty queue + verify LC_ALL=C is set in child environment.
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nif [ \"$LC_ALL\" != \"C\" ]; then echo \"bad LC_ALL=$LC_ALL\" >&2; exit 2; fi\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+origPath)
	if res, err := NewAtProvider().ListJobs(context.Background()); err != nil || res.Unavailable || len(res.Jobs) != 0 {
		t.Fatalf("expected 0 jobs and Unavailable=false for empty atq with LC_ALL=C, got res=%+v err=%v", res, err)
	}

	// Non-zero exit with >1024B stderr must be sanitized and bounded <=512B in returned error.
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nprintf '%0*d\\n' 1200 1 >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAtProvider().ListJobs(context.Background()); err == nil || len(err.Error()) > 560 {
		t.Fatalf("expected bounded <=512B stderr error from failing atq, got len=%d err=%v", len(fmt.Sprint(err)), err)
	}

	// Real subprocess truncation guard: stdout > maxAtqBytes must return error.
	script := "#!/bin/sh\nawk 'BEGIN { for (i = 1; i <= 20000; i++) printf \"%d\\tTue Dec 22 09:15:00 2026 a jvm\\n\", i }'\n"
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("awk not installed")
	}
	if _, err := NewAtProvider().ListJobs(context.Background()); err == nil || !strings.Contains(err.Error(), "512 KiB") {
		t.Fatalf("expected 512 KiB stdout overflow refusal from real atq stub, got err=%v", err)
	}
}

func TestFreeBSD_AtqHeaderUnixDateDoneQueueAndSecretOwner(t *testing.T) {
	const ownerCanary = "ghp_FreeBSDAtOwner123456"
	sample := strings.Join([]string{
		"Date\t\t\t\tOwner\t\tQueue\tJob#",
		"Fri Dec 25 16:00:00 UTC 2026\troot\t\tc\t1",
		"Fri Dec 25 16:05:00 UTC 2026\toperator\tc(done)\t2",
		"Fri Dec 25 16:10:00 UTC 2026\t???\t\ta\t3",
		"19:00:00 2026-12-25\tdeploy\tE\t4",
		"Fri Dec 25 16:15:00 UTC 2026\tcom.example." + ownerCanary + "\tc\t5",
		// Mismatched weekday (2026-12-25 is Friday, not Monday) must be rejected:
		"Mon Dec 25 16:20:00 UTC 2026\troot\t\tc\t6",
	}, "\n")

	p := NewAtProvider()
	p.locFn = func() *time.Location { return time.UTC }
	p.runCmd = func(ctx context.Context) (string, bool, error) {
		return sample, false, nil
	}
	res, err := p.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("FreeBSD AtProvider.ListJobs failed: %v", err)
	}
	if len(res.Jobs) != 5 {
		t.Fatalf("expected 5 parsed FreeBSD atq jobs, got %d (warns=%v, jobs=%+v)", len(res.Jobs), res.Warnings, res.Jobs)
	}
	if res.SkippedCount != 1 {
		t.Fatalf("expected SkippedCount=1 (mismatched weekday only, header skipped cleanly), got %d (warns=%v)", res.SkippedCount, res.Warnings)
	}

	byID := make(map[string]JobSpec, len(res.Jobs))
	for _, j := range res.Jobs {
		byID[j.ID] = j
	}
	j1 := byID["at:1"]
	if j1.Schedule.Kind != ScheduleOnce || j1.NextRun == nil || !j1.NextRun.Equal(time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)) {
		t.Fatalf("at:1 unexpected schedule: %+v", j1)
	}
	if j1.Owner != "root" || j1.Title != "at job #1 (queue c)" {
		t.Fatalf("at:1 unexpected metadata: %+v", j1)
	}

	// Done job must NOT be armed (ScheduleNone, NextRun == nil).
	j2 := byID["at:2"]
	if j2.Schedule.Kind != ScheduleNone || j2.NextRun != nil || j2.Title != "at job #2 (done)" || j2.ScheduleLabel != "at · done 2026-12-25 16:05 (queue c)" {
		t.Fatalf("at:2 done job must not be armed: %+v", j2)
	}

	// Unknown UID ("???") mapped cleanly to "unknown".
	if byID["at:3"].Owner != "unknown" {
		t.Fatalf("at:3 expected Owner=unknown, got %q", byID["at:3"].Owner)
	}
	// Compact BSD format.
	if byID["at:4"].NextRun == nil || !byID["at:4"].NextRun.Equal(time.Date(2026, 12, 25, 19, 0, 0, 0, time.UTC)) {
		t.Fatalf("at:4 compact BSD format unexpected: %+v", byID["at:4"])
	}
	// Secret-shaped owner hashed.
	j5 := byID["at:5"]
	if strings.Contains(j5.Owner, ownerCanary) || !strings.HasPrefix(j5.Owner, "owner#") {
		t.Fatalf("at:5 secret owner leaked or not hashed: %q", j5.Owner)
	}
}

func FuzzParseAtqOutput(f *testing.F) {
	f.Add("42\tTue Dec 22 09:15:00 2026 a jvm\n")
	f.Add("7\tWed Dec  2 14:30:05 2026 = root\n")
	f.Add("108\t2026-12-23 08:00 b ops\n")
	f.Add("Date\t\t\t\tOwner\t\tQueue\tJob#\nFri Dec 25 16:00:00 UTC 2026\troot\t\tc\t1\nFri Dec 25 16:05:00 UTC 2026\toperator\tc(done)\t2\n")
	f.Add("19:00:00 2026-12-25\troot\tc\t87\n")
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
