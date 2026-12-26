package main

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"
)

func TestCrolendarCoreCLIContract(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, &out, &errBuf); code != 0 {
		t.Fatalf("--version exit=%d stderr=%q", code, errBuf.String())
	}
	if !strings.HasPrefix(out.String(), "crolendar-core ") {
		t.Fatalf("unexpected --version output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run(nil, &out, &errBuf); code != 2 || out.Len() != 0 {
		t.Fatalf("missing --dump expected exit=2 with empty stdout, got code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"mcp"}, &out, &errBuf); code != 2 || out.Len() != 0 {
		t.Fatalf("mcp subcommand must be rejected by crolendar-core: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--dump", "--kube-context", "prod"}, &out, &errBuf); code != 2 || out.Len() != 0 {
		t.Fatalf("--kube-context must be rejected by host-local crolendar-core: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--dump", "--kubeconfig", "/tmp/kc"}, &out, &errBuf); code != 2 || out.Len() != 0 {
		t.Fatalf("--kubeconfig must be rejected by host-local crolendar-core: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--dump", "--systemd", "invalid-scope"}, &out, &errBuf); code != 1 || out.Len() != 0 {
		t.Fatalf("invalid --systemd expected exit=1, got code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
}

func TestCrolendarCoreBuildInfoNoTUIOrMCPOrK8s(t *testing.T) {
	binDir := t.TempDir()
	coreBin := filepath.Join(binDir, "crolendar-core")
	if runtime.GOOS == "windows" {
		coreBin += ".exe"
	}
	cmd := exec.Command("go", "build", "-trimpath", "-o", coreBin, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build crolendar-core: %v\n%s", err, string(out))
	}

	info, err := buildinfo.ReadFile(coreBin)
	if err != nil {
		t.Fatalf("buildinfo.ReadFile(%s) failed: %v", coreBin, err)
	}
	forbidden := []string{"charmbracelet", "bubbletea", "lipgloss", "bubbles", "modelcontextprotocol", "k8s.io/client-go", "k8s.io/api", "k8s.io/apimachinery", "golang.org/x/crypto"}
	for _, dep := range info.Deps {
		lower := strings.ToLower(dep.Path)
		for _, bad := range forbidden {
			if strings.Contains(lower, bad) {
				t.Fatalf("crolendar-core build info contains forbidden module %q", dep.Path)
			}
		}
	}

	listCmd := exec.Command("go", "list", "-f", `{{join .Deps "\n"}}`, ".")
	listOut, err := listCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list deps failed: %v\n%s", err, string(listOut))
	}
	for _, pkg := range strings.Split(string(listOut), "\n") {
		lower := strings.ToLower(strings.TrimSpace(pkg))
		for _, bad := range append(forbidden, "github.com/codefxr/crolendar/internal/tui", "github.com/codefxr/crolendar/internal/mcp", "github.com/codefxr/crolendar/internal/k8s", "github.com/codefxr/crolendar/internal/sshinit", "github.com/codefxr/crolendar/internal/signing") {
			if strings.Contains(lower, bad) {
				t.Fatalf("crolendar-core package deps contain forbidden package %q", pkg)
			}
		}
	}
}

var generatedAtRe = regexp.MustCompile(`"generated_at":"[^"]+"`)

func normalizeDumpTimestamp(b []byte) []byte {
	return generatedAtRe.ReplaceAll(b, []byte(`"generated_at":"<FIXED>"`))
}

func TestCrolendarCoreDumpByteIdenticalWithJournalAndTransportDrills(t *testing.T) {
	binDir := t.TempDir()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	coreBin := filepath.Join(binDir, "crolendar-core"+ext)
	fullBin := filepath.Join(binDir, "crolendar"+ext)

	for _, target := range []struct {
		out string
		pkg string
	}{
		{coreBin, "."},
		{fullBin, "../crolendar"},
	} {
		cmd := exec.Command("go", "build", "-trimpath", "-o", target.out, target.pkg)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("failed to build %s: %v\n%s", target.out, err, string(out))
		}
	}

	// 1. Cross-platform --demo --dump byte-identical check.
	coreDemo, err := exec.Command(coreBin, "--dump", "--demo").Output()
	if err != nil {
		t.Fatalf("crolendar-core --dump --demo failed: %v", err)
	}
	fullDemo, err := exec.Command(fullBin, "--dump", "--demo").Output()
	if err != nil {
		t.Fatalf("crolendar --dump --demo failed: %v", err)
	}
	if !bytes.Equal(normalizeDumpTimestamp(coreDemo), normalizeDumpTimestamp(fullDemo)) {
		t.Fatalf("--demo --dump mismatch between crolendar-core and crolendar:\ncore=%s\nfull=%s", coreDemo, fullDemo)
	}

	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fixture harness skipped on Windows")
	}

	// 2. Full fixture host (13 jobs: 6 cron + 4 systemd with live journal runs + 3 own jobs).
	fixDir := t.TempDir()
	xdgDir := filepath.Join(fixDir, "xdg")
	cfgDir := filepath.Join(xdgDir, "crolendar")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}

	crontabPath := filepath.Join(fixDir, "fixture.crontab")
	crontabData := strings.Join([]string{
		"CRON_TZ=UTC",
		"15 2 * * * /usr/local/bin/db-backup",
		"30 6 * * 1-5 /usr/local/bin/weekday-sync",
		"0 */6 * * * /usr/local/bin/cache-warm",
		"CRON_TZ=America/New_York",
		"45 8 * * * /usr/local/bin/ny-open",
		"0 12 1,15 * * /usr/local/bin/bi-monthly",
		"5 23 * * 0 /usr/local/bin/sunday-audit",
		"",
	}, "\n")
	if err := os.WriteFile(crontabPath, []byte(crontabData), 0o600); err != nil {
		t.Fatal(err)
	}

	jobsPath := filepath.Join(cfgDir, "jobs.json")
	ownJobsJSON := `{
  "schema_version": 1,
  "host_timezone": "UTC",
  "jobs": [
    {"schema_version":1,"id":"own-utc","source":"crolendar","title":"Own UTC Sweep","timezone":"UTC","schedule":{"kind":"cron","cron_expr":"20 4 * * *","timezone":"UTC"}},
    {"schema_version":1,"id":"own-berlin","source":"crolendar","title":"Own Berlin Report","timezone":"Europe/Berlin","schedule":{"kind":"cron","cron_expr":"0 9 * * *","timezone":"Europe/Berlin"}},
    {"schema_version":1,"id":"own-paused","source":"crolendar","title":"Own Suspended Job","timezone":"UTC","suspended":true,"schedule":{"kind":"cron","cron_expr":"0 1 * * *","timezone":"UTC"}}
  ]
}
`
	if err := os.WriteFile(jobsPath, []byte(ownJobsJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Deterministic stub systemctl + journalctl + crontab for remote host emulation.
	stubBin := filepath.Join(fixDir, "stub-bin")
	if err := os.MkdirAll(stubBin, 0o755); err != nil {
		t.Fatal(err)
	}
	startUS := time.Now().UTC().Add(-10 * time.Minute).UnixMicro()
	endUS := startUS + 350_000 // 350ms

	systemctlScript := `#!/bin/sh
if [ "$1" = "--user" ]; then
  shift
fi
case "$1" in
  list-timers)
    printf '[{"unit":"alpha.timer","activates":"alpha.service","next":1767225600000000},{"unit":"beta.timer","activates":"beta.service","next":1767229200000000},{"unit":"gamma.timer","activates":"gamma.service","next":1767232800000000},{"unit":"delta.timer","activates":"delta.service","next":1767236400000000}]\n'
    exit 0
    ;;
  show)
    cat <<'EOF'
Id=alpha.timer
Unit=alpha.service
ActiveState=active
TimersCalendar={ OnCalendar=*-*-* 03:10:00 UTC ; next_elapse=n/a }
TimersMonotonic=
NextElapseUSecRealtime=0
Description=Alpha Timer

Id=beta.timer
Unit=beta.service
ActiveState=active
TimersCalendar={ OnCalendar=Mon..Fri *-*-* 07:30:00 America/New_York ; next_elapse=n/a }
TimersMonotonic=
NextElapseUSecRealtime=0
Description=Beta Timer

Id=gamma.timer
Unit=gamma.service
ActiveState=active
TimersCalendar={ OnCalendar=*-*-01 00:05:00 UTC ; next_elapse=n/a }
TimersMonotonic=
NextElapseUSecRealtime=0
Description=Gamma Timer

Id=delta.timer
Unit=delta.service
ActiveState=active
TimersCalendar={ OnCalendar=hourly ; next_elapse=n/a }
TimersMonotonic=
NextElapseUSecRealtime=0
Description=Delta Timer
EOF
    exit 0
    ;;
esac
exit 1
`
	if err := os.WriteFile(filepath.Join(stubBin, "systemctl"), []byte(systemctlScript), 0o755); err != nil {
		t.Fatal(err)
	}

	curUID := os.Getuid()
	journalScript := fmt.Sprintf(`#!/bin/sh
printf '{"MESSAGE_ID":"7d4958e842da4a758f6c1cdc7b36dcc5","USER_UNIT":"alpha.service","INVOCATION_ID":"inv-alpha-1","_COMM":"systemd","_UID":"%d","_PID":"100","_SYSTEMD_UNIT":"user@%d.service","_SYSTEMD_USER_UNIT":"init.scope","__REALTIME_TIMESTAMP":"%d","__MONOTONIC_TIMESTAMP":"1000000","_BOOT_ID":"boot1"}\n'
printf '{"MESSAGE_ID":"39f53479d3a045ac8e11786248231fbf","USER_UNIT":"alpha.service","INVOCATION_ID":"inv-alpha-1","JOB_RESULT":"done","_COMM":"systemd","_UID":"%d","_PID":"100","_SYSTEMD_UNIT":"user@%d.service","_SYSTEMD_USER_UNIT":"init.scope","__REALTIME_TIMESTAMP":"%d","__MONOTONIC_TIMESTAMP":"1350000","_BOOT_ID":"boot1"}\n'
exit 0
`, curUID, curUID, startUS, curUID, curUID, endUS)
	if err := os.WriteFile(filepath.Join(stubBin, "journalctl"), []byte(journalScript), 0o755); err != nil {
		t.Fatal(err)
	}

	crontabScript := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"-l\" ]; then\n  cat %q\n  exit 0\nfi\nexit 1\n", crontabPath)
	if err := os.WriteFile(filepath.Join(stubBin, "crontab"), []byte(crontabScript), 0o755); err != nil {
		t.Fatal(err)
	}

	// dec-dump-scope: place a kubeconfig with an exec credential plugin in KUBECONFIG
	// and verify neither crolendar-core --dump nor bare crolendar --dump reads it or runs it.
	kubeMarker := filepath.Join(fixDir, "kube-exec-must-not-run.txt")
	kubeStub := filepath.Join(fixDir, "kube-exec-stub.sh")
	if err := os.WriteFile(kubeStub, []byte(fmt.Sprintf("#!/bin/sh\necho ran >> %q\n", kubeMarker)), 0o755); err != nil {
		t.Fatal(err)
	}
	kubeConfigFile := filepath.Join(fixDir, "remote.kubeconfig")
	kubeYAML := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: remote-ctx
clusters:
- name: c1
  cluster:
    server: https://127.0.0.1:1
    insecure-skip-tls-verify: true
contexts:
- name: remote-ctx
  context:
    cluster: c1
    user: u1
users:
- name: u1
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: %s
      interactiveMode: Never
`, kubeStub)
	if err := os.WriteFile(kubeConfigFile, []byte(kubeYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	baseEnv := []string{
		"PATH=" + stubBin + ":/usr/bin:/bin",
		"HOME=" + fixDir,
		"XDG_CONFIG_HOME=" + xdgDir,
		"KUBECONFIG=" + kubeConfigFile,
		"TZ=UTC",
	}

	dumpArgs := []string{"--dump", "--crontab", crontabPath, "--systemd", "user", "--jobs", jobsPath}
	runBin := func(bin string) []byte {
		c := exec.Command(bin, dumpArgs...)
		c.Env = baseEnv
		var stdout, stderr bytes.Buffer
		c.Stdout = &stdout
		c.Stderr = &stderr
		if err := c.Run(); err != nil {
			t.Fatalf("%s --dump failed: %v\nstderr=%s", bin, err, stderr.String())
		}
		return stdout.Bytes()
	}

	coreOut := runBin(coreBin)
	fullOut := runBin(fullBin)
	if _, statErr := os.Stat(kubeMarker); !os.IsNotExist(statErr) {
		t.Fatalf("host-local --dump must never execute KUBECONFIG exec credential plugin: statErr=%v", statErr)
	}
	if !bytes.Equal(normalizeDumpTimestamp(coreOut), normalizeDumpTimestamp(fullOut)) {
		t.Fatalf("byte-identical dump equivalence failed:\ncore=%s\nfull=%s", coreOut, fullOut)
	}

	localEnv, err := core.DecodeDumpEnvelope(coreOut)
	if err != nil {
		t.Fatalf("DecodeDumpEnvelope(coreOut) failed: %v", err)
	}
	if len(localEnv.Jobs) != 13 {
		t.Fatalf("expected 13 fixture jobs (6 cron + 4 systemd + 3 own), got %d", len(localEnv.Jobs))
	}
	if localEnv.History == nil || localEnv.History.Availability != core.HistoryAvailable {
		t.Fatalf("expected journal enrichment HistoryAvailable in dump, got %+v", localEnv.History)
	}
	foundJournalRun := false
	for _, j := range localEnv.Jobs {
		if j.TargetUnit == "alpha.service" && j.LastRun != nil && j.LastRun.Outcome == core.RunOutcomeSuccess && j.LastRun.Duration == 350*time.Millisecond {
			foundJournalRun = true
		}
	}
	if !foundJournalRun {
		t.Fatalf("expected journal-enriched 350ms success run on alpha.service in dump output")
	}

	// 3. Live SSH transport drills against compiled binaries via PATH-shimmed `ssh`:
	//    (a) core-only remote -> 13/13 occurrence-exact equivalence
	//    (b) full-only remote -> exit-127 fallback -> 13/13 occurrence-exact equivalence
	//    (c) neither installed -> SSHTestNoCrolendar ("no-crolendar"), no hang.
	coreOnlyDir := filepath.Join(fixDir, "remote-core-only")
	fullOnlyDir := filepath.Join(fixDir, "remote-full-only")
	neitherDir := filepath.Join(fixDir, "remote-neither")
	for _, d := range []string{coreOnlyDir, fullOnlyDir, neitherDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(coreBin, filepath.Join(coreOnlyDir, "crolendar-core")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fullBin, filepath.Join(fullOnlyDir, "crolendar")); err != nil {
		t.Fatal(err)
	}

	// Fake `ssh` reads REMOTE_BIN_DIR from env, verifies `-- <host> <cmd>`, and executes
	// the remote command with PATH=$REMOTE_BIN_DIR:<stubBin>:/usr/bin:/bin (using default
	// remote `--dump` with crontab -l, systemctl, journalctl, and XDG jobs.json).
	sshShimDir := filepath.Join(fixDir, "ssh-shim")
	if err := os.MkdirAll(sshShimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sshShimScript := fmt.Sprintf(`#!/bin/sh
cmd=""
for a in "$@"; do
  cmd="$a"
done
case "$cmd" in
  "crolendar-core --dump")
    bin="crolendar-core"
    ;;
  "crolendar --dump")
    bin="crolendar"
    ;;
  *)
    echo "unexpected remote cmd: $cmd" >&2
    exit 2
    ;;
esac
if [ ! -x "$REMOTE_BIN_DIR/$bin" ]; then
  echo "sh: 1: $bin: not found" >&2
  exit 127
fi
exec env PATH="$REMOTE_BIN_DIR:%s:/usr/bin:/bin" HOME=%q XDG_CONFIG_HOME=%q KUBECONFIG=%q TZ=UTC "$REMOTE_BIN_DIR/$bin" --dump --systemd user --anacron off --at off
`, stubBin, fixDir, xdgDir, kubeConfigFile)
	if err := os.WriteFile(filepath.Join(sshShimDir, "ssh"), []byte(sshShimScript), 0o755); err != nil {
		t.Fatal(err)
	}

	origPath := os.Getenv("PATH")
	t.Setenv("PATH", sshShimDir+":"+origPath)

	winStart := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	winEnd := winStart.AddDate(0, 0, 7)

	// Build reference occurrence map from local core engine (keyed by "<source>:<id>").
	wantOccs := make(map[string][]time.Time, len(localEnv.Jobs))
	for _, j := range localEnv.Jobs {
		wantOccs[j.Source+":"+j.ID] = j.OccurrencesInRange(winStart, winEnd)
	}

	verifyRemote13 := func(label, remoteDir string) {
		t.Helper()
		t.Setenv("REMOTE_BIN_DIR", remoteDir)
		p, err := core.NewSSHProvider("prod-" + label)
		if err != nil {
			t.Fatal(err)
		}
		res, err := p.ListJobs(context.Background())
		if err != nil {
			t.Fatalf("%s SSH ListJobs failed: %v", label, err)
		}
		if len(res.Jobs) != 13 {
			t.Fatalf("%s expected 13 remote jobs, got %d", label, len(res.Jobs))
		}
		matched := 0
		for _, rj := range res.Jobs {
			want, ok := wantOccs[rj.ID]
			if !ok {
				t.Fatalf("%s unexpected remote job id %q", label, rj.ID)
			}
			got := rj.OccurrencesInRange(winStart, winEnd)
			if len(got) != len(want) {
				t.Fatalf("%s job %q occurrence count mismatch: got %d want %d", label, rj.ID, len(got), len(want))
			}
			for i := range want {
				if !got[i].Equal(want[i]) {
					t.Fatalf("%s job %q occ[%d] mismatch: got %s want %s", label, rj.ID, i, got[i], want[i])
				}
			}
			matched++
		}
		if matched != 13 {
			t.Fatalf("%s expected 13/13 occurrence-exact matches, got %d/13", label, matched)
		}
	}

	verifyRemote13("core-only", coreOnlyDir)
	verifyRemote13("full-only", fullOnlyDir)

	t.Setenv("REMOTE_BIN_DIR", neitherDir)
	start := time.Now()
	testRes := core.TestSSHHost(context.Background(), "prod-neither")
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("neither-installed probe took too long: %v", elapsed)
	}
	if testRes.Kind != core.SSHTestNoCrolendar {
		t.Fatalf("expected SSHTestNoCrolendar for bare remote, got kind=%q summary=%q err=%v", testRes.Kind, testRes.Summary, testRes.Err)
	}
}

func TestPreV030_DumpCustomProposalsPathNoSplitBrain(t *testing.T) {
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "custom")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	propPath := filepath.Join(cfgDir, "proposals.json")
	k8sOut := filepath.Join(tmp, "job.yaml")
	store, err := core.NewProposalStore(propPath)
	if err != nil {
		t.Fatal(err)
	}
	approver, _ := core.NewHumanApprover("cli")
	p, err := store.Propose(core.ProposeInput{
		Title: "Custom Store K8s Job", Command: "/usr/bin/true", ScheduleKind: core.ScheduleCron, ScheduleExpr: "0 4 * * *", Target: core.ExportTargetK8sYAML, K8sOutputPath: k8sOut, Proposer: "user",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApproveAndExport(context.Background(), approver, p.ID, p.ContentHash, core.ExportOptions{}); err != nil {
		t.Fatal(err)
	}

	// Isolate XDG_CONFIG_HOME to an empty dir so default proposals.json is empty;
	// --proposals <custom> must supply BOTH OwnJobsProvider AND DumpProposalsSummary.
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "empty-xdg"))
	emptyCron := filepath.Join(tmp, "empty.crontab")
	if err := os.WriteFile(emptyCron, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	rc := run([]string{"--dump", "--crontab", emptyCron, "--systemd", "off", "--proposals", propPath}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("crolendar-core --dump --proposals failed rc=%d stderr=%q", rc, stderr.String())
	}
	env, err := core.DecodeDumpEnvelope(stdout.Bytes())
	if err != nil {
		t.Fatalf("DecodeDumpEnvelope failed: %v", err)
	}
	if env.Proposals == nil || env.Proposals.TotalCount != 1 {
		t.Fatalf("expected custom proposals summary TotalCount=1, got %+v", env.Proposals)
	}
	foundOwn := false
	for _, j := range env.Jobs {
		if j.Source == core.OwnJobsSource && j.ID == p.ID {
			foundOwn = true
		}
	}
	if !foundOwn {
		t.Fatalf("expected custom --proposals exported k8s_yaml job to appear in OwnJobsProvider dump jobs (no split-brain), got %+v", env.Jobs)
	}
}

func TestAuditFix_CoreZeroWriteReachability(t *testing.T) {
	// 1. Static AST guard (cmd/crolendar-core direct sources): must never
	// reference security audit emitters, ProposalStore/mutators, or HumanApprover.
	// Combined with the runtime zero-write check below across quarantined stores.
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	forbidden := map[string]bool{
		"SecurityAuditLogger":        true,
		"NewSecurityAuditLogger":     true,
		"DefaultSecurityAuditLogger": true,
		"EmitSecurityAudit":          true,
		"SetAuditLogger":             true,
		"AuditLogger":                true,
		"ProposalStore":              true,
		"NewProposalStore":           true,
		"ListContext":                true,
		"GetContext":                 true,
		"ProposeContext":             true,
		"ApproveContext":             true,
		"ApproveAndExport":           true,
		"ApproveAndExportSigned":     true,
		"NewSignedNonceStore":        true,
		"RecordConsumed":             true,
		"Export":                     true,
		"RemoveExport":               true,
		"RejectContext":              true,
		"WithdrawContext":            true,
		"SetK8sOutputPathContext":    true,
		"HumanApprover":              true,
		"NewHumanApprover":           true,
	}
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if forbidden[sel.Sel.Name] {
					t.Errorf("crolendar-core zero-write guard: %s references forbidden symbol %s", name, sel.Sel.Name)
				}
			}
			return true
		})
	}

	// 2. Runtime zero-write guard: running --dump against a proposals.json
	// containing a quarantined entry must create ZERO files anywhere in XDG or
	// the proposals directory (no security_audit.jsonl, no .lock files).
	tmp := t.TempDir()
	xdgDir := filepath.Join(tmp, "xdg")
	if err := os.MkdirAll(xdgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", xdgDir)
	propDir := filepath.Join(tmp, "props")
	if err := os.MkdirAll(propDir, 0o700); err != nil {
		t.Fatal(err)
	}
	propPath := filepath.Join(propDir, "proposals.json")
	if err := os.WriteFile(propPath, []byte(`{"schema_version":1,"proposals":[{"id":"p-bad0001","state":"invalid_state"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyCron := filepath.Join(tmp, "empty.crontab")
	if err := os.WriteFile(emptyCron, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	rc := run([]string{"--dump", "--crontab", emptyCron, "--systemd", "off", "--proposals", propPath}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("crolendar-core --dump failed rc=%d stderr=%q", rc, stderr.String())
	}

	xdgEntries, err := os.ReadDir(xdgDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(xdgEntries) != 0 {
		t.Fatalf("crolendar-core zero-write violation: created entries in XDG_CONFIG_HOME: %v", xdgEntries)
	}
	propEntries, err := os.ReadDir(propDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(propEntries) != 1 || propEntries[0].Name() != "proposals.json" {
		t.Fatalf("crolendar-core zero-write violation: unexpected files in proposals dir: %v", propEntries)
	}
}

func TestAuditFix_R1_IsolatedXDGInCoreTests(t *testing.T) {
	xdg := os.Getenv("XDG_CONFIG_HOME")
	if xdg == "" || !strings.Contains(filepath.Base(xdg), "crolendar-cmd-core-test-xdg-") {
		t.Fatalf("R-1: expected TestMain to unconditionally isolate XDG_CONFIG_HOME, got %q", xdg)
	}
	// Exercise propose+approve+export WITHOUT calling t.Setenv (the exact pattern
	// in TestPreV030_DumpCustomProposalsPathNoSplitBrain that polluted real XDG at 7812c13).
	tmp := t.TempDir()
	store, err := core.NewProposalStore(filepath.Join(tmp, "proposals.json"))
	if err != nil {
		t.Fatal(err)
	}
	approver, err := core.NewHumanApprover("cli")
	if err != nil {
		t.Fatal(err)
	}
	p, err := store.Propose(core.ProposeInput{
		Title:         "R1 Core Isolation",
		Command:       "/usr/bin/true",
		ScheduleKind:  core.ScheduleCron,
		ScheduleExpr:  "0 4 * * *",
		Target:        core.ExportTargetK8sYAML,
		K8sOutputPath: filepath.Join(tmp, "out.yaml"),
		Proposer:      "user",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApproveAndExport(context.Background(), approver, p.ID, p.ContentHash, core.ExportOptions{}); err != nil {
		t.Fatal(err)
	}
	auditPath, err := core.ResolveSecurityAuditPath("")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(filepath.Clean(auditPath), filepath.Clean(xdg)+string(filepath.Separator)) {
		t.Fatalf("R-1: audit path %q escaped isolated XDG dir %q", auditPath, xdg)
	}
	if _, err := os.Stat(auditPath); err != nil {
		t.Fatalf("R-1: expected audit log inside isolated temp XDG %s: %v", auditPath, err)
	}
}

func TestPhase5_3A_CoreDumpAndFlagsWithAnacronAndAt(t *testing.T) {
	// 1. Invalid --anacron / --at flag values exit 1 cleanly with empty stdout.
	for _, badArgs := range [][]string{
		{"--dump", "--anacron", "bogus"},
		{"--dump", "--at", "bogus"},
	} {
		var out, errBuf bytes.Buffer
		if rc := run(badArgs, &out, &errBuf); rc != 1 || out.Len() != 0 {
			t.Fatalf("args %v expected exit=1 empty stdout, got rc=%d stdout=%q stderr=%q", badArgs, rc, out.String(), errBuf.String())
		}
	}

	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub skipped on Windows")
	}

	// 2. Host-local --dump with real fixture anacrontab + stub atq + empty crontab:
	//    verifies zero writes to XDG and valid remote SSH decode with anacron/at kinds.
	tmp := t.TempDir()
	xdgDir := filepath.Join(tmp, "xdg")
	if err := os.MkdirAll(xdgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", xdgDir)

	tabPath := filepath.Join(tmp, "anacrontab")
	if err := os.WriteFile(tabPath, []byte("START_HOURS_RANGE=3-22\n1 5 cron.daily /usr/local/bin/daily-backup\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "crontab"), []byte("#!/bin/sh\necho 'no crontab for test' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "atq"), []byte("#!/bin/sh\nprintf '42\\tTue Dec 22 09:15:00 2026 a jvm\\n'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":/usr/bin:/bin")

	var stdout, stderr bytes.Buffer
	rc := run([]string{"--dump", "--systemd", "off", "--anacrontab", tabPath}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("crolendar-core --dump with anacron+at failed rc=%d stderr=%q", rc, stderr.String())
	}
	env, err := core.DecodeDumpEnvelope(stdout.Bytes())
	if err != nil {
		t.Fatalf("DecodeDumpEnvelope failed: %v", err)
	}
	var sawAnacron, sawAt bool
	for _, j := range env.Jobs {
		switch j.Source {
		case "anacron":
			if j.ID == "anacron:cron.daily" && j.Alias == "cron.daily" {
				sawAnacron = true
			}
		case "at":
			if j.ID == "at:42" && j.HistoryNotCovered {
				sawAt = true
			}
		}
	}
	if !sawAnacron || !sawAt {
		t.Fatalf("expected both anacron and at jobs in --dump envelope, got jobs=%+v statuses=%+v", env.Jobs, env.Statuses)
	}
	// Verify zero-write invariant in XDG_CONFIG_HOME.
	xdgEntries, err := os.ReadDir(xdgDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(xdgEntries) != 0 {
		t.Fatalf("crolendar-core zero-write violation with anacron+at: created %v in XDG", xdgEntries)
	}
}

func TestPhase5_3B_CoreDumpAndFlagsWithLaunchd(t *testing.T) {
	tmp := t.TempDir()
	plistDir := filepath.Join(tmp, "LaunchAgents")
	if err := os.MkdirAll(plistDir, 0o755); err != nil {
		t.Fatal(err)
	}
	xmlPlist := `<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key><string>com.example.core</string><key>StartCalendarInterval</key><dict><key>Hour</key><integer>6</integer><key>Minute</key><integer>30</integer></dict></dict></plist>`
	if err := os.WriteFile(filepath.Join(plistDir, "com.example.core.plist"), []byte(xmlPlist), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Invalid --launchd flag and conflicting --launchd off + --launchd-dir fail cleanly.
	for _, badArgs := range [][]string{
		{"--dump", "--launchd", "bogus"},
		{"--dump", "--launchd", "off", "--launchd-dir", plistDir},
	} {
		var out, errBuf bytes.Buffer
		if rc := run(badArgs, &out, &errBuf); rc != 1 || out.Len() != 0 {
			t.Fatalf("args %v expected exit=1 empty stdout, got rc=%d stdout=%q stderr=%q", badArgs, rc, out.String(), errBuf.String())
		}
	}

	// 2. Host-local --dump with --launchd-dir emits launchd jobs with ZERO writes to XDG.
	xdgDir := filepath.Join(tmp, "xdg")
	if err := os.MkdirAll(xdgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", xdgDir)
	emptyCron := filepath.Join(tmp, "empty.crontab")
	if err := os.WriteFile(emptyCron, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	rc := run([]string{"--dump", "--crontab", emptyCron, "--systemd", "off", "--anacron", "off", "--at", "off", "--launchd-dir", plistDir}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("crolendar-core --dump --launchd-dir failed rc=%d stderr=%q", rc, stderr.String())
	}
	env, err := core.DecodeDumpEnvelope(stdout.Bytes())
	if err != nil {
		t.Fatalf("DecodeDumpEnvelope failed: %v", err)
	}
	var sawLaunchd bool
	for _, j := range env.Jobs {
		if j.Source == "launchd" && j.Title == "com.example.core" && j.HistoryNotCovered && j.Schedule.Kind == core.ScheduleCalendar {
			sawLaunchd = true
		}
	}
	if !sawLaunchd {
		t.Fatalf("expected launchd job in crolendar-core --dump envelope, got jobs=%+v", env.Jobs)
	}
	xdgEntries, err := os.ReadDir(xdgDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(xdgEntries) != 0 {
		t.Fatalf("crolendar-core zero-write violation with launchd: created %v in XDG", xdgEntries)
	}
}

func TestFreeBSD_CoreDumpAndFlagsWithPeriodic(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX executable bits")
	}
	tmp := t.TempDir()
	dailyDir := filepath.Join(tmp, "periodic", "daily")
	if err := os.MkdirAll(dailyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dailyDir, "400.status-disks"), []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Invalid --periodic flag and conflicting --periodic off + --periodic-dir fail cleanly.
	for _, badArgs := range [][]string{
		{"--dump", "--periodic", "bogus"},
		{"--dump", "--periodic", "off", "--periodic-dir", filepath.Join(tmp, "periodic")},
	} {
		var out, errBuf bytes.Buffer
		if rc := run(badArgs, &out, &errBuf); rc != 1 || out.Len() != 0 {
			t.Fatalf("args %v expected exit=1 empty stdout, got rc=%d stdout=%q stderr=%q", badArgs, rc, out.String(), errBuf.String())
		}
	}

	// Host-local --dump with --periodic-dir emits periodic job with ZERO writes to XDG.
	xdgDir := filepath.Join(tmp, "xdg")
	if err := os.MkdirAll(xdgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", xdgDir)
	emptyCron := filepath.Join(tmp, "empty.crontab")
	if err := os.WriteFile(emptyCron, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	rc := run([]string{"--dump", "--crontab", emptyCron, "--systemd", "off", "--anacron", "off", "--at", "off", "--launchd", "off", "--periodic-dir", filepath.Join(tmp, "periodic")}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("crolendar-core --dump --periodic-dir failed rc=%d stderr=%q", rc, stderr.String())
	}
	env, err := core.DecodeDumpEnvelope(stdout.Bytes())
	if err != nil {
		t.Fatalf("DecodeDumpEnvelope failed: %v", err)
	}
	var sawPeriodic bool
	for _, j := range env.Jobs {
		if j.Source == "periodic" && j.Title == "periodic/daily/400.status-disks" && j.HistoryNotCovered {
			sawPeriodic = true
		}
	}
	if !sawPeriodic {
		t.Fatalf("expected periodic job in crolendar-core --dump envelope, got jobs=%+v", env.Jobs)
	}
	xdgEntries, err := os.ReadDir(xdgDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(xdgEntries) != 0 {
		t.Fatalf("crolendar-core zero-write violation with periodic: created %v in XDG", xdgEntries)
	}
}
