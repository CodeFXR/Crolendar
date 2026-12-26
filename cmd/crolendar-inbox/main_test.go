package main

import (
	"bytes"
	"debug/buildinfo"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/CodeFXR/Crolendar/internal/proposalcli"
)

func TestCrolendarInboxVersionAndLifecycle(t *testing.T) {
	var out, errBuf bytes.Buffer
	if rc := run([]string{"--version"}, &out, &errBuf); rc != 0 {
		t.Fatalf("--version failed rc=%d stderr=%q", rc, errBuf.String())
	}
	if !strings.HasPrefix(out.String(), "crolendar-inbox ") {
		t.Fatalf("unexpected --version output: %q", out.String())
	}

	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "crolendar")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	propPath := filepath.Join(cfgDir, "proposals.json")
	k8sOut := filepath.Join(dir, "nightly.yaml")

	runTTYConfirm := func(args []string, answer string) int {
		out.Reset()
		errBuf.Reset()
		return runWithOptions(args, proposalcli.IOOptions{
			Stdin:  strings.NewReader(answer),
			Stdout: &out,
			Stderr: &errBuf,
			IsTTY:  func() bool { return true },
		})
	}
	runNonTTY := func(args []string) int {
		out.Reset()
		errBuf.Reset()
		return runWithOptions(args, proposalcli.IOOptions{
			Stdin:  strings.NewReader("yes\n"),
			Stdout: &out,
			Stderr: &errBuf,
			IsTTY:  func() bool { return false },
		})
	}

	// Propose -> show-proposal -> set-k8s-output -> approve --hash -> remove-export.
	out.Reset()
	errBuf.Reset()
	rc := run([]string{
		"propose", "--proposals", propPath,
		"--title", "Nightly report",
		"--command", "/usr/local/bin/report.sh",
		"--schedule", "0 3 * * *",
		"--target", "k8s_yaml",
	}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("propose failed rc=%d stderr=%q", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "Review with: crolendar-inbox show-proposal ") {
		t.Fatalf("expected crolendar-inbox binary name in output, got: %q", out.String())
	}
	fields := strings.Fields(out.String())
	var propID string
	for _, f := range fields {
		if strings.HasPrefix(f, "p-") {
			propID = f
			break
		}
	}
	if propID == "" {
		t.Fatalf("could not extract proposal id from: %q", out.String())
	}

	// Non-TTY set-k8s-output must fail closed (M3).
	if rc := runNonTTY([]string{"set-k8s-output", "--proposals", propPath, propID, k8sOut}); rc != 1 || !strings.Contains(errBuf.String(), "TTY") {
		t.Fatalf("expected non-TTY set-k8s-output refusal, rc=%d stderr=%q", rc, errBuf.String())
	}

	// Interactive TTY set-k8s-output with "yes" succeeds.
	if rc := runTTYConfirm([]string{"set-k8s-output", "--proposals", propPath, propID, k8sOut}, "yes\n"); rc != 0 {
		t.Fatalf("set-k8s-output failed rc=%d stderr=%q", rc, errBuf.String())
	}

	// show-proposal reveals unmasked command + hash
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"show-proposal", "--proposals", propPath, propID}, &out, &errBuf); rc != 0 {
		t.Fatalf("show-proposal failed rc=%d stderr=%q", rc, errBuf.String())
	}
	showOut := out.String()
	if !strings.Contains(showOut, "/usr/local/bin/report.sh") {
		t.Fatalf("expected unmasked command in show-proposal:\n%s", showOut)
	}
	var hash string
	for _, line := range strings.Split(showOut, "\n") {
		if strings.HasPrefix(line, "Hash:") {
			hash = strings.TrimSpace(strings.TrimPrefix(line, "Hash:"))
			break
		}
	}
	if len(hash) != 64 {
		t.Fatalf("expected 64-hex SHA-256 hash, got %q", hash)
	}

	// approve without --hash must fail (EB-2)
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"approve", "--proposals", propPath, propID}, &out, &errBuf); rc != 2 {
		t.Fatalf("expected exit 2 without --hash, got %d", rc)
	}

	// approve without TTY must fail closed (M3)
	if rc := runNonTTY([]string{"approve", "--proposals", propPath, "--hash", hash, propID}); rc != 1 || !strings.Contains(errBuf.String(), "TTY") {
		t.Fatalf("expected non-TTY approve refusal, rc=%d stderr=%q", rc, errBuf.String())
	}

	// approve with TTY but declined confirmation must abort without exporting
	if rc := runTTYConfirm([]string{"approve", "--proposals", propPath, "--hash", hash, propID}, "no\n"); rc != 1 {
		t.Fatalf("expected aborted approve on 'no', rc=%d stderr=%q", rc, errBuf.String())
	}
	if _, err := os.Stat(k8sOut); !os.IsNotExist(err) {
		t.Fatalf("declined approve must not export YAML")
	}

	// approve with reviewed hash + interactive TTY confirmation succeeds and creates YAML file
	if rc := runTTYConfirm([]string{"approve", "--proposals", propPath, "--hash", hash, propID}, "yes\n"); rc != 0 {
		t.Fatalf("approve failed rc=%d stderr=%q", rc, errBuf.String())
	}
	if _, err := os.Stat(k8sOut); err != nil {
		t.Fatalf("expected exported YAML at %s: %v", k8sOut, err)
	}

	// remove-export without TTY must fail closed (M3)
	if rc := runNonTTY([]string{"remove-export", "--proposals", propPath, propID}); rc != 1 || !strings.Contains(errBuf.String(), "TTY") {
		t.Fatalf("expected non-TTY remove-export refusal, rc=%d stderr=%q", rc, errBuf.String())
	}

	// remove-export with TTY confirmation cleanly deletes YAML
	if rc := runTTYConfirm([]string{"remove-export", "--proposals", propPath, propID}, "yes\n"); rc != 0 {
		t.Fatalf("remove-export failed rc=%d stderr=%q", rc, errBuf.String())
	}
	if _, err := os.Stat(k8sOut); !os.IsNotExist(err) {
		t.Fatalf("expected YAML removed, stat err=%v", err)
	}
}

func TestCrolendarInboxBuildInfoNoTUIOrMCPOrK8sOrSigning(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "crolendar-inbox")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	cmd := exec.Command("go", "build", "-trimpath", "-o", binPath, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build crolendar-inbox: %v\n%s", err, string(out))
	}

	info, err := buildinfo.ReadFile(binPath)
	if err != nil {
		t.Fatalf("buildinfo.ReadFile(%s) failed: %v", binPath, err)
	}
	forbidden := []string{"charmbracelet", "bubbletea", "lipgloss", "bubbles", "modelcontextprotocol", "k8s.io/client-go", "k8s.io/api", "k8s.io/apimachinery", "golang.org/x/crypto"}
	for _, dep := range info.Deps {
		lower := strings.ToLower(dep.Path)
		for _, bad := range forbidden {
			if strings.Contains(lower, bad) {
				t.Fatalf("crolendar-inbox build info contains forbidden module %q", dep.Path)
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
				t.Fatalf("crolendar-inbox package deps contain forbidden package %q", pkg)
			}
		}
	}
}
