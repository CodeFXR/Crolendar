package proposalcli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditM3M4_CLISanitizationAndInteractiveConfirm(t *testing.T) {
	// M4: sanitizeMultilineDisplay strips ANSI, C1, bidi, and zero-width characters while keeping newlines.
	raw := "line1 \x1b[31mRED\x1b[0m\nline2 \u202Ebidi\u200Bzw\u200Dzwj\r\nline3 \u009B31mc1"
	got := sanitizeMultilineDisplay(raw)
	for _, bad := range []string{"\x1b", "\u202E", "\u200B", "\u200D", "\u009B", "\r"} {
		if strings.Contains(got, bad) {
			t.Fatalf("M4 sanitizeMultilineDisplay leaked %q in %q", bad, got)
		}
	}
	if strings.Count(got, "\n") != 2 {
		t.Fatalf("M4 expected preserved line breaks, got %q", got)
	}

	// M3: approve/set-k8s-output/remove-export refuse non-TTY stdin and require 'yes' on TTY.
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "crolendar")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	propPath := filepath.Join(cfgDir, "proposals.json")
	k8sOut := filepath.Join(dir, "job.yaml")

	var out, errBuf bytes.Buffer
	rc := RunSubcommandWithOptions(context.Background(), "crolendar", "propose", []string{
		"--proposals", propPath,
		"--title", "CLI confirm test",
		"--command", "/usr/bin/true",
		"--schedule", "0 4 * * *",
		"--target", "k8s_yaml",
		"--k8s-output", k8sOut,
	}, IOOptions{Stdout: &out, Stderr: &errBuf})
	if rc != 0 {
		t.Fatalf("propose failed: rc=%d stderr=%q", rc, errBuf.String())
	}

	var propID, hash string
	for _, f := range strings.Fields(out.String()) {
		if strings.HasPrefix(f, "p-") && propID == "" {
			propID = f
		}
	}
	out.Reset()
	errBuf.Reset()
	rc = RunSubcommandWithOptions(context.Background(), "crolendar", "show-proposal", []string{"--proposals", propPath, propID}, IOOptions{Stdout: &out, Stderr: &errBuf})
	if rc != 0 {
		t.Fatalf("show-proposal failed: rc=%d stderr=%q", rc, errBuf.String())
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "Hash:") {
			hash = strings.TrimSpace(strings.TrimPrefix(line, "Hash:"))
		}
	}

	// Non-TTY approve must fail closed even if stdin provides "yes\n".
	out.Reset()
	errBuf.Reset()
	rc = RunSubcommandWithOptions(context.Background(), "crolendar", "approve", []string{"--proposals", propPath, "--hash", hash, propID}, IOOptions{
		Stdin:  strings.NewReader("yes\n"),
		Stdout: &out,
		Stderr: &errBuf,
		IsTTY:  func() bool { return false },
	})
	if rc != 1 || !strings.Contains(errBuf.String(), "TTY") {
		t.Fatalf("M3 expected non-TTY approve failure, rc=%d stderr=%q", rc, errBuf.String())
	}

	// TTY approve with "yes\n" succeeds.
	out.Reset()
	errBuf.Reset()
	rc = RunSubcommandWithOptions(context.Background(), "crolendar", "approve", []string{"--proposals", propPath, "--hash", hash, propID}, IOOptions{
		Stdin:  strings.NewReader("yes\n"),
		Stdout: &out,
		Stderr: &errBuf,
		IsTTY:  func() bool { return true },
	})
	if rc != 0 {
		t.Fatalf("M3 expected confirmed TTY approve to succeed, rc=%d stderr=%q", rc, errBuf.String())
	}
}
