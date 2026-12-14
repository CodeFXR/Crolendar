package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

	// set-k8s-output
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"set-k8s-output", "--proposals", propPath, propID, k8sOut}, &out, &errBuf); rc != 0 {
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

	// approve with reviewed hash succeeds and creates YAML file
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"approve", "--proposals", propPath, "--hash", hash, propID}, &out, &errBuf); rc != 0 {
		t.Fatalf("approve failed rc=%d stderr=%q", rc, errBuf.String())
	}
	if _, err := os.Stat(k8sOut); err != nil {
		t.Fatalf("expected exported YAML at %s: %v", k8sOut, err)
	}

	// remove-export cleanly deletes YAML
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"remove-export", "--proposals", propPath, propID}, &out, &errBuf); rc != 0 {
		t.Fatalf("remove-export failed rc=%d stderr=%q", rc, errBuf.String())
	}
	if _, err := os.Stat(k8sOut); !os.IsNotExist(err) {
		t.Fatalf("expected YAML removed, stat err=%v", err)
	}
}
