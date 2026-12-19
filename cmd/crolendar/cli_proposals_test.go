package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CodeFXR/Crolendar/internal/core"
	"github.com/CodeFXR/Crolendar/internal/proposalcli"
)

func captureStdoutStderr(t *testing.T, fn func() int) (int, string, string) {
	t.Helper()
	origOut, origErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = wOut, wErr
	var outBuf, errBuf bytes.Buffer
	outDone := make(chan struct{})
	errDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(&outBuf, rOut)
		close(outDone)
	}()
	go func() {
		_, _ = io.Copy(&errBuf, rErr)
		close(errDone)
	}()

	code := fn()

	_ = wOut.Close()
	_ = wErr.Close()
	os.Stdout, os.Stderr = origOut, origErr
	<-outDone
	<-errDone
	_ = rOut.Close()
	_ = rErr.Close()
	return code, outBuf.String(), errBuf.String()
}

func TestSoakFinding1_CLIMissingExportAllThreeExporters(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", dir)

	// Put hermetic fake `crontab` and `systemctl` on PATH so CLI tests never touch host state.
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeCrontabFile := filepath.Join(dir, "fake-crontab.txt")
	if err := os.WriteFile(fakeCrontabFile, []byte("0 1 * * * /usr/bin/existing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	crontabScript := "#!/bin/sh\n" +
		"FILE=" + fakeCrontabFile + "\n" +
		"if [ \"$1\" = \"-l\" ]; then\n" +
		"  if [ ! -f \"$FILE\" ]; then echo 'no crontab for user' >&2; exit 1; fi\n" +
		"  cat \"$FILE\"\n" +
		"  exit 0\n" +
		"fi\n" +
		"cp \"$1\" \"$FILE\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "crontab"), []byte(crontabScript), 0o700); err != nil {
		t.Fatal(err)
	}
	systemctlScript := "#!/bin/sh\nexit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(systemctlScript), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	type cliCase struct {
		name           string
		target         string
		extraPropose   []string
		deleteArtifact func(t *testing.T, propID string)
		expectedDetail string
	}

	k8sOut := filepath.Join(dir, "cli-cronjob.yaml")
	unitDir := filepath.Join(dir, "systemd", "user")

	cases := []cliCase{
		{
			name:   "crontab",
			target: "crontab",
			deleteArtifact: func(t *testing.T, _ string) {
				if err := os.WriteFile(fakeCrontabFile, []byte("0 1 * * * /usr/bin/existing\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			expectedDetail: "managed crontab block is missing",
		},
		{
			name:   "systemd",
			target: "systemd",
			deleteArtifact: func(t *testing.T, propID string) {
				_ = os.Remove(filepath.Join(unitDir, "crolendar-"+propID+".service"))
				_ = os.Remove(filepath.Join(unitDir, "crolendar-"+propID+".timer"))
			},
			expectedDetail: "exported systemd unit files are missing from disk",
		},
		{
			name:         "k8s_yaml",
			target:       "k8s_yaml",
			extraPropose: []string{"--k8s-output", k8sOut},
			deleteArtifact: func(t *testing.T, _ string) {
				if err := os.Remove(k8sOut); err != nil {
					t.Fatal(err)
				}
			},
			expectedDetail: "exported Kubernetes YAML file is missing from disk",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			propPath := filepath.Join(dir, "crolendar-"+tc.name, "proposals.json")
			if err := os.MkdirAll(filepath.Dir(propPath), 0o700); err != nil {
				t.Fatal(err)
			}
			store, err := core.NewProposalStore(propPath)
			if err != nil {
				t.Fatal(err)
			}

			// Propose via CLI.
			proposeArgs := append([]string{
				"--proposals", propPath,
				"--title", "CLI missing " + tc.name,
				"--command", "/usr/bin/true",
				"--schedule", "15 * * * *",
				"--target", tc.target,
			}, tc.extraPropose...)
			code, out, errOut := captureStdoutStderr(t, func() int { return runProposalSubcommand("propose", proposeArgs) })
			if code != 0 {
				t.Fatalf("propose failed rc=%d out=%q err=%q", code, out, errOut)
			}
			ps, _, err := store.List()
			if err != nil || len(ps) != 1 {
				t.Fatalf("expected 1 proposal, err=%v len=%d", err, len(ps))
			}
			prop := ps[0]

			// Initial approve/export via CLI (interactive TTY confirmation required; M3).
			var outBuf, errBuf bytes.Buffer
			code = runProposalSubcommandWithOptions("approve", []string{"--proposals", propPath, "--hash", prop.ContentHash, prop.ID}, proposalcli.IOOptions{
				Stdin:  strings.NewReader("yes\n"),
				Stdout: &outBuf,
				Stderr: &errBuf,
				IsTTY:  func() bool { return true },
			})
			if code != 0 {
				t.Fatalf("initial approve failed rc=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
			}

			// Delete exported artifact externally -> CLI proposals & show-proposal must show missing.
			tc.deleteArtifact(t, prop.ID)

			code, listOut, errOut := captureStdoutStderr(t, func() int {
				return runProposalSubcommand("proposals", []string{"--proposals", propPath})
			})
			if code != 0 || !strings.Contains(listOut, "[missing]") {
				t.Fatalf("expected [missing] in `crolendar proposals` for %s, rc=%d out=%q err=%q", tc.name, code, listOut, errOut)
			}

			code, showOut, errOut := captureStdoutStderr(t, func() int {
				return runProposalSubcommand("show-proposal", []string{"--proposals", propPath, prop.ID})
			})
			if code != 0 || !strings.Contains(showOut, "Status:   missing") || !strings.Contains(showOut, "MISSING:  "+tc.expectedDetail) {
				t.Fatalf("expected Status: missing and MISSING detail %q in `show-proposal` for %s, rc=%d out=%q err=%q", tc.expectedDetail, tc.name, code, showOut, errOut)
			}

			// Re-export WITHOUT --force-drift must succeed!
			outBuf.Reset()
			errBuf.Reset()
			code = runProposalSubcommandWithOptions("approve", []string{"--proposals", propPath, "--hash", prop.ContentHash, prop.ID}, proposalcli.IOOptions{
				Stdin:  strings.NewReader("yes\n"),
				Stdout: &outBuf,
				Stderr: &errBuf,
				IsTTY:  func() bool { return true },
			})
			reOut := outBuf.String()
			if code != 0 || !strings.Contains(reOut, "status: done") {
				t.Fatalf("SF-2 expected CLI re-export without --force-drift to succeed for %s, rc=%d out=%q err=%q", tc.name, code, reOut, errBuf.String())
			}

			// Delete again -> remove-export WITHOUT --force-drift must succeed and report already gone!
			tc.deleteArtifact(t, prop.ID)
			outBuf.Reset()
			errBuf.Reset()
			code = runProposalSubcommandWithOptions("remove-export", []string{"--proposals", propPath, prop.ID}, proposalcli.IOOptions{
				Stdin:  strings.NewReader("yes\n"),
				Stdout: &outBuf,
				Stderr: &errBuf,
				IsTTY:  func() bool { return true },
			})
			rmOut := outBuf.String()
			if code != 0 {
				t.Fatalf("SF-2 expected CLI remove-export without --force-drift to succeed for %s, rc=%d out=%q err=%q", tc.name, code, rmOut, errBuf.String())
			}
			lowerRm := strings.ToLower(rmOut)
			if !strings.Contains(lowerRm, "already missing") && !strings.Contains(lowerRm, "already absent") && !strings.Contains(lowerRm, "already empty") {
				t.Fatalf("expected remove-export output to state artifact was already gone for %s, got %q", tc.name, rmOut)
			}
		})
	}
}
