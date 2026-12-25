package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CodeFXR/Crolendar/internal/core"
	"github.com/CodeFXR/Crolendar/internal/proposalcli"
	"github.com/CodeFXR/Crolendar/internal/signing"
)

func TestPhase5_Item5_EndToEndWorkstationSignToSubjectInboxApproveReplayToggleAndPINHygiene(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	wsDir := t.TempDir()
	subDir := t.TempDir()

	wsKeyPath := filepath.Join(wsDir, signing.DefaultKeyFilename)
	subCfgPath := filepath.Join(subDir, "config.json")
	subPropPath := filepath.Join(subDir, "proposals.json")
	subNoncePath := filepath.Join(subDir, "nonces.json")
	k8sOut := filepath.Join(subDir, "central-approved.yaml")

	canaryPIN := "CanaryE2EPIN#778899"

	// 1. Non-TTY signing-key init must fail closed.
	var out, errBuf bytes.Buffer
	rcNonTTY := runSigningKeySubcommandWithDeps(context.Background(), []string{"init", "--key-file", wsKeyPath}, signingCLIDeps{
		stdin:  strings.NewReader(""),
		stdout: &out,
		stderr: &errBuf,
		isTTY:  func() bool { return false },
	})
	if rcNonTTY != 1 || !strings.Contains(errBuf.String(), "TTY") {
		t.Fatalf("expected non-TTY signing-key init refusal, rc=%d stderr=%q", rcNonTTY, errBuf.String())
	}

	// 2. TTY signing-key init creates Argon2id-encrypted Ed25519 key; show prints public key without PIN.
	out.Reset()
	errBuf.Reset()
	rcInit := runSigningKeySubcommandWithDeps(context.Background(), []string{"init", "--key-file", wsKeyPath}, signingCLIDeps{
		stdin:  strings.NewReader(""),
		stdout: &out,
		stderr: &errBuf,
		isTTY:  func() bool { return true },
		readPIN: func(prompt string) ([]byte, error) {
			return []byte(canaryPIN), nil
		},
	})
	if rcInit != 0 {
		t.Fatalf("signing-key init failed: rc=%d stderr=%s", rcInit, errBuf.String())
	}
	var pubKey, fp string
	for _, line := range strings.Split(out.String(), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "Public key:") {
			pubKey = strings.TrimSpace(strings.TrimPrefix(trim, "Public key:"))
		}
		if strings.HasPrefix(trim, "Fingerprint:") {
			fp = strings.TrimSpace(strings.TrimPrefix(trim, "Fingerprint:"))
		}
	}
	if !strings.HasPrefix(pubKey, "ed25519:") || !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("expected pubkey and fingerprint from signing-key init, got:\n%s", out.String())
	}
	if strings.Contains(out.String()+errBuf.String(), canaryPIN) {
		t.Fatal("signing-key init leaked canary PIN to stdout/stderr")
	}

	// 3. Subject host: central-approval enable without --pubkey fails closed; non-TTY fails closed; TTY enable succeeds atomically.
	out.Reset()
	errBuf.Reset()
	if rc := proposalcli.RunSubcommandWithOptions(context.Background(), "crolendar-inbox", "central-approval",
		[]string{"enable", "--config", subCfgPath},
		proposalcli.IOOptions{Stdin: strings.NewReader("yes\n"), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return true }}); rc == 0 {
		t.Fatal("expected central-approval enable without --pubkey to fail closed")
	}
	out.Reset()
	errBuf.Reset()
	if rc := proposalcli.RunSubcommandWithOptions(context.Background(), "crolendar-inbox", "central-approval",
		[]string{"enable", "--config", subCfgPath, "--pubkey", pubKey},
		proposalcli.IOOptions{Stdin: strings.NewReader("yes\n"), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return false }}); rc != 1 {
		t.Fatalf("expected non-TTY central-approval enable refusal, rc=%d", rc)
	}
	out.Reset()
	errBuf.Reset()
	if rc := proposalcli.RunSubcommandWithOptions(context.Background(), "crolendar-inbox", "central-approval",
		[]string{"enable", "--config", subCfgPath, "--pubkey", pubKey},
		proposalcli.IOOptions{Stdin: strings.NewReader("yes\n"), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return true }}); rc != 0 {
		t.Fatalf("central-approval enable failed: rc=%d stderr=%s", rc, errBuf.String())
	}

	// 4. Create pending MCP proposal on subject host.
	store, err := core.NewProposalStore(subPropPath)
	if err != nil {
		t.Fatal(err)
	}
	prop, err := store.Propose(core.ProposeInput{
		Title:         "Remote Signed K8s Job",
		Command:       "/usr/bin/true central-ok",
		ScheduleKind:  core.ScheduleCron,
		ScheduleExpr:  "0 3 * * *",
		Target:        core.ExportTargetK8sYAML,
		K8sOutputPath: k8sOut,
		Proposer:      "mcp:agent-x/1.0",
		Channel:       core.AuditChannelMCP,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 5. Run workstation `crolendar approve-remote` bridged to subject `crolendar-inbox` via mock strict SSH.
	var capturedSignedBlob []byte
	var capturedSSHPayloads string
	sshBridge := func(ctx context.Context, host string, stdin []byte, remoteArgs ...string) ([]byte, []byte, error) {
		if len(remoteArgs) < 2 || remoteArgs[0] != "crolendar-inbox" {
			t.Fatalf("unexpected remote command: %v", remoteArgs)
		}
		capturedSSHPayloads += strings.Join(remoteArgs, " ") + "\n" + string(stdin) + "\n"
		subCmd := remoteArgs[1]
		subArgs := append([]string(nil), remoteArgs[2:]...)
		switch subCmd {
		case "show-proposal":
			subArgs = append([]string{"--proposals", subPropPath, "--config", subCfgPath}, subArgs...)
		case "approve-signed":
			capturedSignedBlob = append([]byte(nil), stdin...)
			subArgs = append([]string{"--proposals", subPropPath, "--config", subCfgPath, "--nonces", subNoncePath}, subArgs...)
		}
		var sOut, sErr bytes.Buffer
		rc := proposalcli.RunSubcommandWithOptions(ctx, "crolendar-inbox", subCmd, subArgs, proposalcli.IOOptions{
			Stdin:  bytes.NewReader(stdin),
			Stdout: &sOut,
			Stderr: &sErr,
			IsTTY:  func() bool { return false },
		})
		if rc != 0 {
			return sOut.Bytes(), sErr.Bytes(), os.ErrPermission
		}
		return sOut.Bytes(), sErr.Bytes(), nil
	}

	out.Reset()
	errBuf.Reset()
	rcRemote := runApproveRemoteSubcommandWithDeps(context.Background(), []string{
		"--host", "prod-1", "--key-file", wsKeyPath, prop.ID,
	}, signingCLIDeps{
		stdin:  strings.NewReader("yes\n"),
		stdout: &out,
		stderr: &errBuf,
		isTTY:  func() bool { return true },
		readPIN: func(prompt string) ([]byte, error) {
			return []byte(canaryPIN), nil
		},
		sshExec: sshBridge,
	})
	if rcRemote != 0 {
		t.Fatalf("approve-remote failed: rc=%d stdout=%s stderr=%s", rcRemote, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "Exported "+prop.ID+" via signed approval") {
		t.Fatalf("unexpected approve-remote stdout: %s", out.String())
	}
	if !strings.Contains(errBuf.String(), "self-asserted, not authenticated") || !strings.Contains(errBuf.String(), "defaulted by Crolendar") {
		t.Fatalf("approve-remote review must display proposer trust label and k8s defaults:\n%s", errBuf.String())
	}
	if _, statErr := os.Stat(k8sOut); statErr != nil {
		t.Fatalf("expected exported YAML artifact at %s: %v", k8sOut, statErr)
	}

	// 6. Replaying captured signed approval directly to subject crolendar-inbox MUST fail closed.
	out.Reset()
	errBuf.Reset()
	rcReplay := proposalcli.RunSubcommandWithOptions(context.Background(), "crolendar-inbox", "approve-signed",
		[]string{"--proposals", subPropPath, "--config", subCfgPath, "--nonces", subNoncePath},
		proposalcli.IOOptions{Stdin: bytes.NewReader(capturedSignedBlob), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return false }})
	if rcReplay == 0 {
		t.Fatal("expected replay of captured signed approval to fail closed")
	}

	// 7. Toggle OFF immediately rejects a fresh valid signed approval (and local TTY approve still works!).
	out.Reset()
	errBuf.Reset()
	if rcDis := proposalcli.RunSubcommandWithOptions(context.Background(), "crolendar-inbox", "central-approval",
		[]string{"disable", "--config", subCfgPath},
		proposalcli.IOOptions{Stdin: strings.NewReader("yes\n"), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return true }}); rcDis != 0 {
		t.Fatalf("central-approval disable failed: rc=%d stderr=%s", rcDis, errBuf.String())
	}

	k8sOut2 := filepath.Join(subDir, "after-disable.yaml")
	prop2, err := store.Propose(core.ProposeInput{
		Title:         "After Disable Job",
		Command:       "/usr/bin/true",
		ScheduleKind:  core.ScheduleCron,
		ScheduleExpr:  "0 6 * * *",
		Target:        core.ExportTargetK8sYAML,
		K8sOutputPath: k8sOut2,
		Proposer:      "user",
		Channel:       core.AuditChannelInbox,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Sign directly via workstation keystore -> subject rejects because toggle is OFF.
	ks, _ := signing.NewEncryptedKeyStore(wsKeyPath)
	cfgLoaded, _, _ := core.LoadConfigFull(subCfgPath)
	freshSA, err := ks.SignApproval(context.Background(), signing.SignRequest{
		SubjectHostID: cfgLoaded.CentralApproval.SubjectHostID,
		ProposalID:    prop2.ID,
		ContentHash:   prop2.ContentHash,
	}, func(string) ([]byte, error) { return []byte(canaryPIN), nil })
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	rawFresh, _ := os.ReadFile(subCfgPath)
	_ = rawFresh
	if _, err := store.ApproveAndExportSigned(context.Background(), cfgLoaded.CentralApproval, cfgLoaded.CentralApprovalCorrupt, freshSA, core.ExportOptions{NonceStorePath: subNoncePath}); err == nil {
		t.Fatal("expected toggle-off subject host to reject fresh signed approval")
	}
	// Local TTY approval STILL works cleanly!
	rcLocal := proposalcli.RunSubcommandWithOptions(context.Background(), "crolendar-inbox", "approve",
		[]string{"--proposals", subPropPath, "--hash", prop2.ContentHash, "--k8s-output", k8sOut2, prop2.ID},
		proposalcli.IOOptions{Stdin: strings.NewReader("yes\n"), Stdout: &out, Stderr: &errBuf, IsTTY: func() bool { return true }})
	if rcLocal != 0 {
		t.Fatalf("local TTY approve regression failed after disable: rc=%d stderr=%s", rcLocal, errBuf.String())
	}

	// 8. Preview hash tamper check: workstation refuses to sign if remote tampers content_hash.
	pinPrompted := false
	rcTamper := runApproveRemoteSubcommandWithDeps(context.Background(), []string{
		"--host", "prod-1", "--key-file", wsKeyPath, prop2.ID,
	}, signingCLIDeps{
		stdin:  strings.NewReader("yes\n"),
		stdout: &out,
		stderr: &errBuf,
		isTTY:  func() bool { return true },
		readPIN: func(string) ([]byte, error) {
			pinPrompted = true
			return []byte(canaryPIN), nil
		},
		sshExec: func(ctx context.Context, host string, stdin []byte, remoteArgs ...string) ([]byte, []byte, error) {
			return []byte(`{"schema_version":1,"proposal":{"id":"` + prop2.ID + `","command":"/usr/bin/true","target":"k8s_yaml"},"content_hash":"` + strings.Repeat("f", 64) + `","central_approval_enabled":true,"subject_host_id":"` + cfgLoaded.CentralApproval.SubjectHostID + `"}`), nil, nil
		},
	})
	if rcTamper == 0 || pinPrompted {
		t.Fatalf("expected tampered preview hash to fail before PIN prompt (rc=%d pinPrompted=%v)", rcTamper, pinPrompted)
	}

	// 9. Canary PIN MUST NEVER appear in any output, SSH payload, config, proposal, nonce, key, lockout, or audit file!
	auditPath, _ := core.ResolveSecurityAuditPath("")
	for _, path := range []string{wsKeyPath, filepath.Join(wsDir, signing.DefaultLockoutFilename), subCfgPath, subPropPath, subNoncePath, auditPath} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s failed: %v", path, err)
		}
		if strings.Contains(string(data), canaryPIN) {
			t.Fatalf("canary PIN leaked into %s", path)
		}
	}
	if strings.Contains(capturedSSHPayloads+out.String()+errBuf.String(), canaryPIN) {
		t.Fatal("canary PIN leaked into SSH payload or CLI output")
	}

	// 10. Audit chain verifies cleanly via crolendar-inbox audit verify.
	out.Reset()
	errBuf.Reset()
	if rcAud := proposalcli.RunSubcommandWithOptions(context.Background(), "crolendar-inbox", "audit", []string{"verify"},
		proposalcli.IOOptions{Stdout: &out, Stderr: &errBuf}); rcAud != 0 {
		t.Fatalf("crolendar-inbox audit verify failed: rc=%d stderr=%s", rcAud, errBuf.String())
	}
}
