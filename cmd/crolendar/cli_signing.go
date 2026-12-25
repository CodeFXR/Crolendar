package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/CodeFXR/Crolendar/internal/core"
	"github.com/CodeFXR/Crolendar/internal/proposalcli"
	"github.com/CodeFXR/Crolendar/internal/signing"
)

const maxRemoteReviewJSONBytes = 256 * 1024

type signingCLIDeps struct {
	stdin   io.Reader
	stdout  io.Writer
	stderr  io.Writer
	isTTY   func() bool
	readPIN signing.PINPromptFunc
	sshExec func(ctx context.Context, host string, stdin []byte, remoteArgs ...string) (stdout, stderr []byte, err error)
}

func defaultSigningCLIDeps() signingCLIDeps {
	return signingCLIDeps{
		stdin:   os.Stdin,
		stdout:  os.Stdout,
		stderr:  os.Stderr,
		isTTY:   func() bool { return core.IsTerminalFile(os.Stdin) },
		readPIN: signing.ReadPINFromTTY(os.Stdin, os.Stderr),
		sshExec: defaultStrictSSHExec,
	}
}

func defaultStrictSSHExec(ctx context.Context, host string, stdin []byte, remoteArgs ...string) ([]byte, []byte, error) {
	if err := core.ValidateSSHHost(host); err != nil {
		return nil, nil, err
	}
	args := []string{
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "PermitLocalCommand=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"--",
		host,
	}
	args = append(args, remoteArgs...)
	cmd := exec.CommandContext(ctx, "ssh", args...)
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &outBuf, max: maxRemoteReviewJSONBytes}
	cmd.Stderr = &limitedBuffer{buf: &errBuf, max: 16 * 1024}
	err := cmd.Run()
	return outBuf.Bytes(), errBuf.Bytes(), err
}

type limitedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.max - l.buf.Len()
	if rem <= 0 {
		return len(p), nil
	}
	if len(p) > rem {
		_, _ = l.buf.Write(p[:rem])
		return len(p), nil
	}
	return l.buf.Write(p)
}

func runSigningKeySubcommand(args []string) int {
	ctx, stop := core.NotifyShutdownContext(context.Background())
	defer stop()
	return runSigningKeySubcommandWithDeps(ctx, args, defaultSigningCLIDeps())
}

func runSigningKeySubcommandWithDeps(ctx context.Context, args []string, deps signingCLIDeps) int {
	_ = ctx
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(deps.stdout, "Usage:")
		fmt.Fprintln(deps.stdout, "  crolendar signing-key init [--key-file <path>]")
		fmt.Fprintln(deps.stdout, "  crolendar signing-key show [--key-file <path>]")
		fmt.Fprintln(deps.stdout, "  crolendar signing-key status [--key-file <path>]")
		fmt.Fprintln(deps.stdout, "  crolendar signing-key rotate [--key-file <path>]")
		fmt.Fprintln(deps.stdout, "Notes:")
		fmt.Fprintln(deps.stdout, "  PIN unlocks the encrypted workstation key locally (TTY-only, never sent to subject hosts).")
		return 0
	}
	sub := args[0]
	fs := flag.NewFlagSet("signing-key "+sub, flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	keyFile := fs.String("key-file", "", "Path to encrypted workstation signing key (default: $XDG_CONFIG_HOME/crolendar/signing_key.enc)")
	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(deps.stderr, "crolendar signing-key %s error: unexpected positional arguments\n", sub)
		return 2
	}

	ks, err := signing.NewEncryptedKeyStore(*keyFile)
	if err != nil {
		fmt.Fprintf(deps.stderr, "crolendar signing-key error: %s\n", core.FormatSafeError(err))
		return 1
	}

	switch sub {
	case "show", "status":
		st, err := ks.Status()
		if err != nil {
			fmt.Fprintf(deps.stderr, "crolendar signing-key %s error: %s\n", sub, core.FormatSafeError(err))
			return 1
		}
		if !st.Exists {
			fmt.Fprintf(deps.stdout, "Signing key:  not configured (%s)\n", core.SanitizeText(st.KeyPath))
			fmt.Fprintln(deps.stdout, "Run `crolendar signing-key init` in an interactive terminal to create one.")
			return 0
		}
		lockState := fmt.Sprintf("unlocked (%d/%d failed attempts)", st.FailedAttempts, st.MaxAttempts)
		if st.LockoutCorrupt {
			lockState = "LOCKED (lockout state file corrupt; rotate key to recover)"
		} else if st.LockedOut {
			lockState = fmt.Sprintf("LOCKED OUT (%d/%d failed attempts; run `crolendar signing-key rotate` and re-pin)", st.FailedAttempts, st.MaxAttempts)
		}
		fmt.Fprintf(deps.stdout, "Key file:     %s\n", core.SanitizeText(st.KeyPath))
		fmt.Fprintf(deps.stdout, "Fingerprint:  %s\n", st.Fingerprint)
		fmt.Fprintf(deps.stdout, "Public key:   %s\n", st.PublicKey)
		fmt.Fprintf(deps.stdout, "Lockout:      %s\n", lockState)
		return 0

	case "init", "rotate":
		if deps.isTTY == nil || !deps.isTTY() {
			fmt.Fprintf(deps.stderr, "crolendar signing-key %s error: interactive terminal (TTY) required for PIN entry (non-TTY stdin refused)\n", sub)
			return 1
		}
		if deps.readPIN == nil {
			fmt.Fprintf(deps.stderr, "crolendar signing-key %s error: PIN reader unavailable\n", sub)
			return 1
		}
		pin1, err := deps.readPIN(fmt.Sprintf("Enter new workstation signing PIN (min %d chars): ", signing.MinPINLength))
		if err != nil {
			clear(pin1)
			fmt.Fprintf(deps.stderr, "crolendar signing-key %s error: %s\n", sub, core.FormatSafeError(err))
			return 1
		}
		defer clear(pin1)
		if err := signing.ValidatePIN(pin1); err != nil {
			fmt.Fprintf(deps.stderr, "crolendar signing-key %s error: %s\n", sub, core.FormatSafeError(err))
			return 1
		}
		pin2, err := deps.readPIN("Confirm new workstation signing PIN: ")
		if err != nil {
			clear(pin2)
			fmt.Fprintf(deps.stderr, "crolendar signing-key %s error: %s\n", sub, core.FormatSafeError(err))
			return 1
		}
		defer clear(pin2)
		if !bytes.Equal(pin1, pin2) {
			fmt.Fprintf(deps.stderr, "crolendar signing-key %s error: PIN entries did not match\n", sub)
			return 1
		}

		st, err := ks.InitKey(pin1, sub == "rotate")
		if err != nil {
			fmt.Fprintf(deps.stderr, "crolendar signing-key %s error: %s\n", sub, core.FormatSafeError(err))
			return 1
		}
		fmt.Fprintf(deps.stdout, "Workstation signing key ready (%s).\n", sub)
		fmt.Fprintf(deps.stdout, "  Key file:    %s (mode 0600, Argon2id + AES-256-GCM)\n", core.SanitizeText(st.KeyPath))
		fmt.Fprintf(deps.stdout, "  Fingerprint: %s\n", st.Fingerprint)
		fmt.Fprintf(deps.stdout, "  Public key:  %s\n", st.PublicKey)
		cmdAction := "enable"
		if sub == "rotate" {
			cmdAction = "rotate"
		}
		fmt.Fprintf(deps.stdout, "\nPin this public key locally on each subject host where you want central approval:\n  crolendar-inbox central-approval %s --pubkey %s\n", cmdAction, st.PublicKey)
		return 0

	default:
		fmt.Fprintf(deps.stderr, "crolendar signing-key error: unknown subcommand %q (expected: init, show, status, or rotate)\n", core.SanitizeText(sub))
		return 2
	}
}

func runApproveRemoteSubcommand(args []string) int {
	ctx, stop := core.NotifyShutdownContext(context.Background())
	defer stop()
	return runApproveRemoteSubcommandWithDeps(ctx, args, defaultSigningCLIDeps())
}

func runApproveRemoteSubcommandWithDeps(ctx context.Context, args []string, deps signingCLIDeps) int {
	fs := flag.NewFlagSet("approve-remote", flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	hostFlag := fs.String("host", "", "Remote SSH host target (alias or user@host)")
	subjectHostIDFlag := fs.String("subject-host-id", "", "Optional expected subject_host_id to cross-check before signing")
	ttlFlag := fs.Duration("ttl", core.DefaultSignedApprovalTTL, "Signed approval validity lifetime (max 15m)")
	forceDrift := fs.Bool("force-drift", false, "Sign explicit confirmation to overwrite a drifted artifact (EB-9)")
	signOnly := fs.Bool("sign-only", false, "Print signed approval JSON to stdout without submitting over SSH")
	keyFile := fs.String("key-file", "", "Path to encrypted workstation signing key")
	cfgPath := fs.String("config", "", "Path to workstation config.json")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 || strings.TrimSpace(*hostFlag) == "" {
		fmt.Fprintln(deps.stderr, "usage: crolendar approve-remote --host <ssh-target> [--subject-host-id <id>] [--ttl 5m] [--force-drift] [--sign-only] <proposal-id>")
		return 2
	}
	host := strings.TrimSpace(*hostFlag)
	if err := core.ValidateSSHHost(host); err != nil {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: %s\n", core.FormatSafeError(err))
		return 2
	}
	propID := strings.TrimSpace(fs.Arg(0))
	if !strings.HasPrefix(propID, "p-") || len(propID) > 64 || core.StripUnsafeInput(propID) != propID {
		fmt.Fprintln(deps.stderr, "crolendar approve-remote error: invalid proposal ID")
		return 2
	}
	if *ttlFlag <= 0 || *ttlFlag > core.MaxSignedApprovalTTL {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: --ttl must be between 1s and %s\n", core.MaxSignedApprovalTTL)
		return 2
	}
	if deps.isTTY == nil || !deps.isTTY() {
		fmt.Fprintln(deps.stderr, "crolendar approve-remote error: interactive terminal (TTY) required for central review and PIN signing (non-TTY stdin refused)")
		return 1
	}

	// Look up optional pinned subject_host_id in workstation config.json for this host.
	expectedHostID := strings.TrimSpace(*subjectHostIDFlag)
	if expectedHostID == "" {
		if resolvedCfg, err := core.ResolveConfigPath(*cfgPath); err == nil {
			if cfgData, _, lErr := core.LoadConfigFull(resolvedCfg); lErr == nil {
				for _, hc := range cfgData.Hosts {
					if hc.Target == host && hc.SubjectHostID != "" {
						expectedHostID = hc.SubjectHostID
						break
					}
				}
			}
		}
	}
	if expectedHostID != "" {
		if err := core.ValidateSubjectHostID(expectedHostID); err != nil {
			fmt.Fprintf(deps.stderr, "crolendar approve-remote error: %s\n", core.FormatSafeError(err))
			return 2
		}
	}

	// 1. On-demand read-only fetch of the single unmasked proposal via strict OpenSSH.
	fetchOut, fetchErr, err := deps.sshExec(ctx, host, nil, "crolendar-inbox", "show-proposal", "--json", propID)
	if err != nil {
		msg := strings.TrimSpace(core.SanitizeText(string(fetchErr)))
		if msg == "" {
			msg = core.FormatSafeError(err)
		}
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: failed to fetch proposal from %s (%s)\n", host, msg)
		return 1
	}
	var fetched proposalcli.ShowProposalJSONOutput
	dec := json.NewDecoder(bytes.NewReader(fetchOut))
	if err := dec.Decode(&fetched); err != nil {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: invalid proposal JSON returned by %s\n", host)
		return 1
	}
	if !fetched.CentralApprovalEnabled {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: central signed approval is disabled on %s (enable locally with `crolendar-inbox central-approval enable --pubkey ...` or approve locally via SSH)\n", host)
		return 1
	}
	if err := core.ValidateSubjectHostID(fetched.SubjectHostID); err != nil {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: remote host %s did not return a valid subject_host_id\n", host)
		return 1
	}
	if expectedHostID != "" && fetched.SubjectHostID != expectedHostID {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: remote subject_host_id mismatch (refusing potential cross-host redirection)\n")
		return 1
	}

	// 2. Independently recompute ComputeProposalContentHash on the workstation from the
	// displayed proposal fields so a hostile preview cannot decouple displayed command from signed hash.
	recomputedHash, err := core.ComputeProposalContentHash(fetched.Proposal)
	if err != nil {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: cannot verify fetched proposal hash (%s)\n", core.FormatSafeError(err))
		return 1
	}
	if recomputedHash != strings.TrimSpace(fetched.ContentHash) || fetched.Proposal.ID != propID {
		fmt.Fprintln(deps.stderr, "crolendar approve-remote error: fetched proposal ID or content_hash mismatch; refusing to sign")
		return 1
	}

	// 3. Render full unmasked review on workstation TTY before asking for confirmation + PIN.
	var review strings.Builder
	review.WriteString("Review and confirm SIGNED CENTRAL APPROVAL:\n")
	fmt.Fprintf(&review, "  Remote host:     %s\n", core.SanitizeText(host))
	fmt.Fprintf(&review, "  Subject host ID: %s\n", fetched.SubjectHostID)
	fmt.Fprintf(&review, "  Proposal ID:     %s\n", core.SanitizeText(fetched.Proposal.ID))
	fmt.Fprintf(&review, "  Proposer:        %s\n", core.FormatProposerDisplay(fetched.Proposal.Proposer))
	fmt.Fprintf(&review, "  Target:          %s\n", core.SanitizeText(string(fetched.Proposal.Target)))
	if fetched.Proposal.Target == core.ExportTargetK8sYAML {
		fmt.Fprintf(&review, "  K8s NS:          %s\n", core.FormatK8sNamespaceDisplay(fetched.Proposal.K8sNamespace))
		fmt.Fprintf(&review, "  K8s Image:       %s\n", core.FormatK8sImageDisplay(fetched.Proposal.K8sImage))
		fmt.Fprintf(&review, "  K8s Defaults:    %s\n", core.K8sManifestDefaultsSummary())
		fmt.Fprintf(&review, "  K8s Out:         %s\n", core.SanitizeText(fetched.Proposal.K8sOutputPath))
	}
	fmt.Fprintf(&review, "  Title:           %s\n", core.SanitizeText(fetched.Proposal.Job.Title))
	fmt.Fprintf(&review, "  Command:         %s\n", core.SanitizeText(fetched.Proposal.Command))
	fmt.Fprintf(&review, "  Schedule:        %s\n", core.SanitizeText(fetched.HumanSchedule))
	fmt.Fprintf(&review, "  Verified Hash:   %s\n", recomputedHash)
	fmt.Fprintf(&review, "  TTL:             %s\n", (*ttlFlag).String())
	fmt.Fprintf(&review, "  Force-drift:     %v\n", *forceDrift)
	review.WriteString("Type 'yes' to unlock workstation signing key with your PIN: ")
	fmt.Fprint(deps.stderr, review.String())

	r := bufio.NewReader(io.LimitReader(deps.stdin, 4096))
	line, readErr := r.ReadString('\n')
	if (readErr != nil && !errors.Is(readErr, io.EOF)) || strings.ToLower(strings.TrimSpace(line)) != "yes" {
		fmt.Fprintln(deps.stderr, "crolendar approve-remote aborted: confirmation not given")
		return 1
	}

	ks, err := signing.NewEncryptedKeyStore(*keyFile)
	if err != nil {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: %s\n", core.FormatSafeError(err))
		return 1
	}
	sa, err := ks.SignApproval(ctx, signing.SignRequest{
		SubjectHostID: fetched.SubjectHostID,
		ProposalID:    fetched.Proposal.ID,
		ContentHash:   recomputedHash,
		ForceDrift:    *forceDrift,
		TTL:           *ttlFlag,
	}, deps.readPIN)
	if err != nil {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: %s\n", core.FormatSafeError(err))
		return 1
	}
	signedJSON, err := json.MarshalIndent(sa, "", "  ")
	if err != nil {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: cannot encode signed approval\n")
		return 1
	}
	signedJSON = append(signedJSON, '\n')

	if *signOnly {
		_, _ = deps.stdout.Write(signedJSON)
		return 0
	}

	// 4. Deliver signed approval over strict OpenSSH stdin to subject-host `crolendar-inbox approve-signed`.
	subOut, subErr, err := deps.sshExec(ctx, host, signedJSON, "crolendar-inbox", "approve-signed")
	if err != nil {
		msg := strings.TrimSpace(core.SanitizeText(string(subErr)))
		if msg == "" {
			msg = core.FormatSafeError(err)
		}
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: subject host %s rejected signed approval (%s)\n", host, msg)
		return 1
	}
	fmt.Fprint(deps.stdout, core.SanitizeText(string(subOut)))
	if len(subOut) > 0 && subOut[len(subOut)-1] != '\n' {
		fmt.Fprintln(deps.stdout)
	}
	return 0
}
