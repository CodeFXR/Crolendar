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
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"
	"github.com/CodeFXR/Crolendar/internal/proposalcli"
	"github.com/CodeFXR/Crolendar/internal/signing"
)

const (
	maxRemoteReviewJSONBytes = 256 * 1024
	remoteSigningRPCTimeout  = 30 * time.Second
)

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
	rpcCtx, cancel := context.WithTimeout(ctx, remoteSigningRPCTimeout)
	defer cancel()
	args := []string{
		"-T",
		"-o", "BatchMode=yes",
		"-o", "RequestTTY=no",
		"-o", "ConnectTimeout=10",
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=2",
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
	cmd := exec.CommandContext(rpcCtx, "ssh", args...)
	cmd.WaitDelay = 3 * time.Second
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &outBuf, max: maxRemoteReviewJSONBytes}
	cmd.Stderr = &limitedBuffer{buf: &errBuf, max: 16 * 1024}
	err := cmd.Run()
	return outBuf.Bytes(), errBuf.Bytes(), err
}

func emitSigningCLIAudit(stderr io.Writer, in core.SecurityAuditInput) {
	if err := core.DefaultSecurityAuditLogger().Emit(in); err != nil && stderr != nil {
		fmt.Fprintf(stderr, "WARNING: security audit write failed (%s): %s\n", in.Event, core.FormatSafeError(err))
	}
}

func surfaceKeystoreAuditWarnings(ks *signing.EncryptedKeyStore, stderr io.Writer) {
	if ks == nil || stderr == nil {
		return
	}
	for _, w := range ks.ConsumeAuditWarnings() {
		fmt.Fprintf(stderr, "WARNING: %s\n", core.SanitizeText(w))
	}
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
			emitSigningCLIAudit(deps.stderr, core.SecurityAuditInput{
				Event:      core.AuditEventCLITTYDenied,
				Outcome:    core.AuditOutcomeDenied,
				Channel:    core.AuditChannelCLI,
				TargetRef:  "signing_key:workstation",
				ReasonCode: "signing_key_non_tty",
			})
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
		surfaceKeystoreAuditWarnings(ks, deps.stderr)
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
	if !strings.HasPrefix(propID, "p-") || core.ValidateProposalID(propID) != nil {
		fmt.Fprintln(deps.stderr, "crolendar approve-remote error: invalid proposal ID")
		return 2
	}
	if *ttlFlag <= 0 || *ttlFlag > core.MaxSignedApprovalTTL {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: --ttl must be between 1s and %s\n", core.MaxSignedApprovalTTL)
		return 2
	}
	if deps.isTTY == nil || !deps.isTTY() {
		emitSigningCLIAudit(deps.stderr, core.SecurityAuditInput{
			Event:      core.AuditEventCLITTYDenied,
			Outcome:    core.AuditOutcomeDenied,
			Channel:    core.AuditChannelCLI,
			TargetRef:  "proposal:" + propID,
			ReasonCode: "approve_remote_non_tty",
		})
		fmt.Fprintln(deps.stderr, "crolendar approve-remote error: interactive terminal (TTY) required for central review and PIN signing (non-TTY stdin refused)")
		return 1
	}

	// Strictly load workstation config.json so subject_host_id pinning cannot be
	// silently bypassed by malformed config or corrupt host entries.
	resolvedCfg, cfgPathErr := core.ResolveConfigPath(*cfgPath)
	if cfgPathErr != nil {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: %s\n", core.FormatSafeError(cfgPathErr))
		return 1
	}
	cfgData, _, cfgLoadErr := core.LoadConfigFull(resolvedCfg)
	if cfgLoadErr != nil {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: cannot load workstation config.json (%s)\n", core.FormatSafeError(cfgLoadErr))
		return 1
	}
	if bad, reason := cfgData.HasCorruptOrRejectedFields(); bad {
		emitSigningCLIAudit(deps.stderr, core.SecurityAuditInput{
			Event:      core.AuditEventConfigWritePaused,
			Outcome:    core.AuditOutcomeDenied,
			Channel:    core.AuditChannelCLI,
			TargetRef:  "config:workstation",
			ReasonCode: "config_corrupt",
		})
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: %s\n", core.SanitizeText(reason))
		return 1
	}

	pinnedHostID, pinLookupErr := core.LookupPinnedSubjectHostID(cfgData, host)
	if pinLookupErr != nil {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: %s\n", core.FormatSafeError(pinLookupErr))
		return 1
	}
	expectedHostID := strings.TrimSpace(*subjectHostIDFlag)
	if expectedHostID != "" {
		if err := core.ValidateSubjectHostID(expectedHostID); err != nil {
			fmt.Fprintf(deps.stderr, "crolendar approve-remote error: %s\n", core.FormatSafeError(err))
			return 2
		}
		if pinnedHostID != "" && pinnedHostID != expectedHostID {
			emitSigningCLIAudit(deps.stderr, core.SecurityAuditInput{
				Event:      core.AuditEventProposalIntegrityDenied,
				Outcome:    core.AuditOutcomeDenied,
				Channel:    core.AuditChannelCLI,
				TargetRef:  "proposal:" + propID,
				ReasonCode: "pinned_host_id_conflict",
			})
			fmt.Fprintln(deps.stderr, "crolendar approve-remote error: --subject-host-id conflicts with pinned subject_host_id in workstation config.json")
			return 1
		}
	} else {
		expectedHostID = pinnedHostID
	}

	// 1. On-demand read-only fetch of the single unmasked proposal via strict OpenSSH.
	fetchOut, fetchErr, err := deps.sshExec(ctx, host, nil, "crolendar-inbox", "show-proposal", "--json", "--", propID)
	if err != nil {
		msg := strings.TrimSpace(core.SanitizeText(string(fetchErr)))
		if msg == "" {
			msg = core.FormatSafeError(err)
		}
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: failed to fetch proposal from %s (%s)\n", host, msg)
		return 1
	}
	if len(fetchOut) == 0 || len(fetchOut) >= maxRemoteReviewJSONBytes {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: empty or oversized proposal JSON returned by %s\n", host)
		return 1
	}
	if err := core.RejectDuplicateJSONKeys(fetchOut, 16); err != nil {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: invalid proposal JSON (duplicate keys) returned by %s\n", host)
		return 1
	}
	var fetched proposalcli.ShowProposalJSONOutput
	dec := json.NewDecoder(bytes.NewReader(fetchOut))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fetched); err != nil {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: invalid proposal JSON returned by %s\n", host)
		return 1
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: trailing data in proposal JSON returned by %s\n", host)
		return 1
	}
	if fetched.SchemaVersion != core.CurrentJobSpecSchemaVersion {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: unsupported proposal JSON schema_version from %s\n", host)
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
		emitSigningCLIAudit(deps.stderr, core.SecurityAuditInput{
			Event:      core.AuditEventProposalIntegrityDenied,
			Outcome:    core.AuditOutcomeDenied,
			Channel:    core.AuditChannelCLI,
			TargetRef:  "proposal:" + propID,
			ReasonCode: "remote_host_id_mismatch",
		})
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: remote subject_host_id mismatch (refusing potential cross-host redirection)\n")
		return 1
	}

	// 2. Independently recompute ComputeProposalContentHash on the workstation from the
	// fetched Proposal struct and derive schedule, next runs, and exact artifact preview
	// locally (WYSIWYS: never trust remote human_schedule or remote artifact_text).
	recomputedHash, err := core.ComputeProposalContentHash(fetched.Proposal)
	if err != nil {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: cannot verify fetched proposal hash (%s)\n", core.FormatSafeError(err))
		return 1
	}
	if recomputedHash != strings.TrimSpace(fetched.ContentHash) || fetched.Proposal.ID != propID {
		emitSigningCLIAudit(deps.stderr, core.SecurityAuditInput{
			Event:      core.AuditEventProposalIntegrityDenied,
			Outcome:    core.AuditOutcomeDenied,
			Channel:    core.AuditChannelCLI,
			TargetRef:  "proposal:" + propID,
			ReasonCode: "remote_hash_mismatch",
		})
		fmt.Fprintln(deps.stderr, "crolendar approve-remote error: fetched proposal ID or content_hash mismatch; refusing to sign")
		return 1
	}
	previewCopy := fetched.Proposal
	previewCopy.Export = nil // ensure local workstation preview performs zero local filesystem/crontab drift probes
	localPreview, err := core.RenderProposalPreview(previewCopy, core.ExportOptions{}, time.Now())
	if err != nil {
		fmt.Fprintf(deps.stderr, "crolendar approve-remote error: cannot render local preview for fetched proposal (%s)\n", core.FormatSafeError(err))
		return 1
	}

	// 3. Render full unmasked WYSIWYS review on workstation TTY before asking for confirmation + PIN.
	var review strings.Builder
	review.WriteString("Review and confirm SIGNED CENTRAL APPROVAL:\n")
	fmt.Fprintf(&review, "  Remote host:      %s\n", core.SanitizeText(host))
	hostPinNote := "(PINNED in workstation config)"
	if pinnedHostID == "" {
		hostPinNote = "(FIRST USE - not yet pinned; confirming 'yes' will pin in workstation config.json)"
	}
	fmt.Fprintf(&review, "  Subject host ID:  %s %s\n", fetched.SubjectHostID, hostPinNote)
	fmt.Fprintf(&review, "  Proposal ID:      %s\n", core.SanitizeText(fetched.Proposal.ID))
	fmt.Fprintf(&review, "  Proposer:         %s (unverified remote claim; not bound in content_hash)\n", core.FormatProposerDisplay(fetched.Proposal.Proposer))
	fmt.Fprintf(&review, "  Target:           %s\n", core.SanitizeText(string(fetched.Proposal.Target)))
	if fetched.Proposal.Target == core.ExportTargetK8sYAML {
		fmt.Fprintf(&review, "  K8s NS:           %s\n", core.FormatK8sNamespaceDisplay(fetched.Proposal.K8sNamespace))
		fmt.Fprintf(&review, "  K8s Image:        %s\n", core.FormatK8sImageDisplay(fetched.Proposal.K8sImage))
		fmt.Fprintf(&review, "  K8s Defaults:     %s\n", core.K8sManifestDefaultsSummary())
		fmt.Fprintf(&review, "  K8s Out:          %s\n", core.SanitizeText(fetched.Proposal.K8sOutputPath))
	}
	fmt.Fprintf(&review, "  Title:            %s\n", core.SanitizeText(fetched.Proposal.Job.Title))
	fmt.Fprintf(&review, "  Command:          %s\n", core.SanitizeText(fetched.Proposal.Command))
	fmt.Fprintf(&review, "  Schedule (local): %s\n", core.SanitizeText(localPreview.HumanSchedule))
	if rawSched := strings.TrimSpace(fetched.Proposal.Job.RawSchedule); rawSched != "" {
		fmt.Fprintf(&review, "  Raw schedule:     %s\n", core.SanitizeText(rawSched))
	}
	if tz := strings.TrimSpace(fetched.Proposal.Job.TimeZone); tz != "" {
		fmt.Fprintf(&review, "  TimeZone:         %s\n", core.SanitizeText(tz))
	}
	if len(localPreview.NextRuns) > 0 {
		nextStrs := make([]string, 0, len(localPreview.NextRuns))
		for _, nr := range localPreview.NextRuns {
			nextStrs = append(nextStrs, nr.UTC().Format(time.RFC3339))
		}
		fmt.Fprintf(&review, "  Next runs (local): %s\n", strings.Join(nextStrs, ", "))
	}
	if fetched.Drift != "" {
		driftLine := core.SanitizeText(string(fetched.Drift))
		if detail := strings.TrimSpace(fetched.DriftDetail); detail != "" {
			driftLine += " (" + core.SanitizeText(detail) + ")"
		}
		fmt.Fprintf(&review, "  Subject drift:    %s (subject-reported)\n", driftLine)
	}
	fmt.Fprintf(&review, "  Verified Hash:    %s\n", recomputedHash)
	fmt.Fprintf(&review, "  TTL:              %s\n", (*ttlFlag).String())
	fmt.Fprintf(&review, "  Force-drift:      %v\n", *forceDrift)
	if *forceDrift {
		review.WriteString("  WARNING:          --force-drift is enabled; signing authorizes overwriting drifted subject artifacts.\n")
	}
	fmt.Fprintf(&review, "  Artifact (local): %s\n", core.SanitizeText(localPreview.ArtifactTitle))
	for _, aLine := range strings.Split(strings.TrimRight(localPreview.ArtifactText, "\n"), "\n") {
		fmt.Fprintf(&review, "    | %s\n", core.SanitizeText(aLine))
	}
	review.WriteString("Type 'yes' to unlock workstation signing key with your PIN: ")
	fmt.Fprint(deps.stderr, review.String())

	r := bufio.NewReader(io.LimitReader(deps.stdin, 4096))
	line, readErr := r.ReadString('\n')
	if (readErr != nil && !errors.Is(readErr, io.EOF)) || strings.ToLower(strings.TrimSpace(line)) != "yes" {
		emitSigningCLIAudit(deps.stderr, core.SecurityAuditInput{
			Event:      core.AuditEventCLITTYDenied,
			Outcome:    core.AuditOutcomeDenied,
			Channel:    core.AuditChannelCLI,
			TargetRef:  "proposal:" + propID,
			ReasonCode: "operator_declined",
		})
		fmt.Fprintln(deps.stderr, "crolendar approve-remote aborted: confirmation not given")
		return 1
	}

	// Pin subject_host_id workstation-side on confirmed first use so future
	// approve-remote invocations reject cross-host redirection before PIN entry.
	if pinnedHostID == "" {
		if err := core.PinWorkstationSubjectHostID(resolvedCfg, host, fetched.SubjectHostID); err != nil {
			fmt.Fprintf(deps.stderr, "crolendar approve-remote error: failed to pin subject_host_id in workstation config.json (%s)\n", core.FormatSafeError(err))
			return 1
		}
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
	surfaceKeystoreAuditWarnings(ks, deps.stderr)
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
