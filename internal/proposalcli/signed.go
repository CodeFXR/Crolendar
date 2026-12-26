package proposalcli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"
)

const maxSignedApprovalInputBytes = 16 * 1024

// ShowProposalJSONOutput is the bounded read-only JSON payload emitted by
// `crolendar-inbox show-proposal --json <id>` for on-demand workstation review
// before signing (keeps `crolendar-core --dump` strictly command/hash-free).
type ShowProposalJSONOutput struct {
	SchemaVersion          int             `json:"schema_version"`
	Proposal               core.Proposal   `json:"proposal"`
	ContentHash            string          `json:"content_hash"`
	HumanSchedule          string          `json:"human_schedule"`
	NextRuns               []string        `json:"next_runs,omitempty"`
	FirstInPast            bool            `json:"first_in_past,omitempty"`
	ArtifactTitle          string          `json:"artifact_title"`
	ArtifactText           string          `json:"artifact_text"`
	Drift                  core.DriftState `json:"drift,omitempty"`
	DriftDetail            string          `json:"drift_detail,omitempty"`
	CentralApprovalEnabled bool            `json:"central_approval_enabled"`
	SubjectHostID          string          `json:"subject_host_id,omitempty"`
}

func emitCentralApprovalConfigAudit(prog, outcome, reasonCode, fp string, stderr io.Writer) error {
	l := core.DefaultSecurityAuditLogger()
	err := l.Emit(core.SecurityAuditInput{
		Event:                  core.AuditEventCentralApprovalConfig,
		Outcome:                outcome,
		Channel:                auditChannelForProg(prog),
		TargetRef:              "config:central_approval",
		ReasonCode:             reasonCode,
		ApproverKeyFingerprint: fp,
	})
	if err != nil && stderr != nil {
		fmt.Fprintf(stderr, "WARNING: security audit write failed (central_approval.config_updated): %s\n", core.FormatSafeError(err))
	}
	return err
}

func configHasBlockingCorruptFields(cfg core.ConfigData) bool {
	return cfg.HostsCorrupt ||
		cfg.HostsRejected ||
		cfg.KubeContextCorrupt ||
		cfg.KubeContextRejected ||
		cfg.HideSystemDefaultsCorrupt ||
		cfg.MCPCronTitleModeCorrupt ||
		cfg.GroupOverridesCorrupt ||
		cfg.DismissedAlertsCorrupt
}

func runCentralApprovalCLI(ctx context.Context, prog string, args []string, opts IOOptions) int {
	_ = ctx
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintf(opts.Stdout, "Usage:\n  %s central-approval status [--config <path>]\n  %s central-approval enable --pubkey <ed25519:...> [--config <path>]\n  %s central-approval rotate --pubkey <ed25519:...> [--config <path>]\n  %s central-approval disable [--clear-pin] [--config <path>]\n", prog, prog, prog, prog)
		return 0
	}
	sub := args[0]
	fs := flag.NewFlagSet("central-approval "+sub, flag.ContinueOnError)
	fs.SetOutput(opts.Stderr)
	cfgPathFlag := fs.String("config", "", "Path to config.json (default: $XDG_CONFIG_HOME/crolendar/config.json)")
	pubKeyFlag := fs.String("pubkey", "", "Workstation Ed25519 public key (ed25519:<base64>) from 'crolendar signing-key show'")
	clearPin := fs.Bool("clear-pin", false, "Also clear pinned workstation public key when disabling")
	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(opts.Stderr, "%s central-approval %s error: unexpected positional arguments\n", prog, sub)
		return 2
	}

	resolvedCfg, err := core.ResolveConfigPath(*cfgPathFlag)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "%s central-approval error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	cfgData, warns, loadErr := core.LoadConfigFull(resolvedCfg)
	if loadErr != nil {
		fmt.Fprintf(opts.Stderr, "%s central-approval error: %s\n", prog, core.FormatSafeError(loadErr))
		return 1
	}
	for _, w := range warns {
		fmt.Fprintf(opts.Stderr, "warning: %s\n", core.SanitizeText(w))
	}

	switch sub {
	case "status":
		state := "disabled (default: local approval only)"
		if cfgData.CentralApprovalCorrupt {
			state = "DISABLED (config corrupt/incomplete; signed approvals refused)"
		} else if cfgData.CentralApproval.Enabled {
			state = "enabled (accepts signed approvals from pinned workstation key; local approval still available)"
		}
		hostDisp := "<unset>"
		if cfgData.CentralApproval.SubjectHostID != "" {
			hostDisp = cfgData.CentralApproval.SubjectHostID
		}
		fpDisp := "<unset>"
		if cfgData.CentralApproval.PinnedApproverKeyFP != "" {
			fpDisp = cfgData.CentralApproval.PinnedApproverKeyFP
		}
		pubDisp := "<unset>"
		if cfgData.CentralApproval.PinnedApproverPubKey != "" {
			pubDisp = cfgData.CentralApproval.PinnedApproverPubKey
		}
		fmt.Fprintf(opts.Stdout, "Config:           %s\n", core.SanitizeText(resolvedCfg))
		fmt.Fprintf(opts.Stdout, "Central approval: %s\n", state)
		fmt.Fprintf(opts.Stdout, "Subject host ID:  %s\n", core.SanitizeText(hostDisp))
		fmt.Fprintf(opts.Stdout, "Pinned key FP:    %s\n", core.SanitizeText(fpDisp))
		fmt.Fprintf(opts.Stdout, "Pinned pubkey:    %s\n", core.SanitizeText(pubDisp))
		return 0

	case "enable", "rotate":
		if configHasBlockingCorruptFields(cfgData) {
			fmt.Fprintf(opts.Stderr, "%s central-approval %s error: config.json contains unrelated corrupt fields; fix config before saving\n", prog, sub)
			return 1
		}
		rawPub := strings.TrimSpace(*pubKeyFlag)
		if rawPub == "" {
			fmt.Fprintf(opts.Stderr, "%s central-approval %s error: --pubkey <ed25519:...> is required (cannot enable central approval without pinning a workstation public key)\n", prog, sub)
			return 2
		}
		_, fp, pErr := core.ParseEd25519PublicKey(rawPub)
		if pErr != nil {
			fmt.Fprintf(opts.Stderr, "%s central-approval %s error: %s\n", prog, sub, core.FormatSafeError(pErr))
			return 2
		}
		if sub == "rotate" && !cfgData.CentralApproval.Enabled && cfgData.CentralApproval.PinnedApproverPubKey == "" {
			fmt.Fprintf(opts.Stderr, "%s central-approval rotate error: no pinned key configured yet; use 'enable --pubkey ...' first\n", prog)
			return 1
		}
		hostID := cfgData.CentralApproval.SubjectHostID
		if hostID == "" || core.ValidateSubjectHostID(hostID) != nil {
			var gErr error
			hostID, gErr = core.GenerateSubjectHostID()
			if gErr != nil {
				fmt.Fprintf(opts.Stderr, "%s central-approval %s error: %s\n", prog, sub, core.FormatSafeError(gErr))
				return 1
			}
		}
		enabled := true
		if sub == "rotate" {
			enabled = cfgData.CentralApproval.Enabled
		}
		prompt := fmt.Sprintf("Review and confirm central-approval %s (local TTY required):\n  Config:          %s\n  Enabled:         %v\n  Subject host ID: %s\n  Pinned key FP:   %s\n  Pinned pubkey:   %s\n  Note: A stolen workstation key + PIN grants approval authority on this host until disabled/rotated.\nType 'yes' to save: ",
			sub, core.SanitizeText(resolvedCfg), enabled, hostID, fp, rawPub)
		if !requireInteractiveConfirm(prog, "central-approval "+sub, "", "", prompt, opts) {
			return 1
		}
		prevCA := cfgData.CentralApproval
		nextCA := core.CentralApprovalConfig{
			Enabled:              enabled,
			SubjectHostID:        hostID,
			PinnedApproverPubKey: rawPub,
			PinnedApproverKeyFP:  fp,
		}
		if err := emitCentralApprovalConfigAudit(prog, core.AuditOutcomeAttempted, "central_approval_"+sub, fp, opts.Stderr); err != nil {
			fmt.Fprintf(opts.Stderr, "%s central-approval %s error: refusing config change because required security audit write failed\n", prog, sub)
			return 1
		}
		if _, err := core.UpdateCentralApprovalAtomic(resolvedCfg, prevCA, nextCA); err != nil {
			_ = emitCentralApprovalConfigAudit(prog, core.AuditOutcomeFailure, "save_failed", fp, opts.Stderr)
			fmt.Fprintf(opts.Stderr, "%s central-approval %s error: %s\n", prog, sub, core.FormatSafeError(err))
			return 1
		}
		_ = emitCentralApprovalConfigAudit(prog, core.AuditOutcomeSuccess, "central_approval_"+sub, fp, opts.Stderr)
		fmt.Fprintf(opts.Stdout, "Saved central approval (%s) -> enabled=%v subject_host_id=%s fingerprint=%s\n", sub, enabled, hostID, fp)
		return 0

	case "disable":
		if configHasBlockingCorruptFields(cfgData) {
			fmt.Fprintf(opts.Stderr, "%s central-approval disable error: config.json contains unrelated corrupt fields; fix config before saving\n", prog)
			return 1
		}
		prompt := fmt.Sprintf("Review and confirm central-approval disable (local TTY required):\n  Config:    %s\n  Clear pin: %v\n  Effect:    Immediately rejects all signed central approvals; local TTY approval remains available.\nType 'yes' to disable: ",
			core.SanitizeText(resolvedCfg), *clearPin)
		if !requireInteractiveConfirm(prog, "central-approval disable", "", "", prompt, opts) {
			return 1
		}
		prevCA := cfgData.CentralApproval
		oldFP := prevCA.PinnedApproverKeyFP
		nextCA := prevCA
		nextCA.Enabled = false
		if *clearPin {
			nextCA.PinnedApproverPubKey = ""
			nextCA.PinnedApproverKeyFP = ""
		}
		if err := emitCentralApprovalConfigAudit(prog, core.AuditOutcomeAttempted, "central_approval_disable", oldFP, opts.Stderr); err != nil {
			fmt.Fprintf(opts.Stderr, "%s central-approval disable error: refusing config change because required security audit write failed\n", prog)
			return 1
		}
		if _, err := core.UpdateCentralApprovalAtomic(resolvedCfg, prevCA, nextCA); err != nil {
			_ = emitCentralApprovalConfigAudit(prog, core.AuditOutcomeFailure, "save_failed", oldFP, opts.Stderr)
			fmt.Fprintf(opts.Stderr, "%s central-approval disable error: %s\n", prog, core.FormatSafeError(err))
			return 1
		}
		_ = emitCentralApprovalConfigAudit(prog, core.AuditOutcomeSuccess, "central_approval_disable", oldFP, opts.Stderr)
		fmt.Fprintf(opts.Stdout, "Disabled central signed approval in %s (local approval only).\n", core.SanitizeText(resolvedCfg))
		return 0

	default:
		fmt.Fprintf(opts.Stderr, "%s central-approval error: unknown subcommand %q (expected: status, enable, rotate, or disable)\n", prog, core.SanitizeText(sub))
		return 2
	}
}

func runApproveSignedCLI(ctx context.Context, prog string, args []string, opts IOOptions) int {
	fs := flag.NewFlagSet("approve-signed", flag.ContinueOnError)
	fs.SetOutput(opts.Stderr)
	propPath := fs.String("proposals", "", "Path to proposals.json")
	cfgPath := fs.String("config", "", "Path to config.json (default: $XDG_CONFIG_HOME/crolendar/config.json)")
	noncesPath := fs.String("nonces", "", "Path to signed_approval_nonces.json")
	filePath := fs.String("file", "-", "Signed approval JSON file path (default '-' reads stdin)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(opts.Stderr, "usage: %s approve-signed [--proposals path] [--config path] [--nonces path] [--file path|-]\n", prog)
		return 2
	}

	emitSignedDeniedCLI := func(reasonCode string) {
		if aErr := core.DefaultSecurityAuditLogger().Emit(core.SecurityAuditInput{
			Event:      core.AuditEventSignedApprovalDenied,
			Outcome:    core.AuditOutcomeDenied,
			Channel:    auditChannelForProg(prog),
			ReasonCode: reasonCode,
		}); aErr != nil && opts.Stderr != nil {
			fmt.Fprintf(opts.Stderr, "WARNING: security audit write failed (proposal.signed_denied): %s\n", core.FormatSafeError(aErr))
		}
	}

	var raw []byte
	var readErr error
	if strings.TrimSpace(*filePath) == "" || strings.TrimSpace(*filePath) == "-" {
		raw, readErr = io.ReadAll(io.LimitReader(opts.Stdin, maxSignedApprovalInputBytes+1))
	} else {
		f, err := core.OpenRegularFileReadOnly(strings.TrimSpace(*filePath))
		if err != nil {
			emitSignedDeniedCLI("file_open_failed")
			fmt.Fprintf(opts.Stderr, "%s approve-signed error: cannot open signed approval file\n", prog)
			return 1
		}
		raw, readErr = io.ReadAll(io.LimitReader(f, maxSignedApprovalInputBytes+1))
		_ = f.Close()
	}
	if readErr != nil {
		emitSignedDeniedCLI("payload_read_failed")
		fmt.Fprintf(opts.Stderr, "%s approve-signed error: cannot read signed approval payload\n", prog)
		return 1
	}
	if len(raw) > maxSignedApprovalInputBytes {
		emitSignedDeniedCLI("payload_oversized")
		fmt.Fprintf(opts.Stderr, "%s approve-signed error: signed approval payload exceeds %d-byte limit\n", prog, maxSignedApprovalInputBytes)
		return 1
	}

	sa, err := core.DecodeSignedApproval(raw)
	if err != nil {
		emitSignedDeniedCLI("payload_malformed")
		fmt.Fprintf(opts.Stderr, "%s approve-signed error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}

	resolvedCfg, err := core.ResolveConfigPath(*cfgPath)
	if err != nil {
		emitSignedDeniedCLI("config_path_invalid")
		fmt.Fprintf(opts.Stderr, "%s approve-signed error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}
	cfgData, warns, cfgErr := core.LoadConfigFull(resolvedCfg)
	if cfgErr != nil {
		emitSignedDeniedCLI("config_load_failed")
		fmt.Fprintf(opts.Stderr, "%s approve-signed error: cannot load config (%s)\n", prog, core.FormatSafeError(cfgErr))
		return 1
	}
	for _, w := range warns {
		fmt.Fprintf(opts.Stderr, "warning: %s\n", core.SanitizeText(w))
	}

	store, err := core.NewProposalStore(*propPath)
	if err != nil {
		emitSignedDeniedCLI("proposal_store_unavailable")
		fmt.Fprintf(opts.Stderr, "%s approve-signed error: %s\n", prog, core.FormatSafeError(err))
		return 1
	}

	effectiveNoncesPath := strings.TrimSpace(*noncesPath)
	if effectiveNoncesPath == "" && strings.TrimSpace(*cfgPath) != "" {
		effectiveNoncesPath = filepath.Join(filepath.Dir(resolvedCfg), "signed_approval_nonces.json")
	}

	prop, err := store.ApproveAndExportSigned(ctx, cfgData.CentralApproval, cfgData.CentralApprovalCorrupt, sa, core.ExportOptions{
		NonceStorePath: effectiveNoncesPath,
	})
	surfaceStoreAuditWarning(store, opts.Stderr)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "%s approve-signed failed: %s\n", prog, core.FormatSafeError(err))
		if prop.Export != nil && prop.Export.FailedStep != "" {
			fmt.Fprintf(opts.Stderr, "failed step: %s\n", core.SanitizeText(prop.Export.FailedStep))
		}
		return 1
	}

	fmt.Fprintf(opts.Stdout, "Exported %s via signed approval (status: %s, target: %s, approver: %s, artifacts: %s)\n",
		core.SanitizeText(prop.ID),
		core.SanitizeText(core.UIStatusLabel(prop.State, core.DriftClean)),
		core.SanitizeText(string(prop.Target)),
		core.SanitizeText(prop.ApprovedBy),
		strings.Join(sanitizeList(prop.Export.ArtifactIDs), ", "),
	)
	return 0
}

func formatShowProposalJSON(prop core.Proposal, prev core.ProposalPreview, cfgData core.ConfigData) ([]byte, error) {
	runs := make([]string, 0, len(prev.NextRuns))
	for _, r := range prev.NextRuns {
		runs = append(runs, r.UTC().Format(time.RFC3339))
	}
	out := ShowProposalJSONOutput{
		SchemaVersion:          core.CurrentJobSpecSchemaVersion,
		Proposal:               prop,
		ContentHash:            prop.ContentHash,
		HumanSchedule:          prev.HumanSchedule,
		NextRuns:               runs,
		FirstInPast:            prev.FirstInPast,
		ArtifactTitle:          prev.ArtifactTitle,
		ArtifactText:           prev.ArtifactText,
		Drift:                  prev.Drift,
		DriftDetail:            prev.DriftDetail,
		CentralApprovalEnabled: cfgData.CentralApproval.Enabled && !cfgData.CentralApprovalCorrupt,
		SubjectHostID:          cfgData.CentralApproval.SubjectHostID,
	}
	return json.MarshalIndent(out, "", "  ")
}
