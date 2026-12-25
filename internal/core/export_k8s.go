package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	defaultK8sExportNamespace         = "default"
	defaultK8sExportImage             = "busybox:stable"
	defaultK8sStartingDeadlineSeconds = 300
	defaultK8sSuccessfulJobsHistLimit = 3
	defaultK8sFailedJobsHistLimit     = 1
	defaultK8sBackoffLimit            = 3
	k8sYAMLMarkerPrefix               = "# Managed by Crolendar (proposal:"
	maxK8sYAMLBytes                   = 256 * 1024
)

// FormatK8sNamespaceDisplay returns the effective Kubernetes namespace with an
// explicit marker when Crolendar defaulted it instead of the proposer.
func FormatK8sNamespaceDisplay(raw string) string {
	ns := strings.TrimSpace(raw)
	if ns == "" {
		return defaultK8sExportNamespace + " (defaulted by Crolendar — not specified by proposer)"
	}
	return SanitizeText(ns)
}

// FormatK8sImageDisplay returns the effective Kubernetes container image with
// an explicit marker when Crolendar defaulted it to the mutable unpinned tag.
func FormatK8sImageDisplay(raw string) string {
	img := strings.TrimSpace(raw)
	if img == "" {
		return defaultK8sExportImage + " (defaulted by Crolendar — mutable unpinned tag)"
	}
	return SanitizeText(img)
}

// K8sManifestDefaultsSummary describes the explicit bounded manifest defaults
// written by RenderK8sCronJobYAML instead of silently inheriting cluster defaults.
func K8sManifestDefaultsSummary() string {
	return fmt.Sprintf("concurrencyPolicy=Forbid, startingDeadlineSeconds=%d, successfulJobsHistoryLimit=%d, failedJobsHistoryLimit=%d, backoffLimit=%d, restartPolicy=OnFailure",
		defaultK8sStartingDeadlineSeconds, defaultK8sSuccessfulJobsHistLimit, defaultK8sFailedJobsHistLimit, defaultK8sBackoffLimit)
}

func k8sYAMLMarker(proposalID string) string {
	return fmt.Sprintf("%s%s)", k8sYAMLMarkerPrefix, proposalID)
}

// validateK8sDNS1123Label validates a Kubernetes DNS-1123 label (name / namespace).
func validateK8sDNS1123Label(field, val string) error {
	if len(val) == 0 || len(val) > 63 {
		return fmt.Errorf("%s must be 1..63 characters", field)
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' {
			return fmt.Errorf("%s contains invalid character %q (must be lowercase alphanumeric or '-')", field, c)
		}
		if (i == 0 || i == len(val)-1) && c == '-' {
			return fmt.Errorf("%s must start and end with alphanumeric character", field)
		}
	}
	return nil
}

func validateK8sImage(image string) error {
	if err := rejectCommandControlOrSpoof("k8s image", image); err != nil {
		return err
	}
	if len(image) == 0 || len(image) > 256 {
		return errors.New("k8s container image must be 1..256 bytes")
	}
	if strings.ContainsAny(image, " \t") {
		return errors.New("k8s container image must not contain whitespace")
	}
	return nil
}

// yamlQuote encodes a string as a safe JSON/YAML 1.2 double-quoted scalar so
// arbitrary quotes, colons, backslashes, or YAML directives cannot inject structure.
func yamlQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// RenderK8sCronJobYAML generates a valid batch/v1 CronJob YAML manifest and its
// SHA-256 hash using pure Go (zero k8s.io/* imports, zero cluster API calls; EB-13).
func RenderK8sCronJobYAML(p Proposal, now time.Time) (yamlContent string, artifactHash string, err error) {
	if err := validateProposalID(p.ID); err != nil {
		return "", "", err
	}
	if err := validateExportCommand(p.Command, ExportTargetK8sYAML); err != nil {
		return "", "", err
	}
	cronExpr, explicitTZ, err := TranslateScheduleToCron(p.Job, now)
	if err != nil {
		return "", "", err
	}

	name := "crolendar-" + p.ID
	if err := validateK8sDNS1123Label("CronJob name", name); err != nil {
		return "", "", err
	}
	ns := strings.TrimSpace(p.K8sNamespace)
	if ns == "" {
		ns = defaultK8sExportNamespace
	}
	if err := validateK8sDNS1123Label("CronJob namespace", ns); err != nil {
		return "", "", err
	}
	image := strings.TrimSpace(p.K8sImage)
	if image == "" {
		image = defaultK8sExportImage
	}
	if err := validateK8sImage(image); err != nil {
		return "", "", err
	}

	var b strings.Builder
	b.WriteString(k8sYAMLMarker(p.ID) + "\n")
	b.WriteString("# File export only — apply manually with kubectl; Crolendar never writes to the cluster API (EB-13)\n")
	b.WriteString("apiVersion: batch/v1\n")
	b.WriteString("kind: CronJob\n")
	b.WriteString("metadata:\n")
	b.WriteString("  name: " + yamlQuote(name) + "\n")
	b.WriteString("  namespace: " + yamlQuote(ns) + "\n")
	b.WriteString("  labels:\n")
	b.WriteString("    app.kubernetes.io/managed-by: \"crolendar\"\n")
	b.WriteString("    crolendar.codefxr.com/proposal-id: " + yamlQuote(p.ID) + "\n")
	b.WriteString("spec:\n")
	b.WriteString("  schedule: " + yamlQuote(cronExpr) + "\n")
	if explicitTZ != "" {
		b.WriteString("  timeZone: " + yamlQuote(explicitTZ) + "\n")
	}
	b.WriteString("  concurrencyPolicy: \"Forbid\"\n")
	fmt.Fprintf(&b, "  startingDeadlineSeconds: %d\n", defaultK8sStartingDeadlineSeconds)
	fmt.Fprintf(&b, "  successfulJobsHistoryLimit: %d\n", defaultK8sSuccessfulJobsHistLimit)
	fmt.Fprintf(&b, "  failedJobsHistoryLimit: %d\n", defaultK8sFailedJobsHistLimit)
	b.WriteString("  jobTemplate:\n")
	b.WriteString("    spec:\n")
	fmt.Fprintf(&b, "      backoffLimit: %d\n", defaultK8sBackoffLimit)
	b.WriteString("      template:\n")
	b.WriteString("        spec:\n")
	b.WriteString("          restartPolicy: \"OnFailure\"\n")
	b.WriteString("          containers:\n")
	b.WriteString("            - name: \"job\"\n")
	b.WriteString("              image: " + yamlQuote(image) + "\n")
	b.WriteString("              command:\n")
	b.WriteString("                - \"/bin/sh\"\n")
	b.WriteString("                - \"-c\"\n")
	b.WriteString("                - " + yamlQuote(p.Command) + "\n")

	yamlContent = b.String()
	sum := sha256.Sum256([]byte(yamlContent))
	return yamlContent, hex.EncodeToString(sum[:]), nil
}

func expectedK8sExportPath(p Proposal) (string, error) {
	cleanPath, err := normalizeK8sOutputPath(p.K8sOutputPath)
	if err != nil {
		return "", err
	}
	if p.Export != nil && len(p.Export.WrittenPaths) > 0 && p.Export.WrittenPaths[0] != cleanPath {
		return "", errors.New("recorded export path does not match approved k8s_output_path")
	}
	return cleanPath, nil
}

func checkK8sYAMLDrift(ctx context.Context, p Proposal) (DriftState, string) {
	if p.Export == nil {
		return DriftNone, ""
	}
	// M2: Never return DriftNone when WrittenPaths was cleared on an exported
	// k8s_yaml proposal — always derive and check expectedK8sExportPath(p).
	if p.State != ProposalExported && len(p.Export.WrittenPaths) == 0 && strings.TrimSpace(p.K8sOutputPath) == "" {
		return DriftNone, ""
	}
	if ctx != nil && ctx.Err() != nil {
		return DriftUnknown, "drift check canceled or timed out"
	}
	if err := verifyProposalApprovedIntegrity(p); err != nil {
		return DriftDrifted, "proposal content/ID hash no longer matches approved hash"
	}
	outPath, err := expectedK8sExportPath(p)
	if err != nil {
		return DriftDrifted, err.Error()
	}
	if ctx != nil && ctx.Err() != nil {
		return DriftUnknown, "drift check canceled or timed out"
	}
	text, exists, managed, err := readSystemdUnitChecked(outPath, k8sYAMLMarker(p.ID))
	if err != nil {
		return DriftDrifted, "cannot read exported Kubernetes YAML file"
	}
	if !exists {
		if p.State == ProposalExportFailed {
			return DriftNone, ""
		}
		return DriftMissing, "exported Kubernetes YAML file is missing from disk"
	}
	if !managed {
		return DriftDrifted, "Kubernetes YAML file no longer carries Crolendar managed marker"
	}
	if p.Export.ArtifactHash == "" || !isValidSHA256Hex(p.Export.ArtifactHash) {
		return DriftDrifted, "recorded Kubernetes YAML artifact hash is missing or invalid"
	}
	_, expectedHash, rErr := RenderK8sCronJobYAML(p, exportRefTime(p))
	if rErr != nil {
		return DriftDrifted, "cannot derive expected Kubernetes YAML from proposal"
	}
	sum := sha256.Sum256([]byte(text))
	gotHash := hex.EncodeToString(sum[:])
	if gotHash != expectedHash || gotHash != p.Export.ArtifactHash {
		return DriftDrifted, "Kubernetes YAML file was modified on disk after export"
	}
	return DriftClean, ""
}

var refusedK8sFilenames = map[string]string{
	".bashrc":         "shell startup/rc file",
	".bash_profile":   "shell startup/rc file",
	".bash_login":     "shell startup/rc file",
	".bash_logout":    "shell startup/rc file",
	".profile":        "shell startup/rc file",
	".zshrc":          "shell startup/rc file",
	".zprofile":       "shell startup/rc file",
	".zshenv":         "shell startup/rc file",
	".zlogin":         "shell startup/rc file",
	".zlogout":        "shell startup/rc file",
	".cshrc":          "shell startup/rc file",
	".tcshrc":         "shell startup/rc file",
	".kshrc":          "shell startup/rc file",
	"authorized_keys": "SSH authorized_keys file",
	"known_hosts":     "SSH known_hosts file",
	"id_rsa":          "SSH key file",
	"id_ed25519":      "SSH key file",
	"id_ecdsa":        "SSH key file",
	"crontab":         "crontab file",
}

func resolveK8sPathParentSymlinks(cleanPath string) (string, error) {
	// Refuse direct symlink target if it already exists.
	if info, err := os.Lstat(cleanPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("invalid Kubernetes YAML output path: refusing symlink target")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("invalid Kubernetes YAML output path: cannot inspect target path")
	}

	// Walk up until the deepest existing ancestor, resolve symlinks there, and
	// re-append the non-existent tail so symlinked parent dirs cannot launder a
	// refused location.
	cur := cleanPath
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			out := resolved
			for i := len(tail) - 1; i >= 0; i-- {
				out = filepath.Join(out, tail[i])
			}
			return filepath.Clean(out), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", errors.New("invalid Kubernetes YAML output path: cannot resolve parent directory symlinks")
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return cleanPath, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func pathWithinSensitiveDir(candidate, dir string) bool {
	if candidate == "" || dir == "" {
		return false
	}
	c := filepath.Clean(candidate)
	d := filepath.Clean(dir)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		c = strings.ToLower(c)
		d = strings.ToLower(d)
	}
	if c == d {
		return true
	}
	rel, err := filepath.Rel(d, c)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

type sensitiveK8sDirRule struct {
	dir   string
	label string
}

func collectSensitiveK8sDirRules() []sensitiveK8sDirRule {
	var rules []sensitiveK8sDirRule
	add := func(dir, label string) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		if abs, err := filepath.Abs(dir); err == nil {
			dir = filepath.Clean(abs)
		}
		rules = append(rules, sensitiveK8sDirRule{dir: dir, label: label})
		if resolved, err := filepath.EvalSymlinks(dir); err == nil && resolved != dir {
			rules = append(rules, sensitiveK8sDirRule{dir: filepath.Clean(resolved), label: label})
		}
	}

	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		add(filepath.Join(home, ".ssh"), "SSH directory (~/.ssh)")
		add(filepath.Join(home, ".kube"), "Kubernetes config directory (~/.kube)")
		add(filepath.Join(home, ".gnupg"), "GnuPG directory (~/.gnupg)")
		add(filepath.Join(home, ".config", "systemd"), "systemd user unit directory")
		add(filepath.Join(home, ".config", "crolendar"), "Crolendar config directory")
		add(filepath.Join(home, ".local", "share", "crolendar"), "Crolendar data directory")
		add(filepath.Join(home, ".local", "state", "crolendar"), "Crolendar state directory")
		add(filepath.Join(home, "Library", "LaunchAgents"), "LaunchAgents directory")
		add(filepath.Join(home, "Library", "Application Support", "crolendar"), "Crolendar config directory")
	}
	if cfgPath, err := ResolveConfigPath(""); err == nil && cfgPath != "" {
		add(filepath.Dir(cfgPath), "Crolendar config directory")
	}
	if xdgCfg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdgCfg != "" {
		add(filepath.Join(xdgCfg, "crolendar"), "Crolendar config directory")
		add(filepath.Join(xdgCfg, "systemd"), "systemd user unit directory")
	}
	if xdgData := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdgData != "" {
		add(filepath.Join(xdgData, "crolendar"), "Crolendar data directory")
	}
	if xdgState := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdgState != "" {
		add(filepath.Join(xdgState, "crolendar"), "Crolendar state directory")
	}
	if runtime.GOOS != "windows" {
		for _, sys := range []sensitiveK8sDirRule{
			{"/etc", "system configuration directory (/etc)"},
			{"/usr", "system directory (/usr)"},
			{"/bin", "system directory (/bin)"},
			{"/sbin", "system directory (/sbin)"},
			{"/lib", "system directory (/lib)"},
			{"/lib64", "system directory (/lib64)"},
			{"/boot", "system directory (/boot)"},
			{"/dev", "system device directory (/dev)"},
			{"/proc", "system proc directory (/proc)"},
			{"/sys", "system sysfs directory (/sys)"},
			{"/run", "system runtime directory (/run)"},
			{"/var/spool/cron", "cron spool directory"},
			{"/var/cron", "FreeBSD cron spool directory"},
			{"/var/spool/anacron", "anacron spool directory"},
			{"/var/spool/at", "at spool directory"},
			{"/var/spool/atjobs", "at spool directory"},
			{"/var/at", "FreeBSD at spool directory"},
			{"/Library/LaunchDaemons", "LaunchDaemons directory"},
			{"/Library/LaunchAgents", "LaunchAgents directory"},
			{"/System/Library", "system Library directory"},
		} {
			add(sys.dir, sys.label)
		}
	}
	return rules
}

func normalizeK8sOutputPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("Kubernetes YAML export requires an explicit output file path confirmed by the user (EB-13)")
	}
	if err := rejectCommandControlOrSpoof("k8s_output_path", trimmed); err != nil {
		return "", err
	}
	cleanPath, err := validateConfigPath(trimmed)
	if err != nil {
		return "", errors.New("invalid Kubernetes YAML output path")
	}
	if !filepath.IsAbs(cleanPath) {
		abs, absErr := filepath.Abs(cleanPath)
		if absErr != nil {
			return "", errors.New("invalid Kubernetes YAML output path: cannot resolve absolute path")
		}
		cleanPath = filepath.Clean(abs)
	}

	baseLower := strings.ToLower(filepath.Base(cleanPath))
	if label, blocked := refusedK8sFilenames[baseLower]; blocked {
		return "", fmt.Errorf("invalid Kubernetes YAML output path: refusing sensitive target (%s)", label)
	}
	ext := strings.ToLower(filepath.Ext(baseLower))
	if (ext != ".yaml" && ext != ".yml") || len(baseLower) <= len(ext) {
		return "", errors.New("invalid Kubernetes YAML output path: file extension must be .yaml or .yml")
	}

	resolvedPath, err := resolveK8sPathParentSymlinks(cleanPath)
	if err != nil {
		return "", err
	}
	resolvedBaseLower := strings.ToLower(filepath.Base(resolvedPath))
	if label, blocked := refusedK8sFilenames[resolvedBaseLower]; blocked {
		return "", fmt.Errorf("invalid Kubernetes YAML output path: refusing sensitive target (%s)", label)
	}

	for _, rule := range collectSensitiveK8sDirRules() {
		if pathWithinSensitiveDir(cleanPath, rule.dir) || pathWithinSensitiveDir(resolvedPath, rule.dir) {
			return "", fmt.Errorf("invalid Kubernetes YAML output path: refusing sensitive location (%s)", rule.label)
		}
	}
	return cleanPath, nil
}

func exportToK8sYAML(ctx context.Context, p Proposal, opts ExportOptions, now time.Time) (ExportRecord, string, error) {
	cleanPath, err := normalizeK8sOutputPath(p.K8sOutputPath)
	if err != nil {
		return ExportRecord{}, "validate_output_path", err
	}
	if strings.TrimSpace(opts.K8sOutputPath) != "" {
		optPath, optErr := normalizeK8sOutputPath(opts.K8sOutputPath)
		if optErr != nil {
			return ExportRecord{}, "validate_output_path", optErr
		}
		if optPath != cleanPath {
			return ExportRecord{}, "validate_output_path", errors.New("k8s_output_path does not match the approved proposal destination; update path via set-k8s-output and re-approve (EB-2)")
		}
	}

	yamlContent, artifactHash, err := RenderK8sCronJobYAML(p, now)
	if err != nil {
		return ExportRecord{}, "render_k8s_yaml", err
	}

	// EB-6: Refuse overwriting any existing foreign file lacking our marker.
	existingText, exists, managed, readErr := readSystemdUnitChecked(cleanPath, k8sYAMLMarker(p.ID))
	if readErr != nil {
		return ExportRecord{}, "check_existing_file", fmt.Errorf("cannot inspect output file: %w", readErr)
	}
	if exists && !managed {
		return ExportRecord{}, "foreign_collision", fmt.Errorf("refusing to overwrite foreign file %s (missing Crolendar marker; EB-6)", filepath.Base(cleanPath))
	}

	// EB-9 / M2: Refuse overwriting drifted Crolendar file unless explicitly confirmed.
	// Gate on Export record OR existing managed file on disk (never stored state or WrittenPaths alone).
	if p.Export != nil || exists {
		var drift DriftState
		var reason string
		if p.Export != nil {
			drift, reason = checkK8sYAMLDrift(ctx, p)
		} else {
			sum := sha256.Sum256([]byte(existingText))
			if hex.EncodeToString(sum[:]) != artifactHash {
				drift = DriftDrifted
				reason = "existing Crolendar Kubernetes YAML file was modified on disk"
			}
		}
		if drift == DriftDrifted && !opts.ForceDrift {
			return ExportRecord{}, "drift_detected", fmt.Errorf("exported Kubernetes YAML drifted (%s); confirm drift overwrite explicitly (EB-9)", reason)
		}
		if drift == DriftUnknown {
			return ExportRecord{}, "drift_check_canceled", fmt.Errorf("cannot verify Kubernetes YAML drift (%s)", reason)
		}
	}

	rec := ExportRecord{
		Target: ExportTargetK8sYAML,
	}

	if err := writeConfigFileAtomic(cleanPath, []byte(yamlContent)); err != nil {
		return rec, "write_yaml", fmt.Errorf("write Kubernetes YAML file: %w", err)
	}
	rec.ArtifactIDs = []string{"k8s_yaml:" + cleanPath}
	rec.ArtifactHash = artifactHash
	rec.ExportedAt = now.UTC()
	rec.WrittenPaths = []string{cleanPath}
	return rec, "", nil
}

func removeK8sYAMLExport(ctx context.Context, p Proposal, opts ExportOptions) (string, error) {
	if p.Export == nil && strings.TrimSpace(p.K8sOutputPath) == "" {
		return "Kubernetes YAML exports cannot be un-applied from a cluster by Crolendar (file export only; delete from cluster with kubectl if applied)", nil
	}
	outPath, err := expectedK8sExportPath(p)
	if err != nil {
		return "", fmt.Errorf("refusing to remove Kubernetes YAML export: %w", err)
	}
	_, exists, managed, readErr := readSystemdUnitChecked(outPath, k8sYAMLMarker(p.ID))
	if readErr != nil {
		return "", fmt.Errorf("cannot inspect Kubernetes YAML before removal: %w", readErr)
	}
	if exists && !managed {
		return "", fmt.Errorf("refusing to remove foreign file %s (missing Crolendar marker; EB-6)", filepath.Base(outPath))
	}
	drift, reason := checkK8sYAMLDrift(ctx, p)
	if drift == DriftDrifted && !opts.ForceDrift {
		return "", fmt.Errorf("exported Kubernetes YAML drifted (%s); confirm drift removal explicitly (EB-9)", reason)
	}
	if drift == DriftUnknown {
		return "", fmt.Errorf("cannot verify Kubernetes YAML drift before removal (%s)", reason)
	}
	if !exists {
		return fmt.Sprintf("exported local YAML file %s was already missing; cleaned proposal record (note: Crolendar cannot un-apply resources already applied to a Kubernetes cluster; run kubectl delete cronjob if applied)", outPath), nil
	}
	if rmErr := removeFileInDirNoFollow(outPath); rmErr != nil {
		return "", fmt.Errorf("remove exported Kubernetes YAML: %w", rmErr)
	}
	return fmt.Sprintf("removed local YAML file %s; note: Crolendar cannot un-apply resources already applied to a Kubernetes cluster (run kubectl delete cronjob if applied)", outPath), nil
}
