package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	sshSourcePrefix          = "ssh:"
	sshRemoteCoreCommand     = "crolendar-core --dump"
	sshRemoteFallbackCommand = "crolendar --dump"
	sshRemoteCommand         = sshRemoteCoreCommand
	maxSSHHosts              = 32
	maxSSHHostLen            = 200 // leaves ample room for "ssh:" prefix inside maxJobKeyBytes (256)
	maxSSHStderrBytes        = 64 * 1024
	sshConnectTimeoutS       = "4"
	sshServerAliveIntS       = "3"
	sshServerAliveCount      = "1"
)

type sshRunnerFunc func(ctx context.Context, args ...string) (stdout []byte, stdoutTruncated bool, stderr string, exitCode int, err error)

// ValidateSSHHost strictly validates an SSH host alias or user@host target.
// Rejects leading '-', whitespace, control characters, slashes, quotes, and shell
// metacharacters so the target can never inject ssh flags or remote shell commands (TR-2).
func ValidateSSHHost(host string) error {
	if host == "" {
		return errors.New("ssh host must not be empty")
	}
	if len(host) > maxSSHHostLen {
		return fmt.Errorf("ssh host exceeds %d-byte limit", maxSSHHostLen)
	}
	if host == "." || host == ".." || host[0] == '-' {
		return fmt.Errorf("invalid ssh host %q", SanitizeText(host))
	}
	atCount := 0
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c == '@' {
			atCount++
			if atCount > 1 || i == 0 || i == len(host)-1 {
				return fmt.Errorf("invalid ssh host %q", SanitizeText(host))
			}
			continue
		}
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == ':' || c == '[' || c == ']'
		if !ok {
			return fmt.Errorf("invalid character in ssh host %q", SanitizeText(host))
		}
	}
	// If user@host form is used, also disallow leading '-' on the host part.
	if _, after, hasAt := strings.Cut(host, "@"); hasAt {
		if after == "" || after[0] == '-' || after == "." || after == ".." {
			return fmt.Errorf("invalid ssh host %q", SanitizeText(host))
		}
	}
	return nil
}

// NormalizeSSHHosts trims, validates, deduplicates, and caps a list of --ssh targets.
func NormalizeSSHHosts(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ",") {
			host := strings.TrimSpace(part)
			if host == "" {
				continue
			}
			if err := ValidateSSHHost(host); err != nil {
				return nil, err
			}
			if _, dup := seen[host]; dup {
				continue
			}
			if len(out) >= maxSSHHosts {
				return nil, fmt.Errorf("too many --ssh hosts (maximum %d)", maxSSHHosts)
			}
			seen[host] = struct{}{}
			out = append(out, host)
		}
	}
	return out, nil
}

// BuildSSHArgs returns the fixed, non-interpolated argv passed directly to the system
// `ssh` binary for the primary remote probe (`crolendar-core --dump`). Enforces
// StrictHostKeyChecking=yes (TR-1), BatchMode=yes / no-TTY / no-stdin (TR-8),
// forwarding disabled, `--` option terminator, single host argv element, and the
// fixed remote command (TR-2).
func BuildSSHArgs(host string) ([]string, error) {
	return buildSSHArgsForCommand(host, sshRemoteCoreCommand)
}

// BuildSSHFallbackArgs returns the fixed, non-interpolated argv for the fallback
// remote command (`crolendar --dump`) used only when `crolendar-core --dump` exits
// with code 127 (command not found) (TR-2).
func BuildSSHFallbackArgs(host string) ([]string, error) {
	return buildSSHArgsForCommand(host, sshRemoteFallbackCommand)
}

func buildSSHArgsForCommand(host, remoteCmd string) ([]string, error) {
	if err := ValidateSSHHost(host); err != nil {
		return nil, err
	}
	return []string{
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "PermitLocalCommand=no",
		"-o", "ConnectTimeout=" + sshConnectTimeoutS,
		"-o", "ServerAliveInterval=" + sshServerAliveIntS,
		"-o", "ServerAliveCountMax=" + sshServerAliveCount,
		"-o", "ClearAllForwardings=yes",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "RequestTTY=no",
		"-T",
		"-n",
		"--",
		host,
		remoteCmd,
	}, nil
}

// SSHProvider is a read-only JobProvider that queries one remote host by executing
// `ssh <fixed-args> -- <host> "crolendar-core --dump"` (falling back to
// `"crolendar --dump"` only on exit 127) and decoding the remote DumpEnvelope.
// One SSHProvider instance is registered per host so ProviderLoader executes all hosts
// concurrently with independent timeouts and per-host failure retention (TR-4, TR-9).
type SSHProvider struct {
	host        string
	runner      sshRunnerFunc
	auditLogger *SecurityAuditLogger
}

// SetAuditLogger attaches an optional Wave 0 security audit logger for recording
// host-key and authentication failures without leaking raw SSH stderr.
func (p *SSHProvider) SetAuditLogger(l *SecurityAuditLogger) {
	if p == nil {
		return
	}
	p.auditLogger = l
}

// NewSSHProvider creates a read-only SSH transport provider for a single validated host.
func NewSSHProvider(host string) (*SSHProvider, error) {
	host = strings.TrimSpace(host)
	if err := ValidateSSHHost(host); err != nil {
		return nil, err
	}
	return &SSHProvider{
		host:   host,
		runner: defaultSSHRunner,
	}, nil
}

// Host returns the validated SSH target alias/hostname.
func (p *SSHProvider) Host() string {
	return p.host
}

// Name returns the host-namespaced provider source name ("ssh:<host>") (TR-6).
func (p *SSHProvider) Name() string {
	return sshSourcePrefix + p.host
}

// ListJobs runs `crolendar-core --dump` on the remote host over SSH (falling back
// strictly on exit 127 to `crolendar --dump`) and returns host-namespaced JobSpecs,
// capped sanitized warnings, and skipped-entry counts.
func (p *SSHProvider) ListJobs(ctx context.Context) (ProviderResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	coreArgs, err := BuildSSHArgs(p.host)
	if err != nil {
		return ProviderResult{}, err
	}
	runner := p.runner
	if runner == nil {
		runner = defaultSSHRunner
	}

	triedFallback := false
	stdout, truncated, stderr, exitCode, runErr := runner(ctx, coreArgs...)
	if !truncated && runErr != nil && !errors.Is(runErr, exec.ErrNotFound) && ctx.Err() == nil && exitCode == 127 {
		triedFallback = true
		fallbackArgs, fbErr := BuildSSHFallbackArgs(p.host)
		if fbErr != nil {
			return ProviderResult{}, fbErr
		}
		stdout, truncated, stderr, exitCode, runErr = runner(ctx, fallbackArgs...)
	}
	if truncated {
		return ProviderResult{}, fmt.Errorf("remote host %s: dump output exceeds %d-byte limit", p.host, maxDumpJSONBytes)
	}
	if runErr != nil {
		classified := classifySSHError(p.host, stderr, exitCode, runErr, ctx.Err(), triedFallback)
		if p.auditLogger != nil && classified != nil {
			if reason := sshPollFailureReasonCode(classified); reason != "" {
				if auditErr := p.auditLogger.Emit(SecurityAuditInput{
					Event:      AuditEventSSHPollFailed,
					Outcome:    AuditOutcomeFailure,
					Channel:    AuditChannelSystem,
					TargetRef:  "host:" + p.host,
					ReasonCode: reason,
				}); auditErr != nil {
					return ProviderResult{}, fmt.Errorf("%w (security audit warning: %s)", classified, FormatSafeError(auditErr))
				}
			}
		}
		return ProviderResult{}, classified
	}

	env, err := DecodeDumpEnvelope(stdout)
	if err != nil {
		return ProviderResult{}, fmt.Errorf("remote host %s: %w", p.host, err)
	}

	var warnings []string
	var unavailableSources []string
	seenUnavail := make(map[string]struct{})
	skippedTotal := 0
	anyRemoteOK := false
	anyRemoteErr := false
	anyRemoteUnavail := false
	for _, st := range env.Statuses {
		skippedTotal += st.SkippedCount
		if st.Error != "" {
			anyRemoteErr = true
			name := SanitizeText(st.Name)
			if name == "" {
				name = "remote"
			}
			warnings = append(warnings, fmt.Sprintf("%s (%s): %s", p.host, name, SanitizeText(st.Error)))
		} else if st.Unavailable {
			anyRemoteUnavail = true
			name := truncateUTF8Bytes(SanitizeText(st.Name), maxJobKeyBytes)
			if name != "" && len(unavailableSources) < maxDumpStatuses {
				if _, dup := seenUnavail[name]; !dup {
					seenUnavail[name] = struct{}{}
					unavailableSources = append(unavailableSources, name)
				}
			}
		} else {
			anyRemoteOK = true
		}
		for _, w := range st.Warnings {
			if clean := SanitizeText(w); clean != "" {
				warnings = append(warnings, fmt.Sprintf("%s: %s", p.host, clean))
			}
		}
	}
	for _, w := range env.Warnings {
		if clean := SanitizeText(w); clean != "" {
			warnings = append(warnings, fmt.Sprintf("%s: %s", p.host, clean))
		}
	}
	if len(env.Statuses) == 0 {
		warnings = append(warnings, fmt.Sprintf("%s: remote dump reported zero provider statuses", p.host))
	}
	warnings = sanitizeAndCapWarnings(warnings)

	allRemoteFailed := len(env.Statuses) > 0 && anyRemoteErr && !anyRemoteOK
	allRemoteUnavailable := len(env.Statuses) > 0 && anyRemoteUnavail && !anyRemoteOK && !anyRemoteErr
	hostileEmptyStatuses := len(env.Statuses) == 0 && len(env.Jobs) == 0
	if len(env.Jobs) == 0 && allRemoteFailed {
		detail := "all remote providers failed"
		if len(warnings) > 0 {
			detail = warnings[0]
		}
		return ProviderResult{Warnings: warnings, SkippedCount: skippedTotal, UnavailableSources: unavailableSources}, fmt.Errorf("remote host %s: %s", p.host, detail)
	}

	sourceName := p.Name()
	jobs := make([]JobSpec, 0, len(env.Jobs))
	for _, job := range env.Jobs {
		remoteSource := SanitizeText(job.Source)
		if remoteSource == "" {
			remoteSource = "remote"
		}
		// Namespace remote ID with remote source so cron and systemd jobs from
		// the same host cannot collide under Source="ssh:<host>" (TR-6).
		job.ID = sshJobID(remoteSource, job.ID)
		job.Source = sourceName
		if job.Owner == "" {
			job.Owner = remoteSource
		} else {
			job.Owner = truncateUTF8Bytes(fmt.Sprintf("%s/%s", remoteSource, SanitizeText(job.Owner)), maxJobSpecOwnerBytes)
		}
		if job.RawSourceRef != "" {
			job.RawSourceRef = truncateUTF8Bytes(fmt.Sprintf("%s:%s", p.host, SanitizeText(job.RawSourceRef)), maxJobSpecRawSourceRefBytes)
		} else {
			job.RawSourceRef = truncateUTF8Bytes(fmt.Sprintf("%s:%s", p.host, remoteSource), maxJobSpecRawSourceRefBytes)
		}
		jobs = append(jobs, job)
	}

	proposalsSummary := CloneDumpProposalsSummary(env.Proposals)
	if proposalsSummary == nil {
		// IN-3: older crolendar-core without proposals summary field -> unknown, never 0.
		proposalsSummary = &DumpProposalsSummary{State: ProposalsSummaryUnknown}
	}

	return ProviderResult{
		Jobs:               jobs,
		Warnings:           warnings,
		SkippedCount:       skippedTotal,
		Unavailable:        (allRemoteUnavailable || hostileEmptyStatuses) && len(jobs) == 0,
		UnavailableSources: unavailableSources,
		History:            env.History,
		Proposals:          proposalsSummary,
	}, nil
}

// sshJobID combines remoteSource and remoteID while guaranteeing <= maxJobKeyBytes (256).
func sshJobID(remoteSource, remoteID string) string {
	raw := remoteSource + ":" + remoteID
	if len(raw) <= maxJobKeyBytes {
		return raw
	}
	sum := sha256.Sum256([]byte(raw))
	hashPrefix := hex.EncodeToString(sum[:12]) // 24 hex chars
	prefix := truncateUTF8Bytes(remoteSource, 48) + ":" + hashPrefix + ":"
	rem := maxJobKeyBytes - len(prefix)
	if rem <= 0 {
		return truncateUTF8Bytes(hashPrefix, maxJobKeyBytes)
	}
	return prefix + truncateUTF8Bytes(remoteID, rem)
}

func defaultSSHRunner(ctx context.Context, args ...string) ([]byte, bool, string, int, error) {
	cmd := exec.CommandContext(ctx, "ssh", args...)
	cmd.Env = subprocessEnvWithCLocale()
	cmd.Stdin = nil
	cmd.WaitDelay = 2 * time.Second

	stdoutBuf := &limitedBuffer{limit: maxDumpJSONBytes + 1}
	stderrBuf := &limitedBuffer{limit: maxSSHStderrBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	rawOut := stdoutBuf.buf.Bytes()
	truncated := len(rawOut) > maxDumpJSONBytes
	return rawOut, truncated, stderrBuf.buf.String(), exitCode, err
}

// SSHTestKind classifies the outcome of a live SSH host probe or reload status.
type SSHTestKind string

const (
	SSHTestOK          SSHTestKind = "ok"
	SSHTestPartial     SSHTestKind = "partial"
	SSHTestUnavailable SSHTestKind = "unavailable"
	SSHTestHostKey     SSHTestKind = "host-key"
	SSHTestAuthFailed  SSHTestKind = "auth-failed"
	SSHTestNoCrolendar SSHTestKind = "no-crolendar"
	SSHTestUnreachable SSHTestKind = "unreachable"
	SSHTestTimeout     SSHTestKind = "timeout"
	SSHTestBadOutput   SSHTestKind = "bad-output"
	SSHTestFailed      SSHTestKind = "error"
)

// SSHTestResult holds the bounded, sanitized outcome of probing one SSH target.
type SSHTestResult struct {
	Target   string
	Kind     SSHTestKind
	JobCount int
	Summary  string
	Err      error
}

// ClassifySSHErrorKind maps an SSHProvider error into a stable display category.
func ClassifySSHErrorKind(err error) SSHTestKind {
	if err == nil {
		return SSHTestOK
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "host key verification failed"):
		return SSHTestHostKey
	case strings.Contains(lower, "non-interactive ssh authentication failed"):
		return SSHTestAuthFailed
	case strings.Contains(lower, "crolendar binary not found"):
		return SSHTestNoCrolendar
	case strings.Contains(lower, "timed out"):
		return SSHTestTimeout
	case strings.Contains(lower, "unreachable") || strings.Contains(lower, "ssh binary not found"):
		return SSHTestUnreachable
	case strings.Contains(lower, "remote dump") || strings.Contains(lower, "dump output exceeds") || strings.Contains(lower, "schema_version") || strings.Contains(lower, "timezone"):
		return SSHTestBadOutput
	default:
		return SSHTestFailed
	}
}

// TestSSHHost runs a single bounded read-only `crolendar --dump` probe against target
// under defaultProviderTimeout (5s) and returns a classified status for the UI (HM-5).
func TestSSHHost(ctx context.Context, target string) SSHTestResult {
	return testSSHHostWithRunner(ctx, target, nil)
}

func testSSHHostWithRunner(ctx context.Context, target string, runner sshRunnerFunc) SSHTestResult {
	cleanTarget := strings.TrimSpace(target)
	p, err := NewSSHProvider(cleanTarget)
	if err != nil {
		return SSHTestResult{
			Target:  SanitizeText(cleanTarget),
			Kind:    SSHTestFailed,
			Summary: SanitizeText(err.Error()),
			Err:     err,
		}
	}
	if runner != nil {
		p.runner = runner
	}
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, defaultProviderTimeout)
	defer cancel()

	res, err := p.ListJobs(probeCtx)
	if err != nil {
		kind := ClassifySSHErrorKind(err)
		return SSHTestResult{
			Target:  p.host,
			Kind:    kind,
			Summary: fmt.Sprintf("%s: %s", kind, SanitizeText(err.Error())),
			Err:     err,
		}
	}
	jobLabel := fmt.Sprintf("%d jobs", len(res.Jobs))
	if len(res.Jobs) == 1 {
		jobLabel = "1 job"
	}
	kind := SSHTestOK
	summary := fmt.Sprintf("ok (%s)", jobLabel)
	if res.Unavailable {
		kind = SSHTestUnavailable
		summary = "unavailable (no active schedulers)"
	} else if len(res.UnavailableSources) > 0 {
		kind = SSHTestPartial
		summary = fmt.Sprintf("partial (%s; unavailable: %s)", jobLabel, strings.Join(res.UnavailableSources, ", "))
	}
	if len(res.Warnings) > 0 {
		summary = fmt.Sprintf("%s, %d warning(s)", summary, len(res.Warnings))
	}
	return SSHTestResult{
		Target:   p.host,
		Kind:     kind,
		JobCount: len(res.Jobs),
		Summary:  summary,
	}
}

func isRemoteBinaryNotFound(lowerStderr string, exitCode int) bool {
	if exitCode == 127 {
		return true
	}
	// Restrict non-127 matching to explicit shell command-not-found diagnostics so
	// runtime errors from an installed binary (e.g. "crolendar-core error: ... not found")
	// are never misclassified as SSHTestNoCrolendar.
	for _, pat := range []string{
		"crolendar-core: command not found",
		"crolendar-core: not found",
		"crolendar-core: no such file",
		"'crolendar-core' is not recognized",
		"crolendar: command not found",
		"crolendar: not found",
		"crolendar: no such file",
		"'crolendar' is not recognized",
	} {
		if strings.Contains(lowerStderr, pat) {
			return true
		}
	}
	return false
}

func classifySSHError(host, stderr string, exitCode int, runErr, ctxErr error, triedFallback bool) error {
	if errors.Is(runErr, exec.ErrNotFound) {
		return fmt.Errorf("remote host %s: ssh binary not found in PATH", host)
	}
	if errors.Is(ctxErr, context.DeadlineExceeded) || errors.Is(runErr, context.DeadlineExceeded) {
		return fmt.Errorf("remote host %s: ssh timed out", host)
	}
	if errors.Is(ctxErr, context.Canceled) || errors.Is(runErr, context.Canceled) {
		return fmt.Errorf("remote host %s: ssh cancelled", host)
	}

	cleanStderr := truncateUTF8Bytes(SanitizeText(strings.TrimSpace(stderr)), maxDumpErrorMsgBytes)
	lower := strings.ToLower(cleanStderr)

	switch {
	case strings.Contains(lower, "host key verification failed") ||
		strings.Contains(lower, "remote host identification has changed") ||
		strings.Contains(lower, "offending") && strings.Contains(lower, "key"):
		return fmt.Errorf("remote host %s: SSH host key verification failed (check known_hosts)", host)
	case strings.Contains(lower, "permission denied") ||
		strings.Contains(lower, "authentication failed") ||
		strings.Contains(lower, "publickey"):
		return fmt.Errorf("remote host %s: non-interactive SSH authentication failed (check ssh-agent or ~/.ssh/config)", host)
	case isRemoteBinaryNotFound(lower, exitCode):
		if triedFallback {
			return fmt.Errorf("remote host %s: crolendar binary not found on remote host (tried crolendar-core and crolendar)", host)
		}
		return fmt.Errorf("remote host %s: crolendar binary not found on remote host", host)
	case strings.Contains(lower, "connection timed out") || strings.Contains(lower, "operation timed out"):
		return fmt.Errorf("remote host %s: ssh connection timed out", host)
	case strings.Contains(lower, "could not resolve hostname") ||
		strings.Contains(lower, "connection refused") ||
		strings.Contains(lower, "no route to host") ||
		strings.Contains(lower, "network is unreachable"):
		return fmt.Errorf("remote host %s: unreachable (%s)", host, cleanStderr)
	case cleanStderr != "":
		return fmt.Errorf("remote host %s: ssh failed: %s", host, cleanStderr)
	default:
		return fmt.Errorf("remote host %s: ssh failed: %s", host, SanitizeText(runErr.Error()))
	}
}

func sshPollFailureReasonCode(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "host key verification failed"):
		return "host_key_failed"
	case strings.Contains(msg, "authentication failed"):
		return "auth_failed"
	default:
		return ""
	}
}
