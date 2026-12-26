package sshinit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/CodeFXR/Crolendar/internal/core"
)

const (
	defaultCommandTimeout = 6 * time.Second
	maxOutputBytes        = 64 * 1024
	defaultReleaseVersion = "0.4.0"
)

// CommandRunner executes a local command with bounded stdout/stderr for testability.
type CommandRunner func(ctx context.Context, stdin []byte, name string, args ...string) (stdout, stderr []byte, exitCode int, err error)

func subprocessEnvWithCLocale() []string {
	base := os.Environ()
	env := make([]string, 0, len(base)+2)
	for _, kv := range base {
		key, _, hasEq := strings.Cut(kv, "=")
		if hasEq {
			switch key {
			case "LC_ALL", "LC_MESSAGES", "LANGUAGE", "LANG":
				continue
			}
		}
		env = append(env, kv)
	}
	return append(env, "LC_ALL=C", "LANG=C")
}

func interactiveSSHEnv() []string {
	base := os.Environ()
	env := make([]string, 0, len(base))
	for _, kv := range base {
		key, _, hasEq := strings.Cut(kv, "=")
		if hasEq {
			switch key {
			case "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE":
				continue
			}
		}
		env = append(env, kv)
	}
	return env
}

func validateSafeIdentityPath(field, p string) error {
	if p == "" {
		return fmt.Errorf("%s must not be empty", field)
	}
	if p[0] == '-' {
		return fmt.Errorf("invalid %s", field)
	}
	for _, r := range p {
		if core.IsBlockedControlRune(r) || r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s contains forbidden control character", field)
		}
		switch r {
		case '`', '$', '"', '\'', '\\', ';', '|', '&', '<', '>', '(', ')', '*', '?', '[', ']', '{', '}', '!', '\n', '\r':
			return fmt.Errorf("%s contains unsafe shell metacharacter", field)
		}
	}
	return nil
}

func defaultRunner(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = subprocessEnvWithCLocale()
	cmd.WaitDelay = 2 * time.Second
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	} else {
		cmd.Stdin = nil
	}
	var outBuf, errBuf cappedBuffer
	outBuf.limit = maxOutputBytes
	errBuf.limit = maxOutputBytes
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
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
	return outBuf.buf.Bytes(), errBuf.buf.Bytes(), exitCode, err
}

type cappedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

// ResolvedSSHConfig holds the read-only local resolution from `ssh -G -- <target>`.
type ResolvedSSHConfig struct {
	Target                 string
	HostName               string
	Port                   int
	User                   string
	UserKnownHostsFiles    []string
	GlobalKnownHosts       []string
	IdentityFiles          []string
	HashKnownHosts         bool
	ViaProxy               bool
	HostKeyAlias           string
	KnownHostsCommand      string
	CanonicalizeHostname   string
	UserKnownHostsDisabled bool
}

// KnownHostsPattern returns the OpenSSH known_hosts host lookup key ("host" or "[host]:port").
func (c ResolvedSSHConfig) KnownHostsPattern() string {
	host := strings.TrimPrefix(strings.TrimSuffix(c.HostName, "]"), "[")
	if c.Port != 0 && c.Port != 22 {
		return fmt.Sprintf("[%s]:%d", host, c.Port)
	}
	return host
}

// PrimaryKnownHostsPath returns the user's primary writable known_hosts path.
func (c ResolvedSSHConfig) PrimaryKnownHostsPath() (string, error) {
	for _, p := range c.UserKnownHostsFiles {
		exp, err := expandHomePath(p)
		if err == nil && exp != "" && exp != "/dev/null" && !strings.EqualFold(exp, "none") {
			return exp, nil
		}
	}
	if c.UserKnownHostsDisabled {
		return "", errors.New("UserKnownHostsFile is set to none or /dev/null; cannot persist host keys safely")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", errors.New("cannot determine user home directory for known_hosts")
	}
	return filepath.Join(home, ".ssh", "known_hosts"), nil
}

// ResolveSSHConfig runs `ssh -G -- <target>` locally (zero network traffic) to resolve
// aliases, HostName, Port, UserKnownHostsFile, IdentityFile, and ProxyJump/ProxyCommand.
func ResolveSSHConfig(ctx context.Context, target string) (ResolvedSSHConfig, error) {
	return resolveSSHConfigWithRunner(ctx, target, defaultRunner)
}

func resolveSSHConfigWithRunner(ctx context.Context, target string, run CommandRunner) (ResolvedSSHConfig, error) {
	cleanTarget := strings.TrimSpace(target)
	if err := core.ValidateSSHHost(cleanTarget); err != nil {
		return ResolvedSSHConfig{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cctx, cancel := context.WithTimeout(ctx, defaultCommandTimeout)
	defer cancel()

	stdout, stderr, _, err := run(cctx, nil, "ssh", "-G", "--", cleanTarget)
	if err != nil {
		msg := core.SanitizeText(strings.TrimSpace(string(stderr)))
		if msg == "" {
			msg = core.SanitizeText(err.Error())
		}
		return ResolvedSSHConfig{}, fmt.Errorf("ssh -G failed: %s", msg)
	}
	return parseSSHConfigOutput(cleanTarget, string(stdout))
}

func parseSSHConfigOutput(target, output string) (ResolvedSSHConfig, error) {
	cfg := ResolvedSSHConfig{
		Target: target,
		Port:   22,
	}
	sawUserKnownHostsFile := false
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		key, val, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		switch key {
		case "hostname":
			if val != "" {
				cfg.HostName = val
			}
		case "port":
			if p, err := strconv.Atoi(val); err == nil && p > 0 && p <= 65535 {
				cfg.Port = p
			}
		case "user":
			cfg.User = val
		case "userknownhostsfile":
			sawUserKnownHostsFile = true
			for _, f := range strings.Fields(val) {
				if f != "" && !strings.EqualFold(f, "none") && f != "/dev/null" {
					cfg.UserKnownHostsFiles = append(cfg.UserKnownHostsFiles, f)
				}
			}
		case "globalknownhostsfile":
			for _, f := range strings.Fields(val) {
				if f != "" && !strings.EqualFold(f, "none") {
					cfg.GlobalKnownHosts = append(cfg.GlobalKnownHosts, f)
				}
			}
		case "identityfile":
			if val != "" && !strings.EqualFold(val, "none") {
				cfg.IdentityFiles = append(cfg.IdentityFiles, val)
			}
		case "hashknownhosts":
			cfg.HashKnownHosts = strings.EqualFold(val, "yes")
		case "proxyjump", "proxycommand":
			if val != "" && !strings.EqualFold(val, "none") {
				cfg.ViaProxy = true
			}
		case "hostkeyalias":
			if val != "" && !strings.EqualFold(val, "none") {
				cfg.HostKeyAlias = val
			}
		case "knownhostscommand":
			if val != "" && !strings.EqualFold(val, "none") {
				cfg.KnownHostsCommand = val
			}
		case "canonicalizehostname":
			if val != "" {
				cfg.CanonicalizeHostname = strings.ToLower(val)
			}
		}
	}
	if sawUserKnownHostsFile && len(cfg.UserKnownHostsFiles) == 0 {
		cfg.UserKnownHostsDisabled = true
	}
	if cfg.HostName == "" {
		// Fall back to target host component if ssh -G omitted hostname.
		h := target
		if _, after, hasAt := strings.Cut(target, "@"); hasAt {
			h = after
		}
		cfg.HostName = h
	}
	if err := validateResolvedHostName(cfg.HostName); err != nil {
		return ResolvedSSHConfig{}, err
	}
	return cfg, nil
}

func validateResolvedHostName(host string) error {
	h := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	if h == "" || h[0] == '-' || h == "." || h == ".." {
		return fmt.Errorf("invalid resolved ssh hostname %q", core.SanitizeText(host))
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == ':'
		if !ok {
			return fmt.Errorf("invalid character in resolved ssh hostname %q", core.SanitizeText(host))
		}
	}
	return nil
}

// HostKeyState describes the result of inspecting known_hosts and scanning the remote host.
type HostKeyState string

const (
	HostKeyUnknown     HostKeyState = "unknown"
	HostKeyChanged     HostKeyState = "changed"
	HostKeyViaProxy    HostKeyState = "via-proxy"
	HostKeyUnreachable HostKeyState = "unreachable"
)

// ScannedKey is a single validated host public key + its SHA-256 fingerprint.
type ScannedKey struct {
	KeyType     string
	Fingerprint string
	Line        string // Exact validated known_hosts line ready to append
}

// HostKeyInspection is the sanitized result shown in the TUI/CLI before trusting a key.
type HostKeyInspection struct {
	Target          string
	Resolved        ResolvedSSHConfig
	State           HostKeyState
	KnownHostsPath  string
	ExistingInFiles []string
	Keys            []ScannedKey
	Error           string
}

var allowedKeyTypes = map[string]bool{
	"ssh-ed25519":                        true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"ssh-rsa":                            true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
}

var hashedHostPatternRe = regexp.MustCompile(`^\|1\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+$`)

// InspectHostKey checks whether target already has an entry in known_hosts (indicating a
// host-key change / mismatch, which MUST hard-stop with no override under TR-1) or is
// genuinely unknown, in which case it scans the remote key and computes SHA-256 fingerprints.
func InspectHostKey(ctx context.Context, target string) HostKeyInspection {
	return inspectHostKeyWithRunner(ctx, target, defaultRunner)
}

func inspectHostKeyWithRunner(ctx context.Context, target string, run CommandRunner) HostKeyInspection {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg, err := resolveSSHConfigWithRunner(ctx, target, run)
	if err != nil {
		return HostKeyInspection{
			Target: core.SanitizeText(strings.TrimSpace(target)),
			State:  HostKeyUnreachable,
			Error:  core.SanitizeText(err.Error()),
		}
	}
	primaryPath, pathErr := cfg.PrimaryKnownHostsPath()
	if pathErr != nil {
		return HostKeyInspection{
			Target:   cfg.Target,
			Resolved: cfg,
			State:    HostKeyUnreachable,
			Error:    core.SanitizeText(pathErr.Error()),
		}
	}
	if cfg.KnownHostsCommand != "" {
		return HostKeyInspection{
			Target:         cfg.Target,
			Resolved:       cfg,
			State:          HostKeyUnreachable,
			KnownHostsPath: primaryPath,
			Error:          "SSH config sets KnownHostsCommand; verify host keys directly with OpenSSH",
		}
	}
	if cfg.HostKeyAlias != "" {
		return HostKeyInspection{
			Target:         cfg.Target,
			Resolved:       cfg,
			State:          HostKeyUnreachable,
			KnownHostsPath: primaryPath,
			Error:          "SSH config sets HostKeyAlias; verify host keys directly with OpenSSH",
		}
	}
	if cfg.CanonicalizeHostname != "" && cfg.CanonicalizeHostname != "no" {
		return HostKeyInspection{
			Target:         cfg.Target,
			Resolved:       cfg,
			State:          HostKeyUnreachable,
			KnownHostsPath: primaryPath,
			Error:          "SSH config enables CanonicalizeHostname; verify host keys directly with OpenSSH",
		}
	}

	// Step 1: Check ALL known_hosts files (user + global) for an existing entry.
	// If ANY entry exists when ssh already returned host-key verification failure,
	// this is a CHANGED/MISMATCHED host key: hard stop, never offer override (TR-1).
	pattern := cfg.KnownHostsPattern()
	checkFiles := make([]string, 0, len(cfg.UserKnownHostsFiles)+len(cfg.GlobalKnownHosts)+1)
	seenFiles := make(map[string]struct{})
	addCheckFile := func(raw string) {
		exp, err := expandHomePath(raw)
		if err != nil || exp == "" || exp == "/dev/null" {
			return
		}
		if _, dup := seenFiles[exp]; dup {
			return
		}
		seenFiles[exp] = struct{}{}
		checkFiles = append(checkFiles, exp)
	}
	addCheckFile(primaryPath)
	for _, f := range cfg.UserKnownHostsFiles {
		addCheckFile(f)
	}
	for _, f := range cfg.GlobalKnownHosts {
		addCheckFile(f)
	}

	var existingIn []string
	for _, kf := range checkFiles {
		if _, statErr := os.Stat(kf); statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				continue
			}
			return HostKeyInspection{
				Target:         cfg.Target,
				Resolved:       cfg,
				State:          HostKeyUnreachable,
				KnownHostsPath: primaryPath,
				Error:          fmt.Sprintf("cannot inspect known_hosts %s (%s); refusing to guess host key state", kf, core.SanitizeText(statErr.Error())),
			}
		}
		cctx, cancel := context.WithTimeout(ctx, defaultCommandTimeout)
		stdout, stderr, exitCode, runErr := run(cctx, nil, "ssh-keygen", "-F", pattern, "-f", kf)
		cancel()
		if exitCode == 0 && strings.TrimSpace(string(stdout)) != "" {
			existingIn = append(existingIn, kf)
			continue
		}
		if exitCode != 1 || strings.TrimSpace(string(stderr)) != "" || (runErr != nil && exitCode == -1) {
			errMsg := core.SanitizeText(strings.TrimSpace(string(stderr)))
			if errMsg == "" && runErr != nil {
				errMsg = core.SanitizeText(runErr.Error())
			}
			if errMsg == "" {
				errMsg = fmt.Sprintf("ssh-keygen -F exited with code %d", exitCode)
			}
			return HostKeyInspection{
				Target:         cfg.Target,
				Resolved:       cfg,
				State:          HostKeyUnreachable,
				KnownHostsPath: primaryPath,
				Error:          fmt.Sprintf("cannot inspect existing known_hosts %s (%s); refusing to guess host key state", kf, errMsg),
			}
		}
	}
	if len(existingIn) > 0 {
		return HostKeyInspection{
			Target:          cfg.Target,
			Resolved:        cfg,
			State:           HostKeyChanged,
			KnownHostsPath:  primaryPath,
			ExistingInFiles: existingIn,
			Error:           fmt.Sprintf("existing host key mismatch in %s (possible MITM or host reinstall; remove the old key manually after out-of-band verification)", existingIn[0]),
		}
	}

	// Step 2: If host is reached via ProxyJump / ProxyCommand, direct ssh-keyscan
	// from this workstation cannot reach it. Direct user to OpenSSH interactive verify.
	if cfg.ViaProxy {
		return HostKeyInspection{
			Target:         cfg.Target,
			Resolved:       cfg,
			State:          HostKeyViaProxy,
			KnownHostsPath: primaryPath,
		}
	}

	// Step 3: Scan host key directly via ssh-keyscan and compute SHA-256 fingerprints.
	scanHost := strings.TrimPrefix(strings.TrimSuffix(cfg.HostName, "]"), "[")
	scanArgs := []string{"-T", "4", "-p", strconv.Itoa(cfg.Port), "-t", "ed25519,ecdsa,rsa"}
	if cfg.HashKnownHosts {
		scanArgs = append(scanArgs, "-H")
	}
	scanArgs = append(scanArgs, "--", scanHost)

	cctx, cancel := context.WithTimeout(ctx, defaultCommandTimeout)
	stdout, stderr, _, scanErr := run(cctx, nil, "ssh-keyscan", scanArgs...)
	cancel()

	rawLines := parseAndValidateKeyscanLines(string(stdout), pattern, cfg.HashKnownHosts)
	if len(rawLines) == 0 {
		errMsg := core.SanitizeText(strings.TrimSpace(string(stderr)))
		if errMsg == "" && scanErr != nil {
			errMsg = core.SanitizeText(scanErr.Error())
		}
		if errMsg == "" {
			errMsg = fmt.Sprintf("no SSH host key returned by %s:%d", scanHost, cfg.Port)
		}
		return HostKeyInspection{
			Target:         cfg.Target,
			Resolved:       cfg,
			State:          HostKeyUnreachable,
			KnownHostsPath: primaryPath,
			Error:          errMsg,
		}
	}

	// Compute SHA-256 fingerprint for each validated key via `ssh-keygen -E sha256 -lf -`.
	keys := make([]ScannedKey, 0, len(rawLines))
	for _, entry := range rawLines {
		fctx, fcancel := context.WithTimeout(ctx, defaultCommandTimeout)
		fpOut, _, fpExit, fpErr := run(fctx, []byte(entry.line+"\n"), "ssh-keygen", "-E", "sha256", "-lf", "-")
		fcancel()
		if fpErr != nil || fpExit != 0 {
			continue
		}
		fp := extractSHA256Fingerprint(string(fpOut))
		if fp == "" {
			continue
		}
		keys = append(keys, ScannedKey{
			KeyType:     entry.keyType,
			Fingerprint: fp,
			Line:        entry.line,
		})
	}
	if len(keys) == 0 {
		return HostKeyInspection{
			Target:         cfg.Target,
			Resolved:       cfg,
			State:          HostKeyUnreachable,
			KnownHostsPath: primaryPath,
			Error:          "failed to compute SHA-256 fingerprint for scanned host key",
		}
	}

	// Prefer ed25519 first if multiple key types were returned.
	return HostKeyInspection{
		Target:         cfg.Target,
		Resolved:       cfg,
		State:          HostKeyUnknown,
		KnownHostsPath: primaryPath,
		Keys:           prioritizeScannedKeys(keys),
	}
}

type validatedKeyLine struct {
	keyType string
	line    string
}

func parseAndValidateKeyscanLines(output, expectedPattern string, hashed bool) []validatedKeyLine {
	var out []validatedKeyLine
	seenType := make(map[string]struct{})
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Reject any control characters or markers (@cert-authority, @revoked).
		if strings.HasPrefix(line, "@") || core.SanitizeText(line) != line {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			continue
		}
		hostField, keyType, b64Key := fields[0], fields[1], fields[2]
		if !allowedKeyTypes[keyType] {
			continue
		}
		if hashed {
			if !hashedHostPatternRe.MatchString(hostField) {
				continue
			}
		} else if hostField != expectedPattern {
			continue
		}
		rawKey, err := base64.StdEncoding.DecodeString(b64Key)
		if err != nil || len(rawKey) < 16 {
			continue
		}
		if _, dup := seenType[keyType]; dup {
			continue
		}
		seenType[keyType] = struct{}{}
		out = append(out, validatedKeyLine{
			keyType: keyType,
			line:    hostField + " " + keyType + " " + b64Key,
		})
	}
	return out
}

func extractSHA256Fingerprint(output string) string {
	for _, field := range strings.Fields(output) {
		if strings.HasPrefix(field, "SHA256:") && len(field) > len("SHA256:")+10 {
			return core.SanitizeText(field)
		}
	}
	return ""
}

func prioritizeScannedKeys(keys []ScannedKey) []ScannedKey {
	rank := func(kt string) int {
		switch kt {
		case "ssh-ed25519":
			return 0
		case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
			return 1
		case "ssh-rsa":
			return 2
		default:
			return 3
		}
	}
	ordered := append([]ScannedKey(nil), keys...)
	for i := 1; i < len(ordered); i++ {
		for j := i; j > 0 && rank(ordered[j].KeyType) < rank(ordered[j-1].KeyType); j-- {
			ordered[j], ordered[j-1] = ordered[j-1], ordered[j]
		}
	}
	return ordered
}

var appendHostTrustAuditLineFn = appendHostTrustAuditLine

// TrustHostKeys appends the scanned, strictly validated host-key lines from an Unknown
// inspection into the user's known_hosts file with symlink refusal and atomic replacement,
// and appends a durable audit entry to host_trust_audit.jsonl (Dread #1).
// Refuses to run unless inspection.State == HostKeyUnknown (never overrides Changed keys).
func TrustHostKeys(inspection HostKeyInspection) error {
	_, err := TrustHostKeysWithActorResult(inspection, "user")
	return err
}

// TrustHostKeysWithActor behaves like TrustHostKeys and records actor (e.g.
// "user:cli" or "user:tui") in the local host trust audit log (Dread #1).
func TrustHostKeysWithActor(inspection HostKeyInspection, actor string) error {
	_, err := TrustHostKeysWithActorResult(inspection, actor)
	return err
}

// TrustHostKeysWithActorResult performs two-phase audit-first host-key trust:
//  1. Pre-mutation: verifies audit target and durably fsyncs known_hosts_trust_intent
//     before touching known_hosts (fails closed on any audit error).
//  2. Mutation: appends validated host keys atomically (idempotent no-op success if
//     the exact same key set is already present with no conflicting keys; refuses on
//     any differing existing key per TR-1).
//  3. Post-mutation: records known_hosts_trusted; if this completion audit write
//     fails after known_hosts was already updated, returns a visible non-fatal
//     warning with nil error (R2) because trust intent is already durable on disk.
func TrustHostKeysWithActorResult(inspection HostKeyInspection, actor string) (string, error) {
	if inspection.State != HostKeyUnknown {
		return "", fmt.Errorf("refusing to trust host key in state %q", inspection.State)
	}
	if inspection.KnownHostsPath == "" {
		return "", errors.New("known_hosts path is empty")
	}
	if len(inspection.Keys) == 0 {
		return "", errors.New("no validated host keys to write")
	}
	expectedPattern := inspection.Resolved.KnownHostsPattern()
	lines := make([]string, 0, len(inspection.Keys))
	for _, k := range inspection.Keys {
		rechecked := parseAndValidateKeyscanLines(k.Line, expectedPattern, inspection.Resolved.HashKnownHosts)
		if len(rechecked) != 1 {
			return "", errors.New("refusing malformed host key line")
		}
		lines = append(lines, rechecked[0].line)
	}
	auditPath, err := ResolveHostTrustAuditPath()
	if err != nil {
		return "", fmt.Errorf("cannot resolve host trust audit log path: %w", err)
	}
	if err := verifyHostTrustAuditTarget(auditPath); err != nil {
		return "", err
	}
	intentLine, err := buildHostTrustAuditLine("known_hosts_trust_intent", inspection, actor, expectedPattern, "", time.Now())
	if err != nil {
		return "", err
	}
	// Audit-first (RC Item 5): durably fsync trust intent BEFORE mutating known_hosts
	// so a planted .1 symlink, held flock, permissive mode, or disk-full failure stops
	// closed with zero known_hosts mutation.
	if err := appendHostTrustAuditLineFn(auditPath, intentLine); err != nil {
		return "", fmt.Errorf("failed to record host trust audit intent before updating known_hosts: %w", err)
	}
	if err := appendKnownHostsAtomic(inspection.KnownHostsPath, expectedPattern, lines); err != nil {
		if failLine, bErr := buildHostTrustAuditLine("known_hosts_trust_failed", inspection, actor, expectedPattern, core.FormatSafeError(err), time.Now()); bErr == nil {
			_ = appendHostTrustAuditLineFn(auditPath, failLine)
		}
		return "", err
	}
	doneLine, err := buildHostTrustAuditLine("known_hosts_trusted", inspection, actor, expectedPattern, "", time.Now())
	if err != nil {
		return fmt.Sprintf("host key saved to known_hosts (trust intent recorded), but completion audit encoding failed: %s", core.FormatSafeError(err)), nil
	}
	if err := appendHostTrustAuditLineFn(auditPath, doneLine); err != nil {
		// R2: known_hosts is already updated and known_hosts_trust_intent is already
		// durably fsynced; return soft-warn success so onboarding is not stranded.
		return fmt.Sprintf("host key saved to known_hosts (trust intent recorded), but completion audit entry failed: %s", core.FormatSafeError(err)), nil
	}
	return "", nil
}

const (
	maxSSHAgentOutputBytes = 256 * 1024
	maxPubKeyFileBytes     = 64 * 1024
	maxLocalKeyCandidates  = 32
	maxKeyCommentBytes     = 64
)

// LocalKeyCandidate describes one single SSH public key available from ssh-agent
// or a local .pub file. Only public material is held; comments are sanitized and
// bounded before display.
type LocalKeyCandidate struct {
	Source        string // "ssh-agent", "file", or "file+ssh-agent"
	KeyType       string // e.g. "ssh-ed25519"
	Fingerprint   string // e.g. "SHA256:..."
	Comment       string // sanitized, bounded, secret-checked
	PubKeyPath    string // non-empty when backed by a local .pub file
	PublicKeyLine string // normalized "<KeyType> <base64>\n" (comment stripped)
}

// DisplayLine returns a concise, sanitized single-line representation for CLI/TUI pickers.
func (k LocalKeyCandidate) DisplayLine() string {
	var parts []string
	if k.KeyType != "" {
		parts = append(parts, core.SanitizeText(k.KeyType))
	}
	if k.Fingerprint != "" {
		parts = append(parts, core.SanitizeText(k.Fingerprint))
	}
	if len(parts) == 0 && k.PubKeyPath != "" {
		parts = append(parts, core.SanitizeText(k.PubKeyPath))
	}
	src := core.SanitizeText(k.Source)
	if src == "" {
		src = "file"
	}
	if k.PubKeyPath != "" && len(parts) > 0 && parts[0] != core.SanitizeText(k.PubKeyPath) {
		parts = append(parts, fmt.Sprintf("[%s: %s]", src, core.SanitizeText(filepath.Base(k.PubKeyPath))))
	} else {
		parts = append(parts, "["+src+"]")
	}
	if c := SanitizeSSHKeyComment(k.Comment); c != "" {
		parts = append(parts, c)
	}
	return strings.Join(parts, " ")
}

// LocalKeyInfo reports enumerated single SSH public keys ready for explicit selection.
type LocalKeyInfo struct {
	HasAgentKeys bool
	PubKeyPath   string              // First existing local .pub key (preferred ed25519)
	DefaultPath  string              // Recommended private key path if generating a new key (~/.ssh/id_ed25519)
	Keys         []LocalKeyCandidate // Bounded enumerated single-key candidates (agent + local .pub)
	Warnings     []string            // Bounded truncation/parse notices
}

// Candidates returns the list of selectable single-key candidates. If Keys is
// empty and a legacy caller populated PubKeyPath directly, returns that single
// file-backed key; never synthesizes an offer-all agent entry.
func (l LocalKeyInfo) Candidates() []LocalKeyCandidate {
	if len(l.Keys) > 0 {
		out := make([]LocalKeyCandidate, len(l.Keys))
		copy(out, l.Keys)
		return out
	}
	if clean := strings.TrimSpace(l.PubKeyPath); clean != "" {
		return []LocalKeyCandidate{{
			Source:     "file",
			PubKeyPath: clean,
		}}
	}
	return nil
}

// HasAnyKey reports whether at least one selectable single SSH public key is available.
func (l LocalKeyInfo) HasAnyKey() bool {
	return len(l.Candidates()) > 0
}

var sshKeyCommentSecretKeywords = map[string]struct{}{
	"token":         {},
	"secret":        {},
	"password":      {},
	"passwd":        {},
	"apikey":        {},
	"api_key":       {},
	"api-key":       {},
	"bearer":        {},
	"credential":    {},
	"credentials":   {},
	"private_key":   {},
	"private-key":   {},
	"auth":          {},
	"authorization": {},
}

// SanitizeSSHKeyComment bounds and governs attacker-controllable SSH key comments
// from ssh-agent or .pub files before display. Control/spoof runes, overlong
// comments, key=value pairs, secret-shaped tokens (prefix or embedded after
// separators), and multi-token secret-keyword fragments fail closed to a fixed
// redaction placeholder.
func SanitizeSSHKeyComment(raw string) string {
	if raw == "" {
		return ""
	}
	if core.StripUnsafeInput(raw) != raw || strings.ContainsAny(raw, "\r\n\t\u200C\u200D") {
		return "[comment redacted]"
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) > maxKeyCommentBytes {
		return "[comment redacted]"
	}
	for _, r := range trimmed {
		if !unicode.IsPrint(r) {
			return "[comment redacted]"
		}
	}
	fields := strings.Fields(trimmed)
	for _, tok := range fields {
		if strings.Contains(tok, "=") {
			return "[comment redacted]"
		}
		if core.LooksLikeSecretToken(tok) {
			return "[comment redacted]"
		}
		if len(fields) > 1 {
			lower := strings.ToLower(strings.Trim(tok, ":;,()[]{}<>\"'"))
			if _, isSecKW := sshKeyCommentSecretKeywords[lower]; isSecKW {
				return "[comment redacted]"
			}
		}
		// Catch colon-delimited secret keywords like "token:value" or "secret:abc".
		if lhs, rhs, hasColon := strings.Cut(tok, ":"); hasColon && rhs != "" {
			if _, isSecKW := sshKeyCommentSecretKeywords[strings.ToLower(lhs)]; isSecKW {
				return "[comment redacted]"
			}
		}
	}
	return core.SanitizeText(trimmed)
}

func isValidSSHPublicKeyType(t string) bool {
	if len(t) == 0 || len(t) > 64 {
		return false
	}
	if !strings.HasPrefix(t, "ssh-") &&
		!strings.HasPrefix(t, "ecdsa-sha2-") &&
		!strings.HasPrefix(t, "sk-ssh-") &&
		!strings.HasPrefix(t, "sk-ecdsa-") {
		return false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' && c != '_' && c != '.' && c != '@' {
			return false
		}
	}
	return true
}

func parseSSHPublicKeyLine(rawLine string) (keyType, blobB64, rawComment string, blobBytes []byte, ok bool) {
	line := strings.TrimSpace(rawLine)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", "", nil, false
	}
	// Format: <key-type> <base64-blob> [optional comment...]
	sp1 := strings.IndexAny(line, " \t")
	if sp1 <= 0 {
		return "", "", "", nil, false
	}
	keyType = line[:sp1]
	if !isValidSSHPublicKeyType(keyType) {
		return "", "", "", nil, false
	}
	rest := strings.TrimLeft(line[sp1:], " \t")
	if rest == "" {
		return "", "", "", nil, false
	}
	sp2 := strings.IndexAny(rest, " \t")
	if sp2 < 0 {
		blobB64 = rest
	} else {
		blobB64 = rest[:sp2]
		rawComment = strings.TrimSpace(rest[sp2:])
	}
	if len(blobB64) < 16 || len(blobB64) > 24*1024 {
		return "", "", "", nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(blobB64)
	if err != nil || len(decoded) < 16 || len(decoded) > 16*1024 {
		return "", "", "", nil, false
	}
	return keyType, blobB64, rawComment, decoded, true
}

func fingerprintSSHPublicKey(ctx context.Context, run CommandRunner, keyType, blobB64 string, blobBytes []byte) string {
	// Pass ONLY "<keyType> <blobB64>\n" (public material only, comment stripped) to ssh-keygen -lf -.
	if run != nil {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		stdout, _, exitCode, err := run(cctx, []byte(keyType+" "+blobB64+"\n"), "ssh-keygen", "-lf", "-")
		cancel()
		if err == nil && exitCode == 0 {
			for _, f := range strings.Fields(string(stdout)) {
				if strings.HasPrefix(f, "SHA256:") && len(f) <= 96 {
					return core.SanitizeText(f)
				}
			}
		}
	}
	sum := sha256.Sum256(blobBytes)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// InspectLocalKeys enumerates ssh-agent identities (`ssh-add -L`) and local
// `~/.ssh/*.pub` files with bounded parsing and public-key fingerprints so the
// user can select a single explicit key for ssh-copy-id.
func InspectLocalKeys(ctx context.Context, target string) LocalKeyInfo {
	return inspectLocalKeysWithRunner(ctx, target, defaultRunner)
}

func inspectLocalKeysWithRunner(ctx context.Context, target string, run CommandRunner) LocalKeyInfo {
	if ctx == nil {
		ctx = context.Background()
	}
	home, _ := os.UserHomeDir()
	info := LocalKeyInfo{}
	if home != "" {
		info.DefaultPath = filepath.Join(home, ".ssh", "id_ed25519")
	}

	idxByBlob := make(map[string]int)
	truncated := false

	addCandidate := func(cand LocalKeyCandidate) {
		blobKey := cand.KeyType + " " + strings.TrimSpace(cand.PublicKeyLine)
		if existingIdx, dup := idxByBlob[blobKey]; dup {
			if info.Keys[existingIdx].PubKeyPath == "" && cand.PubKeyPath != "" {
				info.Keys[existingIdx].PubKeyPath = cand.PubKeyPath
				if info.Keys[existingIdx].Source == "ssh-agent" {
					info.Keys[existingIdx].Source = "file+ssh-agent"
				}
			}
			if info.Keys[existingIdx].Comment == "" && cand.Comment != "" {
				info.Keys[existingIdx].Comment = cand.Comment
			}
			return
		}
		if len(info.Keys) >= maxLocalKeyCandidates {
			truncated = true
			return
		}
		idxByBlob[blobKey] = len(info.Keys)
		info.Keys = append(info.Keys, cand)
	}

	// 1. Enumerate ssh-agent identities via `ssh-add -L` (bounded).
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	stdout, _, exitCode, err := run(cctx, nil, "ssh-add", "-L")
	cancel()
	if err == nil && exitCode == 0 && len(stdout) > 0 {
		if len(stdout) > maxSSHAgentOutputBytes {
			stdout = stdout[:maxSSHAgentOutputBytes]
			truncated = true
		}
		for _, rawLine := range strings.Split(string(stdout), "\n") {
			keyType, blobB64, rawComment, blobBytes, ok := parseSSHPublicKeyLine(rawLine)
			if !ok {
				continue
			}
			info.HasAgentKeys = true
			fp := fingerprintSSHPublicKey(ctx, run, keyType, blobB64, blobBytes)
			addCandidate(LocalKeyCandidate{
				Source:        "ssh-agent",
				KeyType:       keyType,
				Fingerprint:   fp,
				Comment:       SanitizeSSHKeyComment(rawComment),
				PublicKeyLine: keyType + " " + blobB64 + "\n",
			})
		}
	}

	// 2. Enumerate local .pub files: ed25519 -> ecdsa -> rsa, then ssh -G identityfiles.
	candidates := []string{}
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".ssh", "id_ed25519.pub"),
			filepath.Join(home, ".ssh", "id_ecdsa.pub"),
			filepath.Join(home, ".ssh", "id_rsa.pub"),
		)
	}
	if cfg, err := resolveSSHConfigWithRunner(ctx, target, run); err == nil {
		for _, id := range cfg.IdentityFiles {
			if exp, expErr := expandHomePath(id); expErr == nil && exp != "" {
				if strings.HasSuffix(exp, ".pub") {
					candidates = append(candidates, exp)
				} else {
					candidates = append(candidates, exp+".pub")
				}
			}
		}
	}
	seenPaths := make(map[string]struct{})
	for _, p := range candidates {
		cleanP := filepath.Clean(p)
		if _, seen := seenPaths[cleanP]; seen {
			continue
		}
		seenPaths[cleanP] = struct{}{}
		if err := validateSafeIdentityPath("public key path", cleanP); err != nil {
			continue
		}
		st, err := os.Lstat(cleanP)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		f, err := os.Open(cleanP)
		if err != nil {
			continue
		}
		rawBytes, readErr := io.ReadAll(io.LimitReader(f, maxPubKeyFileBytes+1))
		_ = f.Close()
		if readErr != nil || len(rawBytes) == 0 || len(rawBytes) > maxPubKeyFileBytes {
			continue
		}
		for _, rawLine := range strings.Split(string(rawBytes), "\n") {
			keyType, blobB64, rawComment, blobBytes, ok := parseSSHPublicKeyLine(rawLine)
			if !ok {
				continue
			}
			if info.PubKeyPath == "" {
				info.PubKeyPath = cleanP
			}
			fp := fingerprintSSHPublicKey(ctx, run, keyType, blobB64, blobBytes)
			addCandidate(LocalKeyCandidate{
				Source:        "file",
				KeyType:       keyType,
				Fingerprint:   fp,
				Comment:       SanitizeSSHKeyComment(rawComment),
				PubKeyPath:    cleanP,
				PublicKeyLine: keyType + " " + blobB64 + "\n",
			})
			break
		}
	}
	if truncated {
		info.Warnings = append(info.Warnings, fmt.Sprintf("SSH key list truncated to %d identities", maxLocalKeyCandidates))
	}
	return info
}

// BuildCopyIDCmd constructs an *exec.Cmd for handing off directly to OpenSSH `ssh-copy-id`
// on the user's real terminal (zero password transit through Crolendar).
// Requires an explicit single public key path (no offer-all fallback) and enforces
// IdentitiesOnly=yes, StrictHostKeyChecking=yes, UpdateHostKeys=no, and forwarding disabled (TR-1).
func BuildCopyIDCmd(target string, pubKeyPath string) (*exec.Cmd, error) {
	return buildCopyIDCmd(target, pubKeyPath, false)
}

func buildCopyIDCmd(target string, pubKeyPath string, force bool) (*exec.Cmd, error) {
	cleanTarget := strings.TrimSpace(target)
	if err := core.ValidateSSHHost(cleanTarget); err != nil {
		return nil, err
	}
	cleanKey := strings.TrimSpace(pubKeyPath)
	if cleanKey == "" {
		return nil, errors.New("ssh-copy-id requires an explicit single public key path (offer-all is disabled)")
	}
	if err := validateSafeIdentityPath("identity file path", cleanKey); err != nil {
		return nil, err
	}
	var args []string
	if force {
		// Agent-only keys write a temporary .pub file without a sibling private
		// key file; OpenSSH ssh-copy-id requires -f to install a .pub file alone.
		args = append(args, "-f")
	}
	args = append(args,
		"-i", cleanKey,
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "PermitLocalCommand=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"--",
		cleanTarget,
	)
	cmd := exec.Command("ssh-copy-id", args...)
	cmd.Env = interactiveSSHEnv()
	return cmd, nil
}

// PrepareCopyIDCmd builds a single-key `ssh-copy-id` command for one user-selected
// LocalKeyCandidate. When the selected identity lives only in ssh-agent (no local
// .pub file on disk), it writes ONLY that single public key blob (comment stripped,
// mode 0600 inside a 0700 temp directory) to pass via `-i` with `IdentitiesOnly=yes`,
// and returns a cleanup function that must be called after the command finishes.
func PrepareCopyIDCmd(target string, key LocalKeyCandidate) (*exec.Cmd, func(), error) {
	noop := func() {}
	if cleanPath := strings.TrimSpace(key.PubKeyPath); cleanPath != "" {
		cmd, err := BuildCopyIDCmd(target, cleanPath)
		return cmd, noop, err
	}
	keyType, blobB64, _, _, ok := parseSSHPublicKeyLine(key.PublicKeyLine)
	if !ok {
		return nil, noop, errors.New("no valid single SSH public key selected")
	}
	tmpDir, err := os.MkdirTemp("", "crolendar-sshkey-*")
	if err != nil {
		return nil, noop, fmt.Errorf("cannot prepare temporary public key directory: %w", err)
	}
	_ = os.Chmod(tmpDir, 0o700)
	pubPath := filepath.Join(tmpDir, "selected.pub")
	if err := os.WriteFile(pubPath, []byte(keyType+" "+blobB64+"\n"), 0o600); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, noop, fmt.Errorf("cannot write temporary public key file: %w", err)
	}
	cmd, err := buildCopyIDCmd(target, pubPath, true)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, noop, err
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }
	return cmd, cleanup, nil
}

// BuildKeygenCmd constructs an *exec.Cmd for generating a new ed25519 SSH key directly in
// the user's terminal via OpenSSH `ssh-keygen` (user enters passphrase directly to ssh-keygen).
func BuildKeygenCmd(keyPath string) (*exec.Cmd, error) {
	cleanPath := strings.TrimSpace(keyPath)
	if cleanPath == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return nil, errors.New("cannot determine home directory for ssh-keygen")
		}
		cleanPath = filepath.Join(home, ".ssh", "id_ed25519")
	}
	if err := validateSafeIdentityPath("ssh key path", cleanPath); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o700); err != nil {
		return nil, fmt.Errorf("cannot prepare ssh directory: %w", err)
	}
	cmd := exec.Command("ssh-keygen", "-t", "ed25519", "-f", cleanPath)
	cmd.Env = interactiveSSHEnv()
	return cmd, nil
}

// BuildInteractiveHostKeyCmd constructs an interactive `ssh` command strictly for
// ProxyJump/ProxyCommand targets where direct ssh-keyscan cannot reach behind the bastion.
// Uses StrictHostKeyChecking=ask (never no/accept-new) so OpenSSH shows the fingerprint.
func BuildInteractiveHostKeyCmd(target string) (*exec.Cmd, error) {
	cleanTarget := strings.TrimSpace(target)
	if err := core.ValidateSSHHost(cleanTarget); err != nil {
		return nil, err
	}
	cmd := exec.Command(
		"ssh",
		"-o", "StrictHostKeyChecking=ask",
		"-o", "UpdateHostKeys=no",
		"-o", "PermitLocalCommand=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-T",
		"--",
		cleanTarget,
		"true",
	)
	cmd.Env = interactiveSSHEnv()
	return cmd, nil
}

// RemoteArchInfo holds the detected OS/architecture and exact install guidance when
// crolendar-core is not yet present on the remote host (exit 127).
type RemoteArchInfo struct {
	OS              string // e.g. "linux", "darwin"
	Arch            string // e.g. "amd64", "arm64"
	Raw             string // sanitized `uname -sm`
	InstallCmd      string // SHA-256 verified crolendar-core install command (never curl|bash)
	InboxInstallCmd string // Optional SHA-256 verified crolendar-inbox install command for propose/approve subjects
	Note            string // human guidance if unsupported or detection failed
}

// DetectRemoteArch runs read-only `uname -sm` over the strict BatchMode=yes SSH path
// and returns the exact architecture-matched install command for crolendar-core.
func DetectRemoteArch(ctx context.Context, target, appVersion string) RemoteArchInfo {
	return detectRemoteArchWithRunner(ctx, target, appVersion, defaultRunner)
}

func detectRemoteArchWithRunner(ctx context.Context, target, appVersion string, run CommandRunner) RemoteArchInfo {
	cleanTarget := strings.TrimSpace(target)
	if err := core.ValidateSSHHost(cleanTarget); err != nil {
		return RemoteArchInfo{Note: core.SanitizeText(err.Error())}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cctx, cancel := context.WithTimeout(ctx, defaultCommandTimeout)
	defer cancel()

	args := []string{
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "PermitLocalCommand=no",
		"-o", "ConnectTimeout=4",
		"-o", "ClearAllForwardings=yes",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "RequestTTY=no",
		"-T",
		"-n",
		"--",
		cleanTarget,
		"uname -sm",
	}
	stdout, stderr, exitCode, err := run(cctx, nil, "ssh", args...)
	if err != nil || exitCode != 0 {
		msg := core.SanitizeText(strings.TrimSpace(string(stderr)))
		if msg == "" && err != nil {
			msg = core.SanitizeText(err.Error())
		}
		return RemoteArchInfo{
			Note: fmt.Sprintf("Could not detect remote architecture (%s). See https://crolendar.codefxr.com/docs/#install-and-verification", msg),
		}
	}
	return FormatCoreInstallInfo(string(stdout), appVersion)
}

var semverRe = regexp.MustCompile(`^v?(\d+\.\d+\.\d+)$`)

// normalizeReleaseVersion maps a binary version string to a clean X.Y.Z release tag
// (falling back to defaultReleaseVersion on dev/untagged builds).
func normalizeReleaseVersion(v string) string {
	m := semverRe.FindStringSubmatch(strings.TrimSpace(v))
	if len(m) == 2 {
		return m[1]
	}
	return defaultReleaseVersion
}

// FormatCoreInstallInfo parses `uname -sm` output and builds the exact SHA-256 verified
// `/usr/local/bin/crolendar-core` install command for Linux and FreeBSD (amd64/arm64).
func FormatCoreInstallInfo(unameOutput, appVersion string) RemoteArchInfo {
	clean := core.SanitizeText(strings.TrimSpace(unameOutput))
	fields := strings.Fields(clean)
	if len(fields) < 2 {
		return RemoteArchInfo{
			Raw:  clean,
			Note: "Could not parse remote OS/architecture. See https://crolendar.codefxr.com/docs/#install-and-verification",
		}
	}
	rawOS := strings.ToLower(fields[0])
	rawArch := strings.ToLower(fields[1])

	var normArch string
	switch rawArch {
	case "x86_64", "amd64":
		normArch = "amd64"
	case "aarch64", "arm64":
		normArch = "arm64"
	default:
		normArch = rawArch
	}

	info := RemoteArchInfo{
		OS:   rawOS,
		Arch: normArch,
		Raw:  clean,
	}

	if (rawOS != "linux" && rawOS != "freebsd") || (normArch != "amd64" && normArch != "arm64") {
		info.Note = fmt.Sprintf("Detected %s/%s: prebuilt crolendar-core binaries target Linux and FreeBSD (amd64/arm64). Build with Go: go install github.com/CodeFXR/Crolendar/cmd/crolendar-core@latest", rawOS, normArch)
		return info
	}

	ver := normalizeReleaseVersion(appVersion)
	tarball := fmt.Sprintf("crolendar-core_%s_%s_%s.tar.gz", ver, rawOS, normArch)
	inboxTarball := fmt.Sprintf("crolendar-inbox_%s_%s_%s.tar.gz", ver, rawOS, normArch)
	baseURL := fmt.Sprintf("https://github.com/CodeFXR/Crolendar/releases/download/v%s", ver)
	if rawOS == "freebsd" {
		// FreeBSD base ships fetch(1) and sha256sum(1) (FreeBSD 13.2+/14+); curl is not in base.
		info.InstallCmd = fmt.Sprintf(
			`(d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT && cd "$d" && fetch -o %s %s/%s && fetch -o checksums.txt %s/checksums.txt && grep -F %s checksums.txt | sha256sum -c - && tar -xzf %s crolendar-core && sudo install -m 0755 crolendar-core /usr/local/bin/crolendar-core)`,
			tarball, baseURL, tarball, baseURL, tarball, tarball,
		)
		info.InboxInstallCmd = fmt.Sprintf(
			`(d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT && cd "$d" && fetch -o %s %s/%s && fetch -o checksums.txt %s/checksums.txt && grep -F %s checksums.txt | sha256sum -c - && tar -xzf %s crolendar-inbox && sudo install -m 0755 crolendar-inbox /usr/local/bin/crolendar-inbox)`,
			inboxTarball, baseURL, inboxTarball, baseURL, inboxTarball, inboxTarball,
		)
		return info
	}
	info.InstallCmd = fmt.Sprintf(
		`(d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT && cd "$d" && curl -fsSLO %s/%s && curl -fsSLO %s/checksums.txt && grep -F %s checksums.txt | sha256sum -c - && tar -xzf %s crolendar-core && sudo install -m 0755 crolendar-core /usr/local/bin/crolendar-core)`,
		baseURL, tarball, baseURL, tarball, tarball,
	)
	info.InboxInstallCmd = fmt.Sprintf(
		`(d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT && cd "$d" && curl -fsSLO %s/%s && curl -fsSLO %s/checksums.txt && grep -F %s checksums.txt | sha256sum -c - && tar -xzf %s crolendar-inbox && sudo install -m 0755 crolendar-inbox /usr/local/bin/crolendar-inbox)`,
		baseURL, inboxTarball, baseURL, inboxTarball, inboxTarball,
	)
	return info
}

func expandHomePath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", nil
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return "", errors.New("cannot resolve home directory")
		}
		if p == "~" {
			return home, nil
		}
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}
