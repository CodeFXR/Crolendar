package core

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// MCPCronTitleMode controls how crontab command lines (stored in JobSpec.Title)
// are exposed to LLM agents over the MCP server (THR-02). The local human TUI
// always displays the full sanitized crontab command.
const (
	// MCPCronTitleProgram (default) exposes only the command basename plus
	// argument/env count (e.g. "backup.sh (+2 args)"), hiding arguments and
	// inline environment variable values from MCP clients.
	MCPCronTitleProgram = "program"
	// MCPCronTitleScrubbed applies best-effort masking of common secret patterns
	// (auth headers, secret env assignments, credential flags, URL userinfo,
	// query tokens, and well-known token prefixes) to [REDACTED]. This is
	// explicitly best-effort and not 100% bulletproof.
	MCPCronTitleScrubbed = "scrubbed"
	// MCPCronTitleFull exposes the full sanitized crontab command line (<=1024B).
	MCPCronTitleFull = "full"
)

// NormalizeMCPCronTitleMode validates and normalizes a configured mcp_cron_title_mode.
// Empty string defaults to MCPCronTitleProgram ("program"). Any unrecognized value
// returns (MCPCronTitleProgram, false) so callers fail closed.
func NormalizeMCPCronTitleMode(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", MCPCronTitleProgram:
		return MCPCronTitleProgram, true
	case MCPCronTitleScrubbed:
		return MCPCronTitleScrubbed, true
	case MCPCronTitleFull:
		return MCPCronTitleFull, true
	default:
		return MCPCronTitleProgram, false
	}
}

// NextMCPCronTitleMode cycles the TUI Settings toggle through program -> scrubbed -> full -> program.
func NextMCPCronTitleMode(current string) string {
	norm, _ := NormalizeMCPCronTitleMode(current)
	switch norm {
	case MCPCronTitleProgram:
		return MCPCronTitleScrubbed
	case MCPCronTitleScrubbed:
		return MCPCronTitleFull
	default:
		return MCPCronTitleProgram
	}
}

// FormatCronTitleForMCP formats a crontab command title according to mode for
// MCP responses and MCP text search filtering (THR-02). Unrecognized modes fail
// closed to MCPCronTitleProgram.
func FormatCronTitleForMCP(rawTitle, mode string) string {
	clean := strings.TrimSpace(SanitizeText(rawTitle))
	if clean == "" {
		return ""
	}
	norm, _ := NormalizeMCPCronTitleMode(mode)
	switch norm {
	case MCPCronTitleFull:
		return TruncateUTF8Bytes(clean, 1024)
	case MCPCronTitleScrubbed:
		return TruncateUTF8Bytes(scrubCronCommandForMCP(clean), 1024)
	default:
		return formatCronProgramOnlyForMCP(clean)
	}
}

func formatCronProgramOnlyForMCP(clean string) string {
	tokens := splitShellTokens(clean)
	if len(tokens) == 0 {
		return ""
	}
	idx := 0
	envSkipped := 0

	// Skip leading POSIX VAR=VALUE assignments.
	for idx < len(tokens) && isEnvAssignmentToken(tokens[idx]) {
		envSkipped++
		idx++
	}
	// If the command is invoked via `env`, skip `env`, its flags, and its VAR=VALUE args.
	if idx < len(tokens) && isEnvBinaryToken(tokens[idx]) {
		idx++
		for idx < len(tokens) {
			tok := stripOuterQuotes(tokens[idx])
			if tok == "--" {
				idx++
				break
			}
			if tok == "-u" || tok == "--unset" || tok == "-C" || tok == "--chdir" || tok == "-S" || tok == "--split-string" {
				idx += 2
				continue
			}
			if strings.HasPrefix(tok, "-") && len(tok) > 1 {
				idx++
				continue
			}
			if isEnvAssignmentToken(tokens[idx]) {
				envSkipped++
				idx++
				continue
			}
			break
		}
	}

	if idx >= len(tokens) {
		if envSkipped > 0 {
			return "(env-only)"
		}
		return "(command)"
	}

	rawCmd := stripOuterQuotes(tokens[idx])
	// Never echo a raw URL containing embedded credentials as a program name.
	if strings.Contains(rawCmd, "://") {
		rawCmd = scrubURLCredentials(rawCmd)
	}
	prog := rawCmd
	if slash := strings.LastIndexByte(rawCmd, '/'); slash >= 0 && slash+1 < len(rawCmd) {
		prog = rawCmd[slash+1:]
	} else if !strings.Contains(rawCmd, "://") {
		prog = filepath.Base(rawCmd)
	}
	prog = strings.TrimSpace(prog)
	if prog == "" || prog == "." || prog == "/" || isEnvAssignmentToken(prog) {
		prog = "(command)"
	} else if looksLikeSecretToken(prog) || looksLikeSecretToken(strings.TrimSuffix(prog, ".timer")) {
		prog = "[REDACTED]"
	}
	prog = TruncateUTF8Bytes(prog, 128)

	argCount := len(tokens) - idx - 1
	switch {
	case argCount <= 0 && envSkipped == 0:
		return prog
	case argCount <= 0 && envSkipped > 0:
		if envSkipped == 1 {
			return fmt.Sprintf("%s (+1 env)", prog)
		}
		return fmt.Sprintf("%s (+%d env)", prog, envSkipped)
	case argCount == 1:
		return fmt.Sprintf("%s (+1 arg)", prog)
	default:
		return fmt.Sprintf("%s (+%d args)", prog, argCount)
	}
}

func isEnvBinaryToken(tok string) bool {
	u := stripOuterQuotes(tok)
	if u == "env" {
		return true
	}
	return strings.HasSuffix(u, "/env")
}

func isEnvAssignmentToken(tok string) bool {
	u := stripOuterQuotes(tok)
	eq := strings.IndexByte(u, '=')
	if eq <= 0 {
		return false
	}
	name := u[:eq]
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func stripOuterQuotes(tok string) string {
	if len(tok) >= 2 {
		if (tok[0] == '"' && tok[len(tok)-1] == '"') || (tok[0] == '\'' && tok[len(tok)-1] == '\'') {
			return tok[1 : len(tok)-1]
		}
	}
	return tok
}

// splitShellTokens performs simple quote-aware tokenization for crontab command
// display/scrubbing without invoking any shell or expanding variables.
func splitShellTokens(s string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	escaped := false
	inToken := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			inToken = true
			continue
		}
		if c == '\\' && quote != '\'' {
			cur.WriteByte(c)
			escaped = true
			inToken = true
			continue
		}
		if quote != 0 {
			cur.WriteByte(c)
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			cur.WriteByte(c)
			inToken = true
			continue
		}
		if c == ' ' || c == '\t' {
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		cur.WriteByte(c)
		inToken = true
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

// scrubCronCommandForMCP applies best-effort secret scrubbing to a sanitized
// crontab command line. It preserves command structure so an LLM can understand
// what the job does while masking common secret formats to [REDACTED].
func scrubCronCommandForMCP(clean string) string {
	tokens := splitShellTokens(clean)
	if len(tokens) == 0 {
		return ""
	}
	out := make([]string, len(tokens))
	redactNext := false
	redactHeaderNext := false
	redactUserPassNext := false
	redactAuthSchemeNext := false

	for i, tok := range tokens {
		if redactNext {
			out[i] = rewrapQuotes(tok, "[REDACTED]")
			redactNext = false
			continue
		}
		if redactHeaderNext {
			out[i] = scrubHeaderToken(tok)
			redactHeaderNext = false
			continue
		}
		if redactUserPassNext {
			out[i] = scrubUserPassToken(tok)
			redactUserPassNext = false
			continue
		}
		if redactAuthSchemeNext {
			out[i] = rewrapQuotes(tok, "[REDACTED]")
			redactAuthSchemeNext = false
			continue
		}

		unq := stripOuterQuotes(tok)
		lower := strings.ToLower(unq)

		// Standalone auth-scheme token followed by secret token (e.g. `Bearer <tok>`).
		if lower == "bearer" || lower == "basic" {
			out[i] = tok
			redactAuthSchemeNext = true
			continue
		}

		// Header flags: -H / --header (value may be next token or inline --header=...).
		if unq == "-H" || unq == "--header" {
			out[i] = tok
			redactHeaderNext = true
			continue
		}
		if strings.HasPrefix(lower, "--header=") {
			val := unq[len("--header="):]
			out[i] = rewrapQuotes(tok, unq[:len("--header=")]+scrubHeaderValue(val))
			continue
		}

		// curl/wget user:pass flags: -u / --user.
		if unq == "-u" || unq == "--user" {
			out[i] = tok
			redactUserPassNext = true
			continue
		}
		if strings.HasPrefix(lower, "--user=") {
			val := unq[len("--user="):]
			out[i] = rewrapQuotes(tok, unq[:len("--user=")]+scrubUserPassValue(val))
			continue
		}

		// Secret CLI flags with inline =value MUST be checked before separate next-arg flags.
		if eq := strings.IndexByte(unq, '='); eq > 0 && strings.HasPrefix(unq, "-") {
			flagPart := strings.ToLower(unq[:eq])
			if isSecretFlagName(flagPart) {
				out[i] = rewrapQuotes(tok, unq[:eq+1]+"[REDACTED]")
				continue
			}
		}
		if isSecretFlagName(lower) {
			out[i] = tok
			redactNext = true
			continue
		}
		// Attached MySQL-style -pSECRET (only when >2 chars and not a long flag --...).
		if strings.HasPrefix(unq, "-p") && !strings.HasPrefix(unq, "--") && len(unq) > 2 {
			out[i] = rewrapQuotes(tok, "-p[REDACTED]")
			continue
		}

		// Secret ENV=VALUE assignment anywhere on the line.
		if isEnvAssignmentToken(tok) {
			eq := strings.IndexByte(unq, '=')
			name := unq[:eq]
			val := unq[eq+1:]
			if isSecretKeyName(name) || looksLikeSecretToken(val) {
				out[i] = rewrapQuotes(tok, name+"=[REDACTED]")
				continue
			}
			out[i] = rewrapQuotes(tok, name+"="+scrubInlineValue(val))
			continue
		}

		// Header/Bearer/URL/query/token patterns inside any token (quoted or unquoted).
		out[i] = scrubGeneralToken(tok)
	}

	return strings.Join(out, " ")
}

func rewrapQuotes(origTok, newInner string) string {
	if len(origTok) >= 2 && ((origTok[0] == '"' && origTok[len(origTok)-1] == '"') || (origTok[0] == '\'' && origTok[len(origTok)-1] == '\'')) {
		return string(origTok[0]) + newInner + string(origTok[len(origTok)-1])
	}
	return newInner
}

func isSecretFlagName(lowerFlag string) bool {
	if strings.ContainsRune(lowerFlag, '=') {
		return false
	}
	switch lowerFlag {
	case "--token", "--password", "--passwd", "--pass", "--secret",
		"--api-key", "--apikey", "--api_key", "--auth", "--auth-token",
		"--bearer", "--access-token", "--refresh-token", "--client-secret",
		"--private-key", "--signing-key", "--secret-key", "--webhook-secret",
		"--cookie", "--proxy-user", "--key", "--pwd", "--dsn":
		return true
	}
	if !strings.HasPrefix(lowerFlag, "--") {
		return false
	}
	return isSecretKeyName(strings.TrimPrefix(lowerFlag, "--"))
}

func isSecretKeyName(name string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if upper == "" {
		return false
	}
	for _, kw := range []string{
		"SECRET", "TOKEN", "PASS", "PWD", "API_KEY", "APIKEY", "API-KEY",
		"AUTH", "CRED", "COOKIE", "JWT", "PRIVATE_KEY", "PRIVATE-KEY",
		"ACCESS_KEY", "ACCESS-KEY", "BEARER", "SIGNATURE", "SIGNING",
		"DSN", "WEBHOOK", "CONNSTR", "CONNECTION_STRING",
	} {
		if strings.Contains(upper, kw) {
			return true
		}
	}
	return upper == "KEY" || strings.HasSuffix(upper, "_KEY") || strings.HasSuffix(upper, "-KEY")
}

func scrubHeaderToken(tok string) string {
	return rewrapQuotes(tok, scrubHeaderValue(stripOuterQuotes(tok)))
}

func scrubHeaderValue(val string) string {
	colon := strings.IndexByte(val, ':')
	if colon <= 0 {
		return scrubInlineValue(val)
	}
	hdrName := strings.TrimSpace(val[:colon])
	hdrVal := strings.TrimSpace(val[colon+1:])
	lowerHdr := strings.ToLower(hdrName)
	sensitiveHdr := lowerHdr == "authorization" || lowerHdr == "proxy-authorization" ||
		lowerHdr == "cookie" || lowerHdr == "set-cookie" ||
		strings.Contains(lowerHdr, "token") || strings.Contains(lowerHdr, "secret") ||
		strings.Contains(lowerHdr, "key") || strings.Contains(lowerHdr, "auth")
	if !sensitiveHdr {
		return val[:colon+1] + " " + scrubInlineValue(hdrVal)
	}
	// Preserve auth scheme (Bearer/Basic/Token) while redacting the credential.
	fields := strings.Fields(hdrVal)
	if len(fields) >= 2 {
		schemeLower := strings.ToLower(fields[0])
		if schemeLower == "bearer" || schemeLower == "basic" || schemeLower == "token" || schemeLower == "digest" {
			return fmt.Sprintf("%s: %s [REDACTED]", hdrName, fields[0])
		}
	}
	return fmt.Sprintf("%s: [REDACTED]", hdrName)
}

func scrubUserPassToken(tok string) string {
	return rewrapQuotes(tok, scrubUserPassValue(stripOuterQuotes(tok)))
}

func scrubUserPassValue(val string) string {
	if colon := strings.IndexByte(val, ':'); colon >= 0 {
		return val[:colon+1] + "[REDACTED]"
	}
	return "[REDACTED]"
}

func scrubGeneralToken(tok string) string {
	unq := stripOuterQuotes(tok)
	scrubbed := scrubInlineValue(unq)
	return rewrapQuotes(tok, scrubbed)
}

func scrubInlineValue(val string) string {
	if val == "" {
		return ""
	}
	// 1. PEM private key markers.
	if strings.Contains(strings.ToUpper(val), "PRIVATE KEY") {
		return "[REDACTED]"
	}
	// 2. Inline HTTP header like "Authorization: Bearer ..." passed without -H.
	if colon := strings.IndexByte(val, ':'); colon > 0 && !strings.Contains(val[:colon], "/") && !strings.Contains(val[:colon], " ") {
		lowerHdr := strings.ToLower(val[:colon])
		if lowerHdr == "authorization" || lowerHdr == "proxy-authorization" || lowerHdr == "x-api-key" || lowerHdr == "api-key" || lowerHdr == "x-auth-token" || lowerHdr == "cookie" {
			return scrubHeaderValue(val)
		}
	}
	// 3. Inline "Bearer <tok>" / "Basic <tok>" inside a single quoted string.
	if fields := strings.Fields(val); len(fields) == 2 {
		f0 := strings.ToLower(fields[0])
		if f0 == "bearer" || f0 == "basic" {
			return fields[0] + " [REDACTED]"
		}
	}
	// 4. URLs: strip userinfo credentials AND sensitive query params.
	if strings.Contains(val, "://") {
		val = scrubURLCredentials(val)
		val = scrubURLQueryParams(val)
		return val
	}
	// 5. Well-known token / JWT / AWS access key prefixes.
	if looksLikeSecretToken(val) {
		return "[REDACTED]"
	}
	return val
}

func scrubURLCredentials(u string) string {
	schemeIdx := strings.Index(u, "://")
	if schemeIdx < 0 {
		return u
	}
	restStart := schemeIdx + 3
	rest := u[restStart:]
	// Authority ends at first '/', '?', or '#'.
	authEnd := len(rest)
	for i := 0; i < len(rest); i++ {
		if rest[i] == '/' || rest[i] == '?' || rest[i] == '#' {
			authEnd = i
			break
		}
	}
	authority := rest[:authEnd]
	atIdx := strings.LastIndexByte(authority, '@')
	if atIdx < 0 {
		return u
	}
	return u[:restStart] + "[REDACTED]@" + rest[atIdx+1:]
}

func scrubURLQueryParams(u string) string {
	qIdx := strings.IndexByte(u, '?')
	if qIdx < 0 {
		return u
	}
	base := u[:qIdx+1]
	rest := u[qIdx+1:]
	frag := ""
	if hIdx := strings.IndexByte(rest, '#'); hIdx >= 0 {
		frag = rest[hIdx:]
		rest = rest[:hIdx]
	}
	parts := strings.Split(rest, "&")
	changed := false
	for i, part := range parts {
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			continue
		}
		k := part[:eq]
		v := part[eq+1:]
		if isSecretKeyName(k) || looksLikeSecretToken(v) {
			parts[i] = k + "=[REDACTED]"
			changed = true
		}
	}
	if !changed {
		return u
	}
	return base + strings.Join(parts, "&") + frag
}

// secretTokenPrefixes lists the 22 well-known credential/token prefixes scanned
// by looksLikeSecretToken at the start of a token or immediately after any
// declared segment separator ('.', '-', '_', '@', ':', '/').
var secretTokenPrefixes = []string{
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
	"sk-", "sk_live_", "sk_test_", "rk_live_", "rk_test_",
	"xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
	"glpat-", "npm_", "pypi-", "AIza", "hf_", "SG.",
}

const minSecretTokenPayloadBytes = 6

func isSecretSegmentSep(c byte) bool {
	switch c {
	case '.', '-', '_', '@', ':', '/':
		return true
	default:
		return false
	}
}

func isSecretPayloadChar(c byte, allowDot bool) bool {
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
		return true
	}
	return allowDot && c == '.'
}

func isBase64URLChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
}

// looksLikeSecretToken performs a segment-boundary secret scan across v:
// it checks every boundary index i where i == 0 or v[i-1] is in the declared
// separator set {'.', '-', '_', '@', ':', '/'} for:
//   - any of the 22 enumerated prefixes in secretTokenPrefixes followed by at
//     least 6 contiguous payload characters ([A-Za-z0-9_-]+, plus '.' for SG.)
//   - AWS access key IDs: AKIA/ASIA + 16 uppercase [A-Z0-9] ending at EOF or separator
//   - JWTs: 3 dot-separated base64url segments starting with "eyJ" totaling >=24 bytes
//     and ending at EOF or separator.
//
// Because matching is anchored at segment boundaries (not arbitrary interior
// substrings), honest labels like "com.desk-manager.app_01" do not trigger "sk-".
// LooksLikeSecretToken exports the segment-boundary secret token scanner for
// shared defense-in-depth across core, k8s, sshinit, and mcp packages.
func LooksLikeSecretToken(v string) bool {
	return looksLikeSecretToken(v)
}

func looksLikeSecretToken(v string) bool {
	s := strings.TrimSpace(v)
	if len(s) < 8 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i > 0 && !isSecretSegmentSep(s[i-1]) {
			continue
		}
		tail := s[i:]
		if len(tail) < 8 {
			continue
		}
		for _, prefix := range secretTokenPrefixes {
			if strings.HasPrefix(tail, prefix) {
				allowDot := prefix == "SG."
				rest := tail[len(prefix):]
				n := 0
				for n < len(rest) && isSecretPayloadChar(rest[n], allowDot) {
					n++
				}
				if n >= minSecretTokenPayloadBytes {
					return true
				}
			}
		}
		// AWS access key IDs: AKIA/ASIA + 16 uppercase alphanumeric chars, ending at EOF or separator.
		if len(tail) >= 20 && (strings.HasPrefix(tail, "AKIA") || strings.HasPrefix(tail, "ASIA")) {
			if len(tail) == 20 || isSecretSegmentSep(tail[20]) {
				allAlnum := true
				for j := 4; j < 20; j++ {
					c := tail[j]
					if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
						allAlnum = false
						break
					}
				}
				if allAlnum {
					return true
				}
			}
		}
		// JWT: 3 dot-separated base64url segments starting with eyJ, totaling >=24 bytes.
		if len(tail) >= 24 && strings.HasPrefix(tail, "eyJ") {
			p := 0
			dots := 0
			segLen := 0
			valid := true
			for p < len(tail) {
				c := tail[p]
				if c == '.' {
					if segLen == 0 {
						valid = false
						break
					}
					if dots == 2 {
						break
					}
					dots++
					segLen = 0
					p++
					continue
				}
				if isBase64URLChar(c) {
					segLen++
					p++
					continue
				}
				if dots == 2 && isSecretSegmentSep(c) {
					break
				}
				valid = false
				break
			}
			if valid && dots == 2 && segLen > 0 && p >= 24 {
				return true
			}
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// M-2 Branch A: Fail-Closed THR-02 Governance for Remote ssh: Jobs & Side Fields
// -----------------------------------------------------------------------------

const redactedFieldPlaceholder = "[redacted]"

// IsPositivelySystemdShapedRemoteJob reports whether an ssh:-sourced JobSpec
// satisfies strict workstation-verifiable systemd timer structural invariants,
// without trusting the remote's self-declared Source or ID prefix alone:
//  1. Source is SourceKindHost (ssh:<host>)
//  2. Title is a strict systemd timer unit name (isValidSystemdUnitName + ".timer";
//     single token [A-Za-z0-9:_.@-]+, zero spaces/flags/URLs/shell syntax)
//  3. TargetUnit is empty or satisfies isValidSystemdUnitName
//  4. Schedule.Kind is ScheduleCalendar, ScheduleOnce, or ScheduleNone (never ScheduleCron)
//  5. Owner is "systemd", "systemd/user", or "systemd/system".
func IsPositivelySystemdShapedRemoteJob(j JobSpec) bool {
	if ClassifySourceKind(j.Source) != SourceKindHost {
		return false
	}
	title := strings.TrimSpace(SanitizeText(j.Title))
	if !isValidSystemdUnitName(title) || !strings.HasSuffix(title, ".timer") {
		return false
	}
	if looksLikeSecretToken(strings.TrimSuffix(title, ".timer")) {
		return false
	}
	tu := strings.TrimSpace(SanitizeText(j.TargetUnit))
	if tu != "" && !isSafeSystemdUnitTarget(tu) {
		return false
	}
	switch j.Schedule.Kind {
	case ScheduleCalendar, ScheduleOnce, ScheduleNone:
	default:
		return false
	}
	owner := strings.TrimSpace(SanitizeText(j.Owner))
	switch owner {
	case "systemd", "systemd/user", "systemd/system":
		return true
	default:
		return false
	}
}

// IsPositivelyAtShapedRemoteJob reports whether an ssh:-sourced JobSpec matches
// the exact synthesized AtProvider metadata shape ("at job #<digits> (queue <letter>)",
// "at job #<digits> (running)", or FreeBSD "at job #<digits> (done)") with empty
// Alias/TargetUnit, which cannot carry arbitrary command or argument strings.
func IsPositivelyAtShapedRemoteJob(j JobSpec) bool {
	if ClassifySourceKind(j.Source) != SourceKindHost {
		return false
	}
	if strings.TrimSpace(SanitizeText(j.TargetUnit)) != "" || strings.TrimSpace(SanitizeText(j.Alias)) != "" {
		return false
	}
	title := strings.TrimSpace(SanitizeText(j.Title))
	if j.Schedule.Kind == ScheduleNone {
		return isSynthesizedAtDoneTitle(title)
	}
	if j.Schedule.Kind != ScheduleOnce {
		return false
	}
	return isSynthesizedAtTitle(title)
}

func isSynthesizedAtDoneTitle(title string) bool {
	const prefix = "at job #"
	const suffix = " (done)"
	if !strings.HasPrefix(title, prefix) || !strings.HasSuffix(title, suffix) {
		return false
	}
	id := title[len(prefix) : len(title)-len(suffix)]
	return isValidAtJobID(id)
}

func isSynthesizedAtTitle(title string) bool {
	const prefix = "at job #"
	if !strings.HasPrefix(title, prefix) {
		return false
	}
	rest := title[len(prefix):]
	sp := strings.IndexByte(rest, ' ')
	if sp <= 0 || !isValidAtJobID(rest[:sp]) {
		return false
	}
	suffix := rest[sp+1:]
	if suffix == "(running)" {
		return true
	}
	if strings.HasPrefix(suffix, "(queue ") && strings.HasSuffix(suffix, ")") && len(suffix) == len("(queue X)") {
		q := suffix[len("(queue ") : len(suffix)-1]
		return isValidAtQueue(q) && q != "="
	}
	return false
}

// IsPositivelyLaunchdShapedRemoteJob reports whether an ssh:-sourced JobSpec
// satisfies strict workstation-verifiable launchd plist metadata invariants
// (day-one M-2 Branch A governance):
//  1. Source is SourceKindHost (ssh:<host>)
//  2. Title is a strict single-token launchd Label ([A-Za-z0-9._@-]+, <=256 B;
//     zero spaces, flags, URLs, '=', or shell syntax)
//  3. TargetUnit and Alias are empty
//  4. Schedule.Kind is ScheduleCalendar or ScheduleNone (never ScheduleCron)
//  5. Owner is "launchd" or "launchd/<valid-launchd-scope>".
func IsPositivelyLaunchdShapedRemoteJob(j JobSpec) bool {
	if ClassifySourceKind(j.Source) != SourceKindHost {
		return false
	}
	title := strings.TrimSpace(SanitizeText(j.Title))
	if !isSafeLaunchdLabel(title) || looksLikeSecretToken(title) {
		return false
	}
	if strings.TrimSpace(SanitizeText(j.TargetUnit)) != "" || strings.TrimSpace(SanitizeText(j.Alias)) != "" {
		return false
	}
	switch j.Schedule.Kind {
	case ScheduleCalendar, ScheduleNone:
	default:
		return false
	}
	owner := strings.TrimSpace(SanitizeText(j.Owner))
	if owner == launchdProviderSource {
		return true
	}
	if strings.HasPrefix(owner, launchdProviderSource+"/") {
		return isValidLaunchdScope(strings.TrimPrefix(owner, launchdProviderSource+"/"))
	}
	return false
}

func isPeriodicHashedScriptName(name string) bool {
	if !strings.HasPrefix(name, "script#") || len(name) != len("script#")+16 {
		return false
	}
	hexPart := name[len("script#"):]
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isSafePeriodicDisplayScriptName(name string) bool {
	if isPeriodicHashedScriptName(name) {
		return true
	}
	return isSafePeriodicScriptName(name) && !looksLikeSecretToken(name)
}

// IsPositivelyPeriodicShapedRemoteJob reports whether an ssh:-sourced JobSpec
// satisfies strict workstation-verifiable FreeBSD periodic(8) invariants
// (day-one M-2 Branch A governance):
//  1. Source is SourceKindHost (ssh:<host>)
//  2. Title is "periodic/<cat>/<script>" with cat in {daily,weekly,monthly,security}
//     and script passing isSafePeriodicScriptName + !looksLikeSecretToken (or script#<16hex>)
//  3. TargetUnit and Alias are empty
//  4. Schedule.Kind is ScheduleCron or ScheduleNone
//  5. Owner is "periodic/<cat>" matching Title's category.
func IsPositivelyPeriodicShapedRemoteJob(j JobSpec) bool {
	if ClassifySourceKind(j.Source) != SourceKindHost {
		return false
	}
	if strings.TrimSpace(SanitizeText(j.TargetUnit)) != "" || strings.TrimSpace(SanitizeText(j.Alias)) != "" {
		return false
	}
	switch j.Schedule.Kind {
	case ScheduleCron, ScheduleNone:
	default:
		return false
	}
	title := strings.TrimSpace(SanitizeText(j.Title))
	const prefix = "periodic/"
	if !strings.HasPrefix(title, prefix) {
		return false
	}
	rest := title[len(prefix):]
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 || slash+1 >= len(rest) {
		return false
	}
	cat := rest[:slash]
	scriptName := rest[slash+1:]
	if !isValidPeriodicCategory(cat) || strings.ContainsRune(scriptName, '/') || !isSafePeriodicDisplayScriptName(scriptName) {
		return false
	}
	owner := strings.TrimSpace(SanitizeText(j.Owner))
	return owner == periodicProviderSource+"/"+cat
}

// ApplyTitleModeForMCP enforces THR-02 (M-2 Branch A) across Title AND the five
// side fields (Alias, TargetUnit, RawSchedule, ScheduleLabel, RawSourceRef) for
// MCP tools and CLI `crolendar events`:
//   - Local sources (workstation-derived classification): governs cron and anacron,
//     plus defense-in-depth secret checks on local launchd and periodic.
//   - Remote ssh: sources (fail-closed): governs Title unless the job passes
//     IsPositivelySystemdShapedRemoteJob, IsPositivelyAtShapedRemoteJob,
//     IsPositivelyLaunchdShapedRemoteJob, or IsPositivelyPeriodicShapedRemoteJob,
//     and ALWAYS governs all five side fields on every ssh: job when mode != "full".
//   - Unrecognized modes fail closed to MCPCronTitleProgram ("program").
func ApplyTitleModeForMCP(j JobSpec, mode string) JobSpec {
	norm, _ := NormalizeMCPCronTitleMode(mode)
	kind := ClassifySourceKind(j.Source)

	governTitle := false
	governSides := false
	switch kind {
	case SourceKindHost:
		governSides = true
		if !IsPositivelySystemdShapedRemoteJob(j) &&
			!IsPositivelyAtShapedRemoteJob(j) &&
			!IsPositivelyLaunchdShapedRemoteJob(j) &&
			!IsPositivelyPeriodicShapedRemoteJob(j) {
			governTitle = true
		}
	case SourceKindLocal:
		if j.Source == cronProviderSource || j.Source == anacronProviderSource {
			governTitle = true
			governSides = true
		} else if (j.Source == launchdProviderSource || j.Source == periodicProviderSource) && norm != MCPCronTitleFull {
			if looksLikeSecretToken(j.Title) {
				governTitle = true
			}
			governSides = true
		}
	}

	if governTitle {
		j.Title = FormatCronTitleForMCP(j.Title, norm)
	} else {
		j.Title = TruncateUTF8Bytes(SanitizeText(j.Title), maxJobSpecTitleBytes)
	}

	if !governSides || norm == MCPCronTitleFull {
		j.Alias = TruncateUTF8Bytes(SanitizeText(j.Alias), maxJobSpecAliasBytes)
		j.TargetUnit = TruncateUTF8Bytes(SanitizeText(j.TargetUnit), maxJobKeyBytes)
		j.RawSchedule = TruncateUTF8Bytes(SanitizeText(j.RawSchedule), maxJobSpecRawScheduleBytes)
		j.ScheduleLabel = TruncateUTF8Bytes(SanitizeText(j.ScheduleLabel), maxJobSpecScheduleLabelBytes)
		j.RawSourceRef = TruncateUTF8Bytes(SanitizeText(j.RawSourceRef), maxJobSpecRawSourceRefBytes)
		return j
	}

	// Side-field governance for mode == "program" or "scrubbed".
	// In program mode, any side field failing its strict enumerated grammar is
	// replaced with "[redacted]" (never exposing a raw first token).
	cleanAlias := strings.TrimSpace(SanitizeText(j.Alias))
	if cleanAlias != "" {
		if norm == MCPCronTitleProgram {
			if !isSafeAnacronJobID(cleanAlias) || looksLikeSecretToken(cleanAlias) {
				cleanAlias = redactedFieldPlaceholder
			}
		} else {
			cleanAlias = FormatCronTitleForMCP(cleanAlias, MCPCronTitleScrubbed)
		}
	}
	j.Alias = TruncateUTF8Bytes(cleanAlias, maxJobSpecAliasBytes)

	cleanTU := strings.TrimSpace(SanitizeText(j.TargetUnit))
	if cleanTU != "" && !isSafeTargetUnit(cleanTU) {
		if norm == MCPCronTitleProgram {
			cleanTU = redactedFieldPlaceholder
		} else {
			cleanTU = FormatCronTitleForMCP(cleanTU, MCPCronTitleScrubbed)
		}
	}
	j.TargetUnit = TruncateUTF8Bytes(cleanTU, maxJobKeyBytes)

	cleanRawSched := strings.TrimSpace(SanitizeText(j.RawSchedule))
	if cleanRawSched != "" && !isSafeRawSchedule(cleanRawSched) {
		if norm == MCPCronTitleProgram {
			cleanRawSched = redactedFieldPlaceholder
		} else {
			cleanRawSched = FormatCronTitleForMCP(cleanRawSched, MCPCronTitleScrubbed)
		}
	}
	j.RawSchedule = TruncateUTF8Bytes(cleanRawSched, maxJobSpecRawScheduleBytes)

	cleanSchedLabel := strings.TrimSpace(SanitizeText(j.ScheduleLabel))
	if cleanSchedLabel != "" && !isSafeScheduleLabel(cleanSchedLabel) {
		if norm == MCPCronTitleProgram {
			cleanSchedLabel = redactedFieldPlaceholder
		} else {
			cleanSchedLabel = FormatCronTitleForMCP(cleanSchedLabel, MCPCronTitleScrubbed)
		}
	}
	j.ScheduleLabel = TruncateUTF8Bytes(cleanSchedLabel, maxJobSpecScheduleLabelBytes)

	cleanRef := strings.TrimSpace(SanitizeText(j.RawSourceRef))
	if cleanRef != "" {
		if kind == SourceKindHost {
			host := strings.TrimPrefix(SanitizeText(j.Source), sshSourcePrefix)
			inner := cleanRef
			hasHostPrefix := false
			if host != "" && strings.HasPrefix(cleanRef, host+":") {
				inner = cleanRef[len(host)+1:]
				hasHostPrefix = true
			}
			if !isSafeSourceRef(inner) {
				if norm == MCPCronTitleProgram {
					if hasHostPrefix {
						cleanRef = host + ":" + redactedFieldPlaceholder
					} else {
						cleanRef = redactedFieldPlaceholder
					}
				} else {
					cleanRef = FormatCronTitleForMCP(cleanRef, MCPCronTitleScrubbed)
				}
			}
		} else if !isSafeSourceRef(cleanRef) {
			if norm == MCPCronTitleProgram {
				cleanRef = redactedFieldPlaceholder
			} else {
				cleanRef = FormatCronTitleForMCP(cleanRef, MCPCronTitleScrubbed)
			}
		}
	}
	j.RawSourceRef = TruncateUTF8Bytes(cleanRef, maxJobSpecRawSourceRefBytes)
	return j
}

func isSafeRawSchedule(s string) bool {
	if s == "" || len(s) > 512 {
		return false
	}
	if strings.EqualFold(s, "@reboot") {
		return true
	}
	if _, ok := ParseFreeBSDIntervalMacro(s); ok {
		return true
	}
	if _, err := NewCronSchedule(s, ""); err == nil {
		return true
	}
	if isSafeAtTimestamp(s) || isSafeAnacronRawSchedule(s) {
		return true
	}
	// Semicolon-separated OnCalendar expressions or systemd monotonic specs.
	parts := strings.Split(s, ";")
	if len(parts) > maxCalendarExprsPerTimer {
		return false
	}
	for _, part := range parts {
		p := strings.TrimSpace(part)
		if p == "" {
			return false
		}
		if isSafeSystemdCalendarExpr(p) {
			continue
		}
		if isLaunchdNonCalendarRawPart(p) {
			continue
		}
		if isSafeMonotonicSpec(p) {
			continue
		}
		return false
	}
	return true
}

// isSafeSystemdCalendarExpr validates a systemd OnCalendar rule strictly,
// requiring err == nil AND warn == "" so unknown/fake trailing timezone tokens
// (which parseSystemdCalendarRule otherwise warns on and falls back to local)
// cannot smuggle arbitrary words or secrets through RawSchedule/ScheduleLabel (M-5).
func isSafeSystemdCalendarExpr(expr string) bool {
	_, warn, err := parseSystemdCalendarRule(expr)
	return err == nil && warn == ""
}

func isSafeSystemdUnitTarget(unit string) bool {
	if !isValidSystemdUnitName(unit) {
		return false
	}
	for _, suf := range []string{
		".service", ".timer", ".socket", ".target",
		".mount", ".automount", ".swap", ".path", ".slice", ".scope",
	} {
		if strings.HasSuffix(unit, suf) {
			base := strings.TrimSuffix(unit, suf)
			return base != "" && !looksLikeSecretToken(base)
		}
	}
	return false
}

func isSafeTargetUnit(unit string) bool {
	if isSafeSystemdUnitTarget(unit) {
		return true
	}
	return isSafeAnacronJobID(unit) && !looksLikeSecretToken(unit)
}

func isSafeAtTimestamp(s string) bool {
	if len(s) == len("2006-01-02 15:04:05") {
		if t, err := time.Parse("2006-01-02 15:04:05", s); err == nil && t.Format("2006-01-02 15:04:05") == s {
			return true
		}
	}
	if len(s) == len("2006-01-02 15:04") {
		if t, err := time.Parse("2006-01-02 15:04", s); err == nil && t.Format("2006-01-02 15:04") == s {
			return true
		}
	}
	return false
}

func isSafeAnacronRawSchedule(s string) bool {
	fields := strings.Fields(s)
	if len(fields) != 3 {
		return false
	}
	p := strings.ToLower(fields[0])
	switch p {
	case "@daily", "@weekly", "@monthly":
	default:
		days, err := strconv.Atoi(fields[0])
		if err != nil || days < 1 || days > maxAnacronPeriodDays {
			return false
		}
	}
	delay, err := strconv.Atoi(fields[1])
	if err != nil || delay < 0 || delay > maxAnacronDelayMinutes {
		return false
	}
	return isSafeAnacronJobID(fields[2]) && !looksLikeSecretToken(fields[2])
}

// isSafeMonotonicSpec strictly matches the systemd monotonic timer spec syntax
// emitted by extractTimersMonotonicSpec (M-5):
//
//	<Trigger> <timespan> [timespan...]   (1..4 timespan tokens)
//
// where <Trigger> is one of the 5 systemd.timer(5) monotonic trigger keywords
// ("Active", "Boot", "Startup", "UnitActive", "UnitInactive") and every
// timespan token is a strict systemd.time(7) numeric duration with optional
// enumerated time unit. Arbitrary words are rejected.
func isSafeMonotonicSpec(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	fields := strings.Fields(s)
	if len(fields) < 2 || len(fields) > 5 {
		return false
	}
	switch fields[0] {
	case "Active", "Boot", "Startup", "UnitActive", "UnitInactive":
	default:
		return false
	}
	for _, tok := range fields[1:] {
		if !isSafeSystemdTimespanToken(tok) {
			return false
		}
	}
	return true
}

func isSafeSystemdTimespanToken(tok string) bool {
	if tok == "" || len(tok) > 16 {
		return false
	}
	i := 0
	digitsBefore := 0
	for i < len(tok) && tok[i] >= '0' && tok[i] <= '9' {
		digitsBefore++
		i++
	}
	if digitsBefore == 0 {
		return false
	}
	if i < len(tok) && tok[i] == '.' {
		i++
		digitsAfter := 0
		for i < len(tok) && tok[i] >= '0' && tok[i] <= '9' {
			digitsAfter++
			i++
		}
		if digitsAfter == 0 {
			return false
		}
	}
	unit := tok[i:]
	switch unit {
	case "", "us", "usec", "ms", "msec",
		"s", "sec", "second", "seconds",
		"m", "min", "minute", "minutes",
		"h", "hr", "hour", "hours",
		"d", "day", "days",
		"w", "week", "weeks",
		"month", "months", "M",
		"y", "year", "years":
		return true
	default:
		return false
	}
}

func isSafeScheduleLabel(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	// Check exact-format running/queued `at` labels before the blanket '=' guard
	// because running `atq` entries legitimately use "(queue =)" inside an exact-length grammar.
	if strings.HasPrefix(s, "at · ") {
		return isSafeAtScheduleLabelBody(strings.TrimPrefix(s, "at · "))
	}
	if strings.ContainsAny(s, "\"'`|$&<>\\=") || strings.Contains(s, "--") || strings.Contains(s, "://") {
		return false
	}
	// 1. Plain cron or @reboot label (with optional trailing " (TZ)" or " TZ").
	if isSafeCronScheduleLabel(s) {
		return true
	}
	// 2. Systemd timer label: "<user|system> · <body...>"
	if strings.HasPrefix(s, "user · ") || strings.HasPrefix(s, "system · ") {
		idx := strings.Index(s, " · ")
		return isSafeSystemdScheduleLabelBody(strings.TrimSpace(s[idx+len(" · "):]))
	}
	// 3. Anacron label: "anacron · <period>, +<N>m delay..."
	if strings.HasPrefix(s, "anacron · ") {
		return isSafeAnacronScheduleLabelBody(strings.TrimPrefix(s, "anacron · "))
	}
	// 4. Launchd label: "<scope> · <calendar/interval/KeepAlive/RunAtLoad>[ (disabled)]"
	if idx := strings.Index(s, " · "); idx > 0 && isValidLaunchdScope(s[:idx]) {
		return isSafeLaunchdScheduleLabelBody(strings.TrimSpace(s[idx+len(" · "):]))
	}
	// 5. FreeBSD periodic label: "periodic · <cat> ..."
	if strings.HasPrefix(s, "periodic · ") {
		return isSafePeriodicScheduleLabelBody(strings.TrimPrefix(s, "periodic · "))
	}
	return false
}

func isSafePeriodicScheduleLabelBody(body string) bool {
	body = strings.TrimSpace(body)
	if body == "" {
		return false
	}
	for _, cat := range periodicCategories {
		switch body {
		case cat + " (disabled)", cat + " (not scheduled)", cat + " (enable state unknown)":
			return true
		}
		prefix := cat + " · "
		if strings.HasPrefix(body, prefix) {
			rest := strings.TrimSpace(strings.TrimPrefix(body, prefix))
			rest = strings.TrimSuffix(rest, " (enable state unknown)")
			return isSafeCronScheduleLabel(strings.TrimSpace(rest))
		}
	}
	return false
}

func isSafeLaunchdScheduleLabelBody(body string) bool {
	if body == "" {
		return false
	}
	body = strings.TrimSuffix(body, " (disabled)")
	parts := strings.Split(body, " + ")
	if len(parts) == 0 || len(parts) > 4 {
		return false
	}
	for i, part := range parts {
		p := strings.TrimSpace(part)
		switch {
		case p == "KeepAlive", p == "RunAtLoad":
			continue
		case strings.HasPrefix(p, "interval ") && strings.HasSuffix(p, "s"):
			num := p[len("interval ") : len(p)-1]
			if v, err := strconv.ParseInt(num, 10, 64); err != nil || v < 1 || v > maxLaunchdStartInterval {
				return false
			}
		case i == 0:
			base := p
			if idx := strings.LastIndex(base, " (+"); idx > 0 && strings.HasSuffix(base, ")") {
				nStr := base[idx+3 : len(base)-1]
				if n, err := strconv.Atoi(nStr); err == nil && n > 0 && n < maxCalendarExprsPerTimer {
					base = base[:idx]
				}
			}
			if !isSafeSystemdCalendarExpr(strings.TrimSpace(base)) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func isSafeCronScheduleLabel(s string) bool {
	if strings.EqualFold(s, "@reboot") {
		return true
	}
	if strings.HasSuffix(s, " (after completion)") {
		if _, ok := ParseFreeBSDIntervalMacro(strings.TrimSuffix(s, " (after completion)")); ok {
			return true
		}
	}
	if _, err := NewCronSchedule(s, ""); err == nil {
		return true
	}
	// Optional trailing "(IANA/TZ)" or "(invalid TZ)"
	if open := strings.LastIndex(s, " ("); open > 0 && strings.HasSuffix(s, ")") {
		base := strings.TrimSpace(s[:open])
		tag := s[open+2 : len(s)-1]
		if _, err := NewCronSchedule(base, ""); err == nil {
			if tag == "invalid TZ" {
				return true
			}
			if _, tzErr := loadCachedLocation(tag); tzErr == nil {
				return true
			}
		}
	}
	return false
}

func isSafeSystemdScheduleLabelBody(body string) bool {
	if body == "" {
		return false
	}
	switch body {
	case "inactive", "no next run":
		return true
	}
	if strings.HasPrefix(body, "next ") {
		_, err := time.Parse("Mon 15:04", strings.TrimPrefix(body, "next "))
		return err == nil
	}
	if strings.HasPrefix(body, "monotonic (") && strings.HasSuffix(body, ")") {
		inner := body[len("monotonic (") : len(body)-1]
		inner = strings.TrimSuffix(inner, ", inactive")
		inner = strings.TrimSuffix(inner, ", no next run yet")
		return isSafeMonotonicSpec(strings.TrimSpace(inner))
	}
	// Calendar label: strip known suffixes then parse as OnCalendar rule.
	base := body
	base = strings.TrimSuffix(base, " (inactive)")
	base = strings.TrimSuffix(base, " (no next run)")
	base = strings.TrimSuffix(base, " + monotonic")
	if idx := strings.LastIndex(base, " (+"); idx > 0 && strings.HasSuffix(base, ")") {
		nStr := base[idx+3 : len(base)-1]
		if n, err := strconv.Atoi(nStr); err == nil && n > 0 {
			base = base[:idx]
		}
	}
	return isSafeSystemdCalendarExpr(strings.TrimSpace(base))
}

func isSafeAnacronScheduleLabelBody(body string) bool {
	mainPart := body
	var parenPart string
	if open := strings.Index(body, " ("); open > 0 && strings.HasSuffix(body, ")") {
		// Distinguish "every 1d (@daily), +5m delay (...)" from trailing notes.
		if closeIdx := strings.LastIndex(body, ")"); closeIdx == len(body)-1 {
			if noteOpen := strings.LastIndex(body, " ("); noteOpen > 0 && !strings.HasPrefix(body[noteOpen:], " (@") {
				mainPart = body[:noteOpen]
				parenPart = body[noteOpen+2 : closeIdx]
			}
		}
	}
	segs := strings.Split(mainPart, ", ")
	if len(segs) < 2 || len(segs) > 3 {
		return false
	}
	pSeg := segs[0]
	switch {
	case pSeg == "@monthly", pSeg == "every 1d (@daily)", pSeg == "every 7d (@weekly)":
	case strings.HasPrefix(pSeg, "every ") && strings.HasSuffix(pSeg, "d"):
		nStr := pSeg[len("every ") : len(pSeg)-1]
		if n, err := strconv.Atoi(nStr); err != nil || n < 1 || n > maxAnacronPeriodDays {
			return false
		}
	default:
		return false
	}
	dSeg := segs[1]
	if !strings.HasPrefix(dSeg, "+") || !strings.HasSuffix(dSeg, "m delay") {
		return false
	}
	if d, err := strconv.Atoi(dSeg[1 : len(dSeg)-len("m delay")]); err != nil || d < 0 || d > maxAnacronDelayMinutes {
		return false
	}
	if len(segs) == 3 {
		rSeg := segs[2]
		if !strings.HasPrefix(rSeg, "+0-") || !strings.HasSuffix(rSeg, "m rand") {
			return false
		}
		if r, err := strconv.Atoi(rSeg[len("+0-") : len(rSeg)-len("m rand")]); err != nil || r < 0 || r > maxAnacronRandomDelay {
			return false
		}
	}
	if parenPart != "" {
		for _, note := range strings.Split(parenPart, "; ") {
			if !isSafeAnacronLabelNote(note) {
				return false
			}
		}
	}
	return true
}

func isSafeAnacronLabelNote(note string) bool {
	switch note {
	case "no spool", "spool unreadable", "invalid spool", "after window", "projected today":
		return true
	}
	if strings.HasPrefix(note, "window ") {
		_, _, ok := parseAnacronHoursRange(strings.TrimPrefix(note, "window "))
		return ok
	}
	for _, pref := range []string{"overdue since ", "next window ", "projected "} {
		if strings.HasPrefix(note, pref) {
			d := strings.TrimPrefix(note, pref)
			if t, err := time.Parse("2006-01-02", d); err == nil && t.Format("2006-01-02") == d {
				return true
			}
		}
	}
	return false
}

func isSafeAtScheduleLabelBody(body string) bool {
	var rest string
	switch {
	case strings.HasPrefix(body, "once "):
		rest = strings.TrimPrefix(body, "once ")
	case strings.HasPrefix(body, "running "):
		rest = strings.TrimPrefix(body, "running ")
	case strings.HasPrefix(body, "done "):
		rest = strings.TrimPrefix(body, "done ")
	default:
		return false
	}
	// Expected: "YYYY-MM-DD HH:MM (queue X)"
	if len(rest) != len("2006-01-02 15:04 (queue X)") {
		return false
	}
	ts := rest[:len("2006-01-02 15:04")]
	if !isSafeAtTimestamp(ts) {
		return false
	}
	qPart := rest[len("2006-01-02 15:04 "):]
	if !strings.HasPrefix(qPart, "(queue ") || !strings.HasSuffix(qPart, ")") {
		return false
	}
	q := qPart[len("(queue ") : len(qPart)-1]
	return isValidAtQueue(q)
}

func isSafeSourceRef(ref string) bool {
	switch ref {
	case "crontab -l", "atq", "cron", "systemd", "anacron", "at", launchdProviderSource, periodicProviderSource, OwnJobsSource, "remote":
		return true
	}
	if isValidLaunchdScope(ref) {
		return true
	}
	if strings.HasPrefix(ref, "periodic:") {
		parts := strings.Split(strings.TrimPrefix(ref, "periodic:"), ":")
		if len(parts) == 1 && isValidPeriodicCategory(parts[0]) {
			return true
		}
		if len(parts) == 2 && isValidPeriodicCategory(parts[0]) && isSafePeriodicDisplayScriptName(parts[1]) {
			return true
		}
		return false
	}
	if colon := strings.IndexByte(ref, ':'); colon > 0 {
		prefix := ref[:colon]
		rest := ref[colon+1:]
		if (prefix == "user" || prefix == "system") && isSafeSystemdUnitTarget(rest) {
			return true
		}
		if isValidLaunchdScope(prefix) && isSafeLaunchdFilename(rest) && !looksLikeSecretToken(strings.TrimSuffix(rest, ".plist")) {
			return true
		}
	}
	// Clean absolute scheduler file paths only (no spaces, flags, URLs, assignments,
	// shell syntax, traversal, secret-looking segments, or arbitrary non-scheduler files).
	if len(ref) == 0 || len(ref) > 256 || !strings.HasPrefix(ref, "/") {
		return false
	}
	if strings.ContainsAny(ref, " \t\r\n\"'`|$&<>=") || strings.Contains(ref, "--") || strings.Contains(ref, "://") {
		return false
	}
	segs := strings.Split(ref, "/")
	for _, seg := range segs {
		if seg == ".." || (seg != "" && looksLikeSecretToken(seg)) {
			return false
		}
	}
	base := segs[len(segs)-1]
	if base == "" {
		return false
	}
	switch base {
	case "anacrontab", "crontab":
		return true
	}
	for _, ext := range []string{".cron", ".crontab", ".anacrontab", ".plist", ".timer"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	for _, pref := range []string{
		"/etc/cron", "/usr/local/etc/cron.d/", "/var/spool/cron/", "/var/cron/tabs/",
		"/etc/anacron", "/var/spool/anacron/", "/Library/Launch", "/System/Library/Launch",
	} {
		if strings.HasPrefix(ref, pref) {
			return true
		}
	}
	return false
}
