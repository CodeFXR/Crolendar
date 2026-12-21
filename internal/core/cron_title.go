package core

import (
	"fmt"
	"path/filepath"
	"strings"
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

func looksLikeSecretToken(v string) bool {
	s := strings.TrimSpace(v)
	if len(s) < 8 {
		return false
	}
	for _, prefix := range []string{
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
		"sk-", "sk_live_", "sk_test_", "rk_live_", "rk_test_",
		"xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
		"glpat-", "npm_", "pypi-", "AIza", "hf_", "SG.",
	} {
		if strings.HasPrefix(s, prefix) && len(s) >= len(prefix)+8 {
			return true
		}
	}
	// AWS access key IDs: AKIA/ASIA + 16 uppercase alphanumeric chars.
	if len(s) == 20 && (strings.HasPrefix(s, "AKIA") || strings.HasPrefix(s, "ASIA")) {
		allAlnum := true
		for i := 4; i < 20; i++ {
			c := s[i]
			if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
				allAlnum = false
				break
			}
		}
		if allAlnum {
			return true
		}
	}
	// JWT: 3 dot-separated segments starting with eyJ.
	if strings.HasPrefix(s, "eyJ") && strings.Count(s, ".") == 2 && len(s) >= 24 {
		return true
	}
	return false
}
