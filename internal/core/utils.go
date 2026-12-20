package core

import (
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// subprocessEnvWithCLocale returns a copy of the current process environment with
// locale message variables stripped and LC_ALL=C / LANG=C appended so subprocess
// stderr diagnostics remain deterministic across localized hosts without mutating
// the parent process environment.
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

// ansiEscapeRe matches 7-bit ESC and 8-bit C1 (CSI, OSC, DCS, SOS, PM, APC) sequences
// so untrusted job labels cannot inject terminal control sequences.
var ansiEscapeRe = regexp.MustCompile(`\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])|\x{009B}[0-9;?]*[ -/]*[@-~]|[\x{0090}\x{0098}\x{009D}\x{009E}\x{009F}][^\x07\x1b\x{009C}]*(?:\x07|\x1b\\|\x{009C})`)

// IsBlockedControlRune reports whether r is a control rune or unsafe format rune
// (BiDi overrides/isolates, zero-width spaces, BOM), while preserving ZWNJ (\u200C)
// and ZWJ (\u200D) so joined scripts and emoji clusters render cleanly.
func IsBlockedControlRune(r rune) bool {
	if unicode.IsControl(r) || r == unicode.ReplacementChar {
		return true
	}
	return unicode.Is(unicode.Cf, r) && r != '\u200C' && r != '\u200D'
}

func isBlockedControlRune(r rune) bool {
	return IsBlockedControlRune(r)
}

// StripUnsafeInput removes ANSI escapes and blocked control/format runes while
// preserving intentional spaces during live text editing.
func StripUnsafeInput(s string) string {
	if s == "" {
		return ""
	}
	noEsc := ansiEscapeRe.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(noEsc))
	for _, r := range noEsc {
		if IsBlockedControlRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isCleanASCII(s string) bool {
	n := len(s)
	if n == 0 || s[0] == ' ' || s[n-1] == ' ' {
		return false
	}
	prevSpace := false
	for i := 0; i < n; i++ {
		c := s[i]
		if c < 0x20 || c > 0x7E {
			return false
		}
		if c == ' ' {
			if prevSpace {
				return false
			}
			prevSpace = true
		} else {
			prevSpace = false
		}
	}
	return true
}

// FormatSafeError formats err for user-facing CLI stderr output by stripping
// terminal escape sequences, bidi overrides, and control characters and capping
// the rendered length to 512 UTF-8 bytes.
func FormatSafeError(err error) string {
	if err == nil {
		return ""
	}
	return TruncateUTF8Bytes(SanitizeText(err.Error()), 512)
}

// SanitizeText strips terminal escape sequences, control characters (Cc), and
// unsafe Unicode format characters (Cf: bidi overrides, zero-width spaces),
// collapsing whitespace runs into single spaces while preserving ZWJ graphemes.
func SanitizeText(s string) string {
	if s == "" {
		return ""
	}
	if isCleanASCII(s) {
		return s
	}
	cleaned := ansiEscapeRe.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(cleaned))
	prevSpace := false
	for _, r := range cleaned {
		if r == '\r' || r == '\n' || r == '\t' {
			if !prevSpace && b.Len() > 0 {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if IsBlockedControlRune(r) {
			continue
		}
		if unicode.IsSpace(r) {
			if !prevSpace && b.Len() > 0 {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		b.WriteRune(r)
		prevSpace = false
	}
	return strings.TrimSpace(b.String())
}

func sanitizeText(s string) string {
	return SanitizeText(s)
}

// NormalizeHexColor validates #RGB or #RRGGBB hex strings and returns an
// uppercase #RRGGBB color string.
func NormalizeHexColor(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "#") {
		return "", false
	}
	hex := s[1:]
	if len(hex) != 3 && len(hex) != 6 {
		return "", false
	}
	for i := 0; i < len(hex); i++ {
		c := hex[i]
		isDigit := c >= '0' && c <= '9'
		isLower := c >= 'a' && c <= 'f'
		isUpper := c >= 'A' && c <= 'F'
		if !isDigit && !isLower && !isUpper {
			return "", false
		}
	}
	if len(hex) == 3 {
		hex = string([]byte{hex[0], hex[0], hex[1], hex[1], hex[2], hex[2]})
	}
	return "#" + strings.ToUpper(hex), true
}

func normalizeHexColor(raw string) (string, bool) {
	return NormalizeHexColor(raw)
}

// ClampInt constrains v to [minVal, maxVal].
func ClampInt(v, minVal, maxVal int) int {
	if maxVal < minVal {
		return minVal
	}
	if v < minVal {
		return minVal
	}
	if v > maxVal {
		return maxVal
	}
	return v
}

// SameDay reports whether a and b fall on the same civil calendar date in their respective locations.
func SameDay(a, b time.Time) bool {
	return a.Year() == b.Year() && a.Month() == b.Month() && a.Day() == b.Day()
}

func sameDay(a, b time.Time) bool {
	return SameDay(a, b)
}

// AddMonths shifts t by delta months, clamping the day of month to the target
// month's last valid day (e.g. Jan 31 + 1 month -> Feb 28/29 instead of Mar 3).
func AddMonths(t time.Time, delta int) time.Time {
	return AddMonthsWithAnchor(t, delta, t.Day())
}

// AddMonthsWithAnchor shifts t by delta months while honoring a preserved anchor
// day of month (e.g. paging Jan 31 -> Feb 28 -> Mar 31 restores 31).
func AddMonthsWithAnchor(t time.Time, delta, anchorDay int) time.Time {
	y, m, d := t.Date()
	if anchorDay > 0 {
		d = anchorDay
	}
	firstOfTarget := time.Date(y, m+time.Month(delta), 1, t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), t.Location())
	lastDay := firstOfTarget.AddDate(0, 1, -1).Day()
	if d > lastDay {
		d = lastDay
	}
	return time.Date(firstOfTarget.Year(), firstOfTarget.Month(), d, t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), t.Location())
}

// WallHourTime constructs the timestamp for a wall-clock hour on day's calendar date.
// It returns ok=false when that wall-clock hour does not exist due to a spring-forward DST gap.
func WallHourTime(day time.Time, hour int) (time.Time, bool) {
	loc := day.Location()
	if loc == nil {
		loc = time.Local
	}
	t := time.Date(day.Year(), day.Month(), day.Day(), hour, 0, 0, 0, loc)
	if t.Day() != day.Day() || t.Hour() != hour {
		return time.Time{}, false
	}
	return t, true
}

func wallHourTime(day time.Time, hour int) (time.Time, bool) {
	return WallHourTime(day, hour)
}

// WallHourSpan returns the half-open UTC interval [start, end) covering all instants
// whose local wall-clock hour on day equals hour (handling 1h and 30m/15m DST shifts,
// fall-back repeats, and returning ok=false on nonexistent spring-forward hours).
func WallHourSpan(day time.Time, hour int) (start, end time.Time, ok bool) {
	start, ok = WallHourTime(day, hour)
	if !ok {
		return time.Time{}, time.Time{}, false
	}
	const step = 15 * time.Minute
	for {
		prev := start.Add(-step)
		if !SameDay(prev, start) || prev.Hour() != hour {
			break
		}
		start = prev
	}
	end = start.Add(step)
	for SameDay(end, start) && end.Hour() == hour {
		end = end.Add(step)
	}
	return start, end, true
}

func wallHourSpan(day time.Time, hour int) (start, end time.Time, ok bool) {
	return WallHourSpan(day, hour)
}
