package core

import (
	"runtime/debug"
	"strings"
)

// ResolveVersion returns the effective binary version string.
// Release builds stamped via -ldflags take precedence; otherwise module
// version metadata embedded by `go install ...@vX.Y.Z` or VCS build info
// is used before falling back to "dev".
func ResolveVersion(ldflagsVersion string) string {
	info, _ := debug.ReadBuildInfo()
	return resolveVersionFromBuildInfo(ldflagsVersion, info)
}

func resolveVersionFromBuildInfo(ldflagsVersion string, info *debug.BuildInfo) string {
	v := strings.TrimSpace(SanitizeText(ldflagsVersion))
	if v != "" && v != "dev" {
		return v
	}
	if info != nil {
		mv := strings.TrimSpace(SanitizeText(info.Main.Version))
		if mv != "" && mv != "(devel)" {
			return strings.TrimPrefix(mv, "v")
		}
		var rev string
		var dirty bool
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = strings.TrimSpace(SanitizeText(s.Value))
			case "vcs.modified":
				dirty = strings.EqualFold(strings.TrimSpace(s.Value), "true")
			}
		}
		if rev != "" {
			if len(rev) > 7 {
				rev = rev[:7]
			}
			if dirty {
				return "dev+" + rev + "+dirty"
			}
			return "dev+" + rev
		}
	}
	return "dev"
}
