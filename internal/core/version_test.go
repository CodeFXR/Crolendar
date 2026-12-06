package core

import (
	"runtime/debug"
	"testing"
)

func TestResolveVersionFromBuildInfo(t *testing.T) {
	tests := []struct {
		name    string
		ldflags string
		info    *debug.BuildInfo
		want    string
	}{
		{
			name:    "ldflags release version wins",
			ldflags: "0.1.0-rc.2",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "v0.0.1"},
			},
			want: "0.1.0-rc.2",
		},
		{
			name:    "go install module version strips v prefix",
			ldflags: "dev",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "v0.1.0-rc.2"},
			},
			want: "0.1.0-rc.2",
		},
		{
			name:    "local vcs clean build",
			ldflags: "dev",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "(devel)"},
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: "20f0937abcdef123456"},
					{Key: "vcs.modified", Value: "false"},
				},
			},
			want: "dev+20f0937",
		},
		{
			name:    "local vcs dirty build",
			ldflags: "",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "(devel)"},
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: "20f0937abcdef123456"},
					{Key: "vcs.modified", Value: "true"},
				},
			},
			want: "dev+20f0937+dirty",
		},
		{
			name:    "fallback dev when build info unavailable",
			ldflags: "dev",
			info:    nil,
			want:    "dev",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveVersionFromBuildInfo(tc.ldflags, tc.info); got != tc.want {
				t.Fatalf("resolveVersionFromBuildInfo(%q) = %q, want %q", tc.ldflags, got, tc.want)
			}
		})
	}
}
