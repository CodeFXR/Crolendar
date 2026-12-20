package sshinit

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"
)

const (
	hostTrustAuditFilename = "host_trust_audit.jsonl"
	maxHostTrustAuditBytes = 1 << 20 // 1 MiB per file (rotates to .1)
)

// HostTrustAuditKey records one trusted public host key's algorithm and SHA-256
// fingerprint (public key metadata only; never credentials or private material).
type HostTrustAuditKey struct {
	KeyType     string `json:"key_type"`
	Fingerprint string `json:"fingerprint"`
}

// HostTrustAuditEntry is one append-only JSONL record written whenever Crolendar
// appends newly confirmed SSH host keys to known_hosts (Dread #1).
type HostTrustAuditEntry struct {
	Timestamp      string              `json:"timestamp"`
	Action         string              `json:"action"`
	Actor          string              `json:"actor"`
	Target         string              `json:"target"`
	HostPattern    string              `json:"host_pattern"`
	KnownHostsPath string              `json:"known_hosts_path"`
	KeyCount       int                 `json:"key_count"`
	Keys           []HostTrustAuditKey `json:"keys"`
}

// ResolveHostTrustAuditPath resolves the local JSONL audit file path under
// Crolendar's config directory ($XDG_CONFIG_HOME/crolendar/host_trust_audit.jsonl).
// When neither XDG_CONFIG_HOME nor HOME is available (e.g. minimal containers or
// stripped test environments), it falls back to a private per-user temp directory
// and never writes extra files inside ~/.ssh.
func ResolveHostTrustAuditPath() (string, error) {
	if cfgPath, err := core.ResolveConfigPath(""); err == nil && strings.TrimSpace(cfgPath) != "" {
		return filepath.Join(filepath.Dir(cfgPath), hostTrustAuditFilename), nil
	}
	dir, err := fallbackHostTrustAuditDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, hostTrustAuditFilename), nil
}

func buildHostTrustAuditLine(inspection HostKeyInspection, actor, expectedPattern string, now time.Time) ([]byte, error) {
	cleanActor := strings.TrimSpace(core.SanitizeText(actor))
	if cleanActor == "" {
		cleanActor = "user"
	}
	keys := make([]HostTrustAuditKey, 0, len(inspection.Keys))
	for _, k := range inspection.Keys {
		keys = append(keys, HostTrustAuditKey{
			KeyType:     core.SanitizeText(k.KeyType),
			Fingerprint: core.SanitizeText(k.Fingerprint),
		})
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	entry := HostTrustAuditEntry{
		Timestamp:      now.Format(time.RFC3339Nano),
		Action:         "known_hosts_trusted",
		Actor:          cleanActor,
		Target:         core.SanitizeText(inspection.Target),
		HostPattern:    core.SanitizeText(expectedPattern),
		KnownHostsPath: core.SanitizeText(inspection.KnownHostsPath),
		KeyCount:       len(keys),
		Keys:           keys,
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("encode host trust audit entry: %w", err)
	}
	return append(raw, '\n'), nil
}
