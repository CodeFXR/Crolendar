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

// HostTrustAuditEntry is one append-only JSONL record written when Crolendar
// records host-key trust intent, completion/failure, rotation tombstones, or
// ProxyJump/ProxyCommand OpenSSH handoffs (Dread #1, RC Item 5).
type HostTrustAuditEntry struct {
	Timestamp      string              `json:"timestamp"`
	Action         string              `json:"action"`
	Actor          string              `json:"actor"`
	Target         string              `json:"target,omitempty"`
	HostPattern    string              `json:"host_pattern,omitempty"`
	KnownHostsPath string              `json:"known_hosts_path,omitempty"`
	KeyCount       int                 `json:"key_count,omitempty"`
	Keys           []HostTrustAuditKey `json:"keys,omitempty"`
	RotatedTo      string              `json:"rotated_to,omitempty"`
	PreviousBytes  int64               `json:"previous_bytes,omitempty"`
	Detail         string              `json:"detail,omitempty"`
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

func buildHostTrustAuditLine(action string, inspection HostKeyInspection, actor, expectedPattern, detail string, now time.Time) ([]byte, error) {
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
		Action:         core.SanitizeText(action),
		Actor:          cleanActor,
		Target:         core.SanitizeText(inspection.Target),
		HostPattern:    core.SanitizeText(expectedPattern),
		KnownHostsPath: core.SanitizeText(inspection.KnownHostsPath),
		KeyCount:       len(keys),
		Keys:           keys,
		Detail:         core.TruncateUTF8Bytes(core.SanitizeText(detail), 512),
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("encode host trust audit entry: %w", err)
	}
	return append(raw, '\n'), nil
}

func buildHostTrustRotationTombstone(backupName string, prevBytes int64, now time.Time) ([]byte, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	entry := HostTrustAuditEntry{
		Timestamp:     now.Format(time.RFC3339Nano),
		Action:        "audit_log_rotated",
		Actor:         "system",
		RotatedTo:     core.SanitizeText(backupName),
		PreviousBytes: prevBytes,
		Detail:        "previous host trust audit file rotated to .1; older rotated archive (if any) was replaced",
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("encode host trust rotation tombstone: %w", err)
	}
	return append(raw, '\n'), nil
}

// RecordProxyHostKeyHandoff durably logs that Crolendar handed off interactive
// host-key verification for a ProxyJump/ProxyCommand target directly to OpenSSH.
// Because OpenSSH updates known_hosts itself during the proxy session, Crolendar
// cannot observe or record the accepted fingerprint (RC Item 5).
func RecordProxyHostKeyHandoff(target, knownHostsPath, actor string) error {
	auditPath, err := ResolveHostTrustAuditPath()
	if err != nil {
		return fmt.Errorf("cannot resolve host trust audit log path: %w", err)
	}
	if err := verifyHostTrustAuditTarget(auditPath); err != nil {
		return err
	}
	cleanActor := strings.TrimSpace(core.SanitizeText(actor))
	if cleanActor == "" {
		cleanActor = "user"
	}
	entry := HostTrustAuditEntry{
		Timestamp:      time.Now().UTC().Format(time.RFC3339Nano),
		Action:         "proxy_host_key_handoff",
		Actor:          cleanActor,
		Target:         core.SanitizeText(target),
		KnownHostsPath: core.SanitizeText(knownHostsPath),
		Detail:         "interactive OpenSSH handoff for ProxyJump/ProxyCommand; OpenSSH writes known_hosts directly and accepted fingerprints are not observable by Crolendar",
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("encode proxy host key handoff audit entry: %w", err)
	}
	return appendHostTrustAuditLine(auditPath, append(raw, '\n'))
}
