package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	// SignedApprovalDomain is the fixed domain separation prefix bound into
	// every Ed25519 signed central approval payload.
	SignedApprovalDomain = "crolendar-signed-approval-v1\n"

	// SignedApprovalVersion is the current wire format version.
	SignedApprovalVersion = 1

	// SignedApprovalActionApproveExport is the sole allowed signed action.
	SignedApprovalActionApproveExport = "approve_export"

	// DefaultSignedApprovalTTL is the default validity lifetime of a signed approval.
	DefaultSignedApprovalTTL = 5 * time.Minute

	// MaxSignedApprovalTTL caps the maximum allowed (expires_at - issued_at) window.
	MaxSignedApprovalTTL = 15 * time.Minute

	// MaxSignedApprovalForwardSkew bounds how far ahead of subject-host clock
	// issued_at may be (handling normal NTP drift without weakening replay bounds).
	MaxSignedApprovalForwardSkew = 60 * time.Second

	// SignedApprovalNonceRetentionMargin keeps consumed nonces on disk strictly
	// past expires_at + MaxSignedApprovalForwardSkew before pruning.
	SignedApprovalNonceRetentionMargin = 120 * time.Second

	maxSignedApprovalBytes = 16 * 1024
	ed25519PubKeyPrefix    = "ed25519:"
	keyFingerprintPrefix   = "SHA256:"
)

// CentralApprovalConfig stores subject-host per-host central signed approval
// settings inside config.json (secret-free per HM-1: public key + fingerprint
// + stable subject host ID + toggle only).
// Off by default; enabling requires valid SubjectHostID, PinnedApproverPubKey,
// and matching PinnedApproverKeyFP atomically (never half-configured).
type CentralApprovalConfig struct {
	Enabled              bool   `json:"enabled"`
	SubjectHostID        string `json:"subject_host_id,omitempty"`
	PinnedApproverPubKey string `json:"pinned_approver_pubkey,omitempty"`
	PinnedApproverKeyFP  string `json:"pinned_approver_fingerprint,omitempty"`
}

// IsZero reports whether all fields are unset / default disabled.
func (c CentralApprovalConfig) IsZero() bool {
	return !c.Enabled &&
		strings.TrimSpace(c.SubjectHostID) == "" &&
		strings.TrimSpace(c.PinnedApproverPubKey) == "" &&
		strings.TrimSpace(c.PinnedApproverKeyFP) == ""
}

// SignedApproval is the cryptographic approval artifact signed on the
// workstation with a PIN-unlocked Ed25519 key and verified on the subject host
// by crolendar-inbox.
type SignedApproval struct {
	Version                int    `json:"version"`
	SubjectHostID          string `json:"subject_host_id"`
	ProposalID             string `json:"proposal_id"`
	ContentHash            string `json:"content_hash"`
	Action                 string `json:"action"`
	ForceDrift             bool   `json:"force_drift"`
	Nonce                  string `json:"nonce"`
	IssuedAt               string `json:"issued_at"`
	ExpiresAt              string `json:"expires_at"`
	ApproverKeyFingerprint string `json:"approver_key_fingerprint"`
	Signature              string `json:"signature"`
}

// FormatEd25519PublicKey encodes a 32-byte Ed25519 public key into the
// canonical config/CLI representation ("ed25519:<base64>").
func FormatEd25519PublicKey(pub ed25519.PublicKey) string {
	return ed25519PubKeyPrefix + base64.StdEncoding.EncodeToString(pub)
}

// Ed25519PublicKeyFingerprint computes the canonical SHA-256 fingerprint
// ("SHA256:<raw-std-base64>") of a 32-byte Ed25519 public key.
func Ed25519PublicKeyFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return keyFingerprintPrefix + base64.RawStdEncoding.EncodeToString(sum[:])
}

// ParseEd25519PublicKey parses and strictly validates a canonical
// "ed25519:<base64>" public key string, returning the 32-byte key and its
// canonical SHA-256 fingerprint. Errors never echo untrusted input.
func ParseEd25519PublicKey(raw string) (ed25519.PublicKey, string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw || len(raw) > 80 {
		return nil, "", errors.New("invalid pinned Ed25519 public key format")
	}
	if !strings.HasPrefix(raw, ed25519PubKeyPrefix) {
		return nil, "", errors.New("invalid pinned Ed25519 public key prefix (expected ed25519:)")
	}
	b64 := strings.TrimPrefix(raw, ed25519PubKeyPrefix)
	if len(b64) != 44 {
		return nil, "", errors.New("invalid pinned Ed25519 public key length")
	}
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, "", errors.New("invalid pinned Ed25519 public key encoding")
	}
	pub := ed25519.PublicKey(decoded)
	// Reject non-canonical base64 padding bits by checking round-trip equality.
	if FormatEd25519PublicKey(pub) != raw {
		return nil, "", errors.New("non-canonical Ed25519 public key encoding")
	}
	return pub, Ed25519PublicKeyFingerprint(pub), nil
}

// IsValidKeyFingerprint reports whether fp is a canonical SHA256:<43-char-b64> fingerprint.
func IsValidKeyFingerprint(fp string) bool {
	if len(fp) != len(keyFingerprintPrefix)+43 || !strings.HasPrefix(fp, keyFingerprintPrefix) {
		return false
	}
	b64 := strings.TrimPrefix(fp, keyFingerprintPrefix)
	decoded, err := base64.RawStdEncoding.DecodeString(b64)
	if err != nil || len(decoded) != sha256.Size {
		return false
	}
	return base64.RawStdEncoding.EncodeToString(decoded) == b64
}

// GenerateSubjectHostID generates a cryptographically random 128-bit stable
// subject host identifier (32 lowercase hex characters).
func GenerateSubjectHostID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate subject_host_id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// GenerateSignedApprovalNonce generates a cryptographically random 128-bit
// single-use nonce (32 lowercase hex characters).
func GenerateSignedApprovalNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate signed approval nonce: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// ValidateSubjectHostID validates a subject_host_id string (8..64 lowercase
// alphanumeric/._- starting with alphanumeric; rejects control/spoof/secret shapes).
// Errors never echo untrusted input.
func ValidateSubjectHostID(id string) error {
	if len(id) < 8 || len(id) > 64 || strings.TrimSpace(id) != id {
		return errors.New("invalid subject_host_id length (expected 8..64 characters)")
	}
	if StripUnsafeInput(id) != id || LooksLikeSecretToken(id) {
		return errors.New("invalid subject_host_id format")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLower && !isDigit {
			return errors.New("invalid subject_host_id leading character")
		}
		if !isLower && !isDigit && c != '.' && c != '_' && c != '-' {
			return errors.New("invalid subject_host_id character")
		}
	}
	return nil
}

// ValidateSignedApprovalNonce validates a 128-bit lowercase hex nonce.
func ValidateSignedApprovalNonce(nonce string) error {
	if len(nonce) != 32 {
		return errors.New("invalid signed approval nonce length")
	}
	for i := 0; i < len(nonce); i++ {
		c := nonce[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return errors.New("invalid signed approval nonce encoding")
		}
	}
	return nil
}

// ValidateCentralApprovalConfig enforces atomic non-half-configured settings.
// When Enabled is true, SubjectHostID, PinnedApproverPubKey, and matching
// PinnedApproverKeyFP are ALL mandatory. When Enabled is false, any populated
// optional fields must still be well-formed and consistent.
func ValidateCentralApprovalConfig(cfg CentralApprovalConfig) (ed25519.PublicKey, string, error) {
	if cfg.Enabled {
		if err := ValidateSubjectHostID(cfg.SubjectHostID); err != nil {
			return nil, "", errors.New("central approval enabled without valid subject_host_id")
		}
		pub, fp, err := ParseEd25519PublicKey(cfg.PinnedApproverPubKey)
		if err != nil {
			return nil, "", errors.New("central approval enabled without valid pinned_approver_pubkey")
		}
		if cfg.PinnedApproverKeyFP != fp {
			return nil, "", errors.New("central approval pinned_approver_fingerprint does not match pinned_approver_pubkey")
		}
		return pub, fp, nil
	}
	// Disabled: optional fields may be empty, but if present must be valid.
	if cfg.SubjectHostID != "" {
		if err := ValidateSubjectHostID(cfg.SubjectHostID); err != nil {
			return nil, "", errors.New("invalid central_approval.subject_host_id")
		}
	}
	var pub ed25519.PublicKey
	var fp string
	if cfg.PinnedApproverPubKey != "" {
		var err error
		pub, fp, err = ParseEd25519PublicKey(cfg.PinnedApproverPubKey)
		if err != nil {
			return nil, "", errors.New("invalid central_approval.pinned_approver_pubkey")
		}
		if cfg.PinnedApproverKeyFP != "" && cfg.PinnedApproverKeyFP != fp {
			return nil, "", errors.New("central_approval.pinned_approver_fingerprint mismatch")
		}
	} else if cfg.PinnedApproverKeyFP != "" {
		return nil, "", errors.New("central_approval.pinned_approver_fingerprint set without pinned_approver_pubkey")
	}
	return pub, fp, nil
}

// DecodeSignedApproval strictly parses a SignedApproval JSON payload with size
// bounds, duplicate-key rejection, unknown-field rejection, and trailing-token
// rejection. Error messages never echo untrusted field values.
func DecodeSignedApproval(raw []byte) (SignedApproval, error) {
	if len(raw) == 0 {
		return SignedApproval{}, errors.New("signed approval payload is empty")
	}
	if len(raw) > maxSignedApprovalBytes {
		return SignedApproval{}, fmt.Errorf("signed approval payload exceeds %d-byte limit", maxSignedApprovalBytes)
	}
	if err := rejectDuplicateJSONKeys(raw, 8); err != nil {
		return SignedApproval{}, errors.New("signed approval JSON contains duplicate keys or invalid syntax")
	}
	var sa SignedApproval
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sa); err != nil {
		return SignedApproval{}, errors.New("signed approval JSON is malformed or contains unknown fields")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return SignedApproval{}, errors.New("signed approval JSON contains unexpected trailing tokens")
	}
	return sa, nil
}

// CanonicalSignedApprovalBytes constructs the exact domain-separated byte
// sequence signed by the workstation Ed25519 key and verified by crolendar-inbox.
// Uses a fixed newline-delimited canonical encoding so JSON formatting cannot
// introduce signature malleability.
func CanonicalSignedApprovalBytes(sa SignedApproval) ([]byte, error) {
	if sa.Version != SignedApprovalVersion {
		return nil, errors.New("unsupported signed approval version")
	}
	if err := ValidateSubjectHostID(sa.SubjectHostID); err != nil {
		return nil, err
	}
	if err := validateProposalID(sa.ProposalID); err != nil {
		return nil, errors.New("invalid signed approval proposal_id")
	}
	if !isValidSHA256Hex(sa.ContentHash) {
		return nil, errors.New("invalid signed approval content_hash")
	}
	if sa.Action != SignedApprovalActionApproveExport {
		return nil, errors.New("unsupported signed approval action")
	}
	if err := ValidateSignedApprovalNonce(sa.Nonce); err != nil {
		return nil, err
	}
	issuedAt, err := parseStrictUTCApprovalTime(sa.IssuedAt)
	if err != nil {
		return nil, errors.New("invalid signed approval issued_at timestamp")
	}
	expiresAt, err := parseStrictUTCApprovalTime(sa.ExpiresAt)
	if err != nil {
		return nil, errors.New("invalid signed approval expires_at timestamp")
	}
	if !IsValidKeyFingerprint(sa.ApproverKeyFingerprint) {
		return nil, errors.New("invalid signed approval approver_key_fingerprint")
	}
	forceStr := "false"
	if sa.ForceDrift {
		forceStr = "true"
	}
	var b strings.Builder
	b.WriteString(SignedApprovalDomain)
	fmt.Fprintf(&b, "version=%d\n", sa.Version)
	b.WriteString("subject_host_id=" + sa.SubjectHostID + "\n")
	b.WriteString("proposal_id=" + sa.ProposalID + "\n")
	b.WriteString("content_hash=" + sa.ContentHash + "\n")
	b.WriteString("action=" + sa.Action + "\n")
	b.WriteString("force_drift=" + forceStr + "\n")
	b.WriteString("nonce=" + sa.Nonce + "\n")
	b.WriteString("issued_at=" + issuedAt.UTC().Format(time.RFC3339) + "\n")
	b.WriteString("expires_at=" + expiresAt.UTC().Format(time.RFC3339) + "\n")
	b.WriteString("approver_key_fingerprint=" + sa.ApproverKeyFingerprint + "\n")
	return []byte(b.String()), nil
}

func parseStrictUTCApprovalTime(raw string) (time.Time, error) {
	if raw == "" || strings.TrimSpace(raw) != raw || !strings.HasSuffix(raw, "Z") {
		return time.Time{}, errors.New("timestamp must be UTC RFC3339 ending in Z")
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	if t.UTC().Format(time.RFC3339) != raw {
		return time.Time{}, errors.New("non-canonical RFC3339 timestamp")
	}
	return t.UTC(), nil
}

// VerifySignedApproval enforces the subject-host cryptographic verification gate:
//  1. Central approval toggle must be enabled and non-half-configured.
//  2. All signed fields must be strictly valid.
//  3. subject_host_id and approver_key_fingerprint must match pinned config.
//  4. 0 < expires_at - issued_at <= MaxSignedApprovalTTL,
//     issued_at <= now + MaxSignedApprovalForwardSkew,
//     and now <= expires_at (zero post-expiry grace).
//  5. Ed25519 signature must verify over CanonicalSignedApprovalBytes(sa)
//     against the pinned public key.
//
// Returns (issuedAt, expiresAt, pinnedFingerprint, reasonCode, err).
// Never echoes untrusted field values in errors.
func VerifySignedApproval(sa SignedApproval, cfg CentralApprovalConfig, now time.Time) (time.Time, time.Time, string, string, error) {
	if !cfg.Enabled {
		return time.Time{}, time.Time{}, "", "central_approval_disabled", errors.New("central signed approval is disabled on this host (enable with a pinned public key via crolendar-inbox central-approval enable, or approve locally)")
	}
	pinnedPub, pinnedFP, cfgErr := ValidateCentralApprovalConfig(cfg)
	if cfgErr != nil {
		return time.Time{}, time.Time{}, "", "central_approval_misconfigured", errors.New("central signed approval configuration is invalid or incomplete; refusing signed approval")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	canonical, err := CanonicalSignedApprovalBytes(sa)
	if err != nil {
		return time.Time{}, time.Time{}, pinnedFP, "invalid_payload", err
	}
	issuedAt, _ := parseStrictUTCApprovalTime(sa.IssuedAt)
	expiresAt, _ := parseStrictUTCApprovalTime(sa.ExpiresAt)

	if subtle.ConstantTimeCompare([]byte(sa.SubjectHostID), []byte(cfg.SubjectHostID)) != 1 {
		return time.Time{}, time.Time{}, pinnedFP, "host_id_mismatch", errors.New("signed approval subject_host_id does not match this host")
	}
	if subtle.ConstantTimeCompare([]byte(sa.ApproverKeyFingerprint), []byte(pinnedFP)) != 1 {
		return time.Time{}, time.Time{}, pinnedFP, "key_fingerprint_mismatch", errors.New("signed approval key fingerprint does not match pinned approver public key")
	}

	ttl := expiresAt.Sub(issuedAt)
	if ttl <= 0 || ttl > MaxSignedApprovalTTL {
		return time.Time{}, time.Time{}, pinnedFP, "invalid_ttl", fmt.Errorf("signed approval lifetime out of allowed bounds (max %s)", MaxSignedApprovalTTL)
	}
	if issuedAt.After(now.Add(MaxSignedApprovalForwardSkew)) {
		return time.Time{}, time.Time{}, pinnedFP, "clock_skew_future", errors.New("signed approval issued_at is too far in the future (clock skew exceeded)")
	}
	if now.After(expiresAt) {
		return time.Time{}, time.Time{}, pinnedFP, "approval_expired", errors.New("signed approval has expired")
	}

	if sa.Signature == "" || strings.TrimSpace(sa.Signature) != sa.Signature || len(sa.Signature) > 128 {
		return time.Time{}, time.Time{}, pinnedFP, "invalid_signature", errors.New("invalid signed approval signature encoding")
	}
	sigBytes, decErr := base64.StdEncoding.DecodeString(sa.Signature)
	if decErr != nil || len(sigBytes) != ed25519.SignatureSize {
		return time.Time{}, time.Time{}, pinnedFP, "invalid_signature", errors.New("invalid signed approval signature length")
	}
	if base64.StdEncoding.EncodeToString(sigBytes) != sa.Signature {
		return time.Time{}, time.Time{}, pinnedFP, "invalid_signature", errors.New("non-canonical signed approval signature encoding")
	}
	if !ed25519.Verify(pinnedPub, canonical, sigBytes) {
		return time.Time{}, time.Time{}, pinnedFP, "signature_invalid", errors.New("signed approval Ed25519 signature verification failed")
	}
	return issuedAt, expiresAt, pinnedFP, "", nil
}
