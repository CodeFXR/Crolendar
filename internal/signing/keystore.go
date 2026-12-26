package signing

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/CodeFXR/Crolendar/internal/core"
	"golang.org/x/crypto/argon2"
	"golang.org/x/term"
)

const (
	// KeyStoreVersion is the schema version of signing_key.enc.
	KeyStoreVersion = 1

	// LockoutStoreVersion is the schema version of signing_lockout.json.
	LockoutStoreVersion = 1

	// DefaultKeyFilename is the encrypted workstation Ed25519 signing key file.
	DefaultKeyFilename = "signing_key.enc"

	// DefaultLockoutFilename tracks persistent failed PIN attempts.
	DefaultLockoutFilename = "signing_lockout.json"

	// Argon2id KDF parameters (memory-hard: 64 MiB RAM, 3 iterations, 4 threads).
	Argon2Time      uint32 = 3
	Argon2MemoryKiB uint32 = 64 * 1024
	Argon2Threads   uint8  = 4
	Argon2KeyLen    uint32 = 32

	// Upper bounds on Argon2id KDF parameters parsed from signing_key.enc
	// to prevent OOM/CPU denial-of-service from a tampered key file.
	MaxArgon2Time      uint32 = 16
	MaxArgon2MemoryKiB uint32 = 512 * 1024
	MaxArgon2Threads   uint8  = 16

	// MinPINLength enforces minimum operator PIN length (owner decision 2026-12-25).
	MinPINLength = 8
	// MaxPINLength bounds PIN length to prevent DoS allocations.
	MaxPINLength = 128

	// DefaultMaxPINAttempts locks the workstation signing key after 5 consecutive failures.
	DefaultMaxPINAttempts = 5

	keyWrapAADPrefix = "crolendar-signing-key-v1:"
	maxKeyFileBytes  = 32 * 1024
	maxLockFileBytes = 16 * 1024
)

// PINPromptFunc reads a PIN byte slice from an interactive operator prompt.
// Production callers MUST use ReadPINFromTTY; never accept PINs from argv, env,
// config, or non-TTY pipes.
type PINPromptFunc func(prompt string) ([]byte, error)

// SignRequest supplies the exact operator-reviewed fields to sign.
type SignRequest struct {
	SubjectHostID string
	ProposalID    string
	ContentHash   string
	ForceDrift    bool
	TTL           time.Duration // optional; defaults to core.DefaultSignedApprovalTTL (5m), capped at 15m
}

// Signer abstracts workstation approval signing so future hardware-key
// implementations (FIDO2/PIV) can satisfy the same contract without changing
// the signed payload or subject-host verification layer.
type Signer interface {
	Status() (KeyStatus, error)
	SignApproval(ctx context.Context, req SignRequest, readPIN PINPromptFunc) (core.SignedApproval, error)
}

// KeyStatus reports non-secret public metadata and lockout state (no PIN needed).
type KeyStatus struct {
	Exists         bool
	PublicKey      string
	Fingerprint    string
	FailedAttempts int
	MaxAttempts    int
	LockedOut      bool
	LockoutCorrupt bool
	KeyPath        string
	LockoutPath    string
}

type encryptedKeyFile struct {
	Version       int    `json:"version"`
	Algorithm     string `json:"algorithm"`
	KDF           string `json:"kdf"`
	KDFTime       uint32 `json:"kdf_time"`
	KDFMemoryKiB  uint32 `json:"kdf_memory_kib"`
	KDFThreads    uint8  `json:"kdf_threads"`
	SaltB64       string `json:"salt_b64"`
	NonceB64      string `json:"nonce_b64"`
	CiphertextB64 string `json:"ciphertext_b64"`
	PublicKey     string `json:"public_key"`
	Fingerprint   string `json:"fingerprint"`
}

type lockoutStateFile struct {
	Version        int    `json:"version"`
	KeyFingerprint string `json:"key_fingerprint"`
	FailedAttempts int    `json:"failed_attempts"`
	MaxAttempts    int    `json:"max_attempts"`
	LockedOut      bool   `json:"locked_out"`
	LastFailedAt   string `json:"last_failed_at,omitempty"`
}

// ResolveKeyPath resolves ${XDG_CONFIG_HOME:-~/.config}/crolendar/signing_key.enc
// (or a validated override path).
func ResolveKeyPath(override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		abs, err := filepath.Abs(strings.TrimSpace(override))
		if err != nil {
			return "", errors.New("invalid signing key path")
		}
		return filepath.Clean(abs), nil
	}
	cfgPath, err := core.ResolveConfigPath("")
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(cfgPath), DefaultKeyFilename), nil
}

// ReadPINFromTTY returns a PINPromptFunc that strictly requires a real terminal
// (TTY) on stdin and disables terminal echo via golang.org/x/term.ReadPassword.
// Non-TTY stdin fails closed immediately.
func ReadPINFromTTY(stdin *os.File, stderr io.Writer) PINPromptFunc {
	return func(prompt string) ([]byte, error) {
		if stdin == nil || !core.IsTerminalFile(stdin) {
			return nil, errors.New("interactive terminal (TTY) required for signing PIN entry (non-TTY stdin refused)")
		}
		if stderr != nil {
			fmt.Fprint(stderr, prompt)
		}
		pin, err := term.ReadPassword(int(stdin.Fd()))
		if stderr != nil {
			fmt.Fprintln(stderr)
		}
		if err != nil {
			clear(pin)
			return nil, errors.New("failed to read signing PIN from terminal")
		}
		return pin, nil
	}
}

// ValidatePIN validates a newly chosen workstation signing PIN without ever
// echoing the PIN value in errors.
func ValidatePIN(pin []byte) error {
	if len(pin) < MinPINLength {
		return fmt.Errorf("signing PIN must be at least %d characters", MinPINLength)
	}
	if len(pin) > MaxPINLength {
		return fmt.Errorf("signing PIN must not exceed %d bytes", MaxPINLength)
	}
	if !utf8.Valid(pin) {
		return errors.New("signing PIN must be valid UTF-8")
	}
	s := string(pin)
	if core.StripUnsafeInput(s) != s || strings.ContainsAny(s, "\r\n\t\x00") {
		return errors.New("signing PIN must not contain control or newline characters")
	}
	return nil
}

// EncryptedKeyStore manages the workstation PIN-encrypted Ed25519 signing key
// and its persistent lockout counter. It is strictly workstation-only and must
// never be imported by internal/mcp, cmd/crolendar-core, or cmd/crolendar-inbox.
type EncryptedKeyStore struct {
	keyPath       string
	lockoutPath   string
	auditLogger   *core.SecurityAuditLogger
	nowFn         func() time.Time
	auditWarnings []string
}

// ConsumeAuditWarnings returns and clears any accumulated security audit warnings
// emitted during non-blocking failure/completion paths so CLI callers surface them.
func (s *EncryptedKeyStore) ConsumeAuditWarnings() []string {
	if s == nil || len(s.auditWarnings) == 0 {
		return nil
	}
	out := append([]string(nil), s.auditWarnings...)
	s.auditWarnings = nil
	return out
}

func (s *EncryptedKeyStore) recordAuditWarning(msg string) {
	if s == nil || msg == "" {
		return
	}
	if len(s.auditWarnings) < 16 {
		s.auditWarnings = append(s.auditWarnings, msg)
	}
}

// NewEncryptedKeyStore creates a workstation signing keystore at keyPath (or
// default XDG location when empty).
func NewEncryptedKeyStore(keyPath string) (*EncryptedKeyStore, error) {
	resolved, err := ResolveKeyPath(keyPath)
	if err != nil {
		return nil, err
	}
	return &EncryptedKeyStore{
		keyPath:     resolved,
		lockoutPath: filepath.Join(filepath.Dir(resolved), DefaultLockoutFilename),
		nowFn:       func() time.Time { return time.Now().UTC() },
	}, nil
}

// SetAuditLogger configures an explicit security audit logger (defaults to canonical XDG sink).
func (s *EncryptedKeyStore) SetAuditLogger(l *core.SecurityAuditLogger) {
	if s != nil {
		s.auditLogger = l
	}
}

func (s *EncryptedKeyStore) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (s *EncryptedKeyStore) audit() *core.SecurityAuditLogger {
	if s != nil && s.auditLogger != nil {
		return s.auditLogger
	}
	return core.DefaultSecurityAuditLogger()
}

func (s *EncryptedKeyStore) readKeyFile() (encryptedKeyFile, bool, error) {
	raw, err := openPrivateFileReadOnly(s.keyPath, maxKeyFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return encryptedKeyFile{}, false, nil
		}
		return encryptedKeyFile{}, false, err
	}
	var kf encryptedKeyFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&kf); err != nil {
		return encryptedKeyFile{}, true, errors.New("signing key file is corrupt")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return encryptedKeyFile{}, true, errors.New("signing key file contains trailing data")
	}
	if kf.Version != KeyStoreVersion || kf.Algorithm != "ed25519" || kf.KDF != "argon2id" {
		return encryptedKeyFile{}, true, errors.New("signing key file has unsupported version or algorithm")
	}
	if kf.KDFTime < 1 || kf.KDFTime > MaxArgon2Time ||
		kf.KDFMemoryKiB < 16*1024 || kf.KDFMemoryKiB > MaxArgon2MemoryKiB ||
		kf.KDFThreads < 1 || kf.KDFThreads > MaxArgon2Threads {
		return encryptedKeyFile{}, true, errors.New("signing key file has unsafe KDF parameters")
	}
	_, fp, err := core.ParseEd25519PublicKey(kf.PublicKey)
	if err != nil || kf.Fingerprint != fp {
		return encryptedKeyFile{}, true, errors.New("signing key file public key or fingerprint is invalid")
	}
	return kf, true, nil
}

func (s *EncryptedKeyStore) readLockoutFile(expectedFP string) (lockoutStateFile, bool, error) {
	raw, err := openPrivateFileReadOnly(s.lockoutPath, maxLockFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return lockoutStateFile{
				Version:        LockoutStoreVersion,
				KeyFingerprint: expectedFP,
				FailedAttempts: 0,
				MaxAttempts:    DefaultMaxPINAttempts,
				LockedOut:      false,
			}, false, nil
		}
		return lockoutStateFile{}, false, err
	}
	var lf lockoutStateFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&lf); err != nil {
		return lockoutStateFile{}, true, errors.New("signing lockout state file is corrupt")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return lockoutStateFile{}, true, errors.New("signing lockout state file contains trailing data")
	}
	if lf.Version != LockoutStoreVersion || lf.MaxAttempts <= 0 || lf.FailedAttempts < 0 {
		return lockoutStateFile{}, true, errors.New("signing lockout state file is invalid")
	}
	if expectedFP != "" && lf.KeyFingerprint != expectedFP {
		return lockoutStateFile{}, true, errors.New("signing lockout state does not match current signing key fingerprint (fail closed)")
	}
	return lf, true, nil
}

func (s *EncryptedKeyStore) writeLockoutFile(lf lockoutStateFile) error {
	raw, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writePrivateFileAtomic(s.lockoutPath, raw)
}

// Status returns public key and lockout metadata without requiring a PIN.
func (s *EncryptedKeyStore) Status() (KeyStatus, error) {
	if s == nil {
		return KeyStatus{}, errors.New("signing key store unavailable")
	}
	st := KeyStatus{
		KeyPath:     s.keyPath,
		LockoutPath: s.lockoutPath,
		MaxAttempts: DefaultMaxPINAttempts,
	}
	kf, exists, err := s.readKeyFile()
	if err != nil {
		return st, err
	}
	if !exists {
		return st, nil
	}
	st.Exists = true
	st.PublicKey = kf.PublicKey
	st.Fingerprint = kf.Fingerprint
	lf, _, lErr := s.readLockoutFile(kf.Fingerprint)
	if lErr != nil {
		st.LockoutCorrupt = true
		st.LockedOut = true
		return st, nil
	}
	st.FailedAttempts = lf.FailedAttempts
	st.MaxAttempts = lf.MaxAttempts
	st.LockedOut = lf.LockedOut || lf.FailedAttempts >= lf.MaxAttempts
	return st, nil
}

// InitKey generates a fresh Ed25519 signing key encrypted at rest with
// Argon2id + AES-256-GCM using pin, and initializes a fresh lockout state
// bound to the new key's fingerprint.
// If rotate is false and a key already exists, InitKey fails closed.
// Rotating generates a brand-new key pair and never unlocks or reuses a locked-out key.
func (s *EncryptedKeyStore) InitKey(pin []byte, rotate bool) (KeyStatus, error) {
	if s == nil {
		return KeyStatus{}, errors.New("signing key store unavailable")
	}
	if err := ValidatePIN(pin); err != nil {
		return KeyStatus{}, err
	}
	unlock, err := acquirePrivateFileLock(s.lockoutPath)
	if err != nil {
		return KeyStatus{}, err
	}
	defer unlock()

	_, exists, readErr := s.readKeyFile()
	if readErr != nil && !rotate {
		return KeyStatus{}, fmt.Errorf("cannot verify existing signing key file (use 'crolendar signing-key rotate' to replace): %w", readErr)
	}
	if exists && !rotate {
		return KeyStatus{}, errors.New("workstation signing key already exists; use 'crolendar signing-key rotate' to replace it with a new key pair")
	}
	wasLockedOut := false
	if rotate {
		if prevKF, prevExists, prevErr := s.readKeyFile(); prevErr == nil && prevExists {
			if prevLF, _, lfErr := s.readLockoutFile(prevKF.Fingerprint); lfErr != nil || prevLF.LockedOut || prevLF.FailedAttempts >= prevLF.MaxAttempts {
				wasLockedOut = true
			}
		}
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return KeyStatus{}, fmt.Errorf("generate Ed25519 signing key: %w", err)
	}
	seed := priv.Seed()
	defer clear(priv)
	defer clear(seed)

	pubStr := core.FormatEd25519PublicKey(pub)
	fp := core.Ed25519PublicKeyFingerprint(pub)

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return KeyStatus{}, fmt.Errorf("generate KDF salt: %w", err)
	}
	wrapKey := argon2.IDKey(pin, salt, Argon2Time, Argon2MemoryKiB, Argon2Threads, Argon2KeyLen)
	defer clear(wrapKey)

	block, err := aes.NewCipher(wrapKey)
	if err != nil {
		return KeyStatus{}, fmt.Errorf("init AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return KeyStatus{}, fmt.Errorf("init AES-GCM: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return KeyStatus{}, fmt.Errorf("generate GCM nonce: %w", err)
	}
	aad := []byte(keyWrapAADPrefix + fp)
	ciphertext := gcm.Seal(nil, nonce, seed, aad)

	kf := encryptedKeyFile{
		Version:       KeyStoreVersion,
		Algorithm:     "ed25519",
		KDF:           "argon2id",
		KDFTime:       Argon2Time,
		KDFMemoryKiB:  Argon2MemoryKiB,
		KDFThreads:    Argon2Threads,
		SaltB64:       base64.StdEncoding.EncodeToString(salt),
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ciphertext),
		PublicKey:     pubStr,
		Fingerprint:   fp,
	}
	rawKey, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		return KeyStatus{}, err
	}
	rawKey = append(rawKey, '\n')
	ev := core.AuditEventSigningKeyCreated
	reasonCode := "signing_key_init"
	if rotate && (exists || readErr != nil) {
		ev = core.AuditEventSigningKeyRotated
		if wasLockedOut {
			reasonCode = "rotate_while_locked"
		} else {
			reasonCode = "signing_key_rotate"
		}
	}
	// Branch A intent-first fail-closed: refuse unaudited workstation signing key
	// creation or rotation when the required security audit sink cannot be written.
	if aErr := s.audit().Emit(core.SecurityAuditInput{
		Event:                  ev,
		Outcome:                core.AuditOutcomeAttempted,
		Channel:                core.AuditChannelCLI,
		TargetRef:              "signing_key:workstation",
		ReasonCode:             reasonCode,
		ApproverKeyFingerprint: fp,
	}); aErr != nil {
		return KeyStatus{}, fmt.Errorf("refusing signing key %s because required security audit write failed: %s", reasonCode, core.FormatSafeError(aErr))
	}

	if err := writePrivateFileAtomic(s.keyPath, rawKey); err != nil {
		if aErr := s.audit().Emit(core.SecurityAuditInput{
			Event:                  ev,
			Outcome:                core.AuditOutcomeFailure,
			Channel:                core.AuditChannelCLI,
			TargetRef:              "signing_key:workstation",
			ReasonCode:             "key_write_failed",
			ApproverKeyFingerprint: fp,
		}); aErr != nil {
			s.recordAuditWarning(fmt.Sprintf("security audit warning (%s): %s", ev, core.FormatSafeError(aErr)))
		}
		return KeyStatus{}, fmt.Errorf("persist encrypted signing key: %w", err)
	}

	lf := lockoutStateFile{
		Version:        LockoutStoreVersion,
		KeyFingerprint: fp,
		FailedAttempts: 0,
		MaxAttempts:    DefaultMaxPINAttempts,
		LockedOut:      false,
	}
	if err := s.writeLockoutFile(lf); err != nil {
		if aErr := s.audit().Emit(core.SecurityAuditInput{
			Event:                  ev,
			Outcome:                core.AuditOutcomeFailure,
			Channel:                core.AuditChannelCLI,
			TargetRef:              "signing_key:workstation",
			ReasonCode:             "lockout_write_failed",
			ApproverKeyFingerprint: fp,
		}); aErr != nil {
			s.recordAuditWarning(fmt.Sprintf("security audit warning (%s): %s", ev, core.FormatSafeError(aErr)))
		}
		return KeyStatus{}, fmt.Errorf("persist signing lockout state: %w", err)
	}

	if aErr := s.audit().Emit(core.SecurityAuditInput{
		Event:                  ev,
		Outcome:                core.AuditOutcomeSuccess,
		Channel:                core.AuditChannelCLI,
		TargetRef:              "signing_key:workstation",
		ReasonCode:             reasonCode,
		ApproverKeyFingerprint: fp,
	}); aErr != nil {
		s.recordAuditWarning(fmt.Sprintf("security audit warning (%s): %s", ev, core.FormatSafeError(aErr)))
	}

	return KeyStatus{
		Exists:         true,
		PublicKey:      pubStr,
		Fingerprint:    fp,
		FailedAttempts: 0,
		MaxAttempts:    DefaultMaxPINAttempts,
		LockedOut:      false,
		KeyPath:        s.keyPath,
		LockoutPath:    s.lockoutPath,
	}, nil
}

// SignApproval prompts for the PIN via readPIN (TTY-only in production), checks
// persistent lockout, decrypts the workstation Ed25519 seed in memory for a
// single signing operation, immediately zeroizes all secret key material, and
// returns a canonical SignedApproval artifact.
func (s *EncryptedKeyStore) SignApproval(ctx context.Context, req SignRequest, readPIN PINPromptFunc) (core.SignedApproval, error) {
	if s == nil {
		return core.SignedApproval{}, errors.New("signing key store unavailable")
	}
	if ctx != nil && ctx.Err() != nil {
		return core.SignedApproval{}, ctx.Err()
	}
	if readPIN == nil {
		return core.SignedApproval{}, errors.New("PIN reader is required")
	}
	if err := core.ValidateSubjectHostID(req.SubjectHostID); err != nil {
		return core.SignedApproval{}, err
	}
	if strings.TrimSpace(req.ProposalID) == "" {
		return core.SignedApproval{}, errors.New("proposal_id is required")
	}
	if len(req.ContentHash) != 64 {
		return core.SignedApproval{}, errors.New("content_hash must be a 64-char SHA-256 hex digest")
	}
	ttl := req.TTL
	if ttl <= 0 {
		ttl = core.DefaultSignedApprovalTTL
	}
	if ttl > core.MaxSignedApprovalTTL {
		return core.SignedApproval{}, fmt.Errorf("signed approval TTL exceeds maximum %s", core.MaxSignedApprovalTTL)
	}

	unlock, err := acquirePrivateFileLock(s.lockoutPath)
	if err != nil {
		return core.SignedApproval{}, err
	}
	defer unlock()

	kf, exists, err := s.readKeyFile()
	if err != nil {
		if aErr := s.audit().Emit(core.SecurityAuditInput{
			Event:      core.AuditEventSigningUnlockFailed,
			Outcome:    core.AuditOutcomeDenied,
			Channel:    core.AuditChannelCLI,
			TargetRef:  "signing_key:workstation",
			ReasonCode: "key_file_corrupt",
		}); aErr != nil {
			s.recordAuditWarning(fmt.Sprintf("security audit warning (signing.unlock_failed): %s", core.FormatSafeError(aErr)))
		}
		return core.SignedApproval{}, err
	}
	if !exists {
		return core.SignedApproval{}, errors.New("no workstation signing key found; run 'crolendar signing-key init' first")
	}
	lf, _, err := s.readLockoutFile(kf.Fingerprint)
	if err != nil {
		if aErr := s.audit().Emit(core.SecurityAuditInput{
			Event:                  core.AuditEventSigningUnlockFailed,
			Outcome:                core.AuditOutcomeDenied,
			Channel:                core.AuditChannelCLI,
			TargetRef:              "signing_key:workstation",
			ReasonCode:             "lockout_state_corrupt",
			ApproverKeyFingerprint: kf.Fingerprint,
		}); aErr != nil {
			s.recordAuditWarning(fmt.Sprintf("security audit warning (signing.unlock_failed): %s", core.FormatSafeError(aErr)))
		}
		return core.SignedApproval{}, err
	}
	if lf.LockedOut || lf.FailedAttempts >= lf.MaxAttempts {
		if aErr := s.audit().Emit(core.SecurityAuditInput{
			Event:                  core.AuditEventSigningLockedOut,
			Outcome:                core.AuditOutcomeDenied,
			Channel:                core.AuditChannelCLI,
			TargetRef:              "signing_key:workstation",
			ReasonCode:             fmt.Sprintf("key_locked_out_%d_of_%d", lf.FailedAttempts, lf.MaxAttempts),
			ApproverKeyFingerprint: kf.Fingerprint,
		}); aErr != nil {
			s.recordAuditWarning(fmt.Sprintf("security audit warning (signing.locked_out): %s", core.FormatSafeError(aErr)))
		}
		return core.SignedApproval{}, errors.New("workstation signing key is locked out after failed PIN attempts; run 'crolendar signing-key rotate' to create a new signing key and re-pin its public key on subject hosts")
	}

	pin, err := readPIN("Enter workstation signing key PIN: ")
	if err != nil {
		clear(pin)
		return core.SignedApproval{}, err
	}
	defer clear(pin)

	recordFailure := func() error {
		lf.FailedAttempts++
		lf.LastFailedAt = s.now().Format(time.RFC3339)
		if lf.FailedAttempts >= lf.MaxAttempts {
			lf.LockedOut = true
		}
		if wErr := s.writeLockoutFile(lf); wErr != nil {
			return fmt.Errorf("failed to persist PIN lockout counter: %w", wErr)
		}
		if aErr := s.audit().Emit(core.SecurityAuditInput{
			Event:                  core.AuditEventSigningUnlockFailed,
			Outcome:                core.AuditOutcomeDenied,
			Channel:                core.AuditChannelCLI,
			TargetRef:              "signing_key:workstation",
			ReasonCode:             fmt.Sprintf("invalid_pin_attempt_%d_of_%d", lf.FailedAttempts, lf.MaxAttempts),
			ApproverKeyFingerprint: kf.Fingerprint,
		}); aErr != nil {
			s.recordAuditWarning(fmt.Sprintf("security audit warning (signing.unlock_failed): %s", core.FormatSafeError(aErr)))
		}
		if lf.LockedOut {
			if aErr := s.audit().Emit(core.SecurityAuditInput{
				Event:                  core.AuditEventSigningLockedOut,
				Outcome:                core.AuditOutcomeDenied,
				Channel:                core.AuditChannelCLI,
				TargetRef:              "signing_key:workstation",
				ReasonCode:             fmt.Sprintf("max_attempts_reached_%d_of_%d", lf.FailedAttempts, lf.MaxAttempts),
				ApproverKeyFingerprint: kf.Fingerprint,
			}); aErr != nil {
				s.recordAuditWarning(fmt.Sprintf("security audit warning (signing.locked_out): %s", core.FormatSafeError(aErr)))
			}
			return errors.New("invalid signing PIN; workstation signing key is now locked out (run 'crolendar signing-key rotate' and re-pin the new public key on subject hosts)")
		}
		remaining := lf.MaxAttempts - lf.FailedAttempts
		return fmt.Errorf("invalid signing PIN (%d attempt(s) remaining before lockout)", remaining)
	}

	salt, err := base64.StdEncoding.DecodeString(kf.SaltB64)
	if err != nil || len(salt) != 16 {
		return core.SignedApproval{}, errors.New("signing key file salt is corrupt")
	}
	gcmNonce, err := base64.StdEncoding.DecodeString(kf.NonceB64)
	if err != nil || len(gcmNonce) != 12 {
		return core.SignedApproval{}, errors.New("signing key file nonce is corrupt")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(kf.CiphertextB64)
	if err != nil || len(ciphertext) < ed25519.SeedSize {
		return core.SignedApproval{}, errors.New("signing key file ciphertext is corrupt")
	}

	wrapKey := argon2.IDKey(pin, salt, kf.KDFTime, kf.KDFMemoryKiB, kf.KDFThreads, Argon2KeyLen)
	defer clear(wrapKey)

	block, err := aes.NewCipher(wrapKey)
	if err != nil {
		return core.SignedApproval{}, errors.New("cannot initialize key decryption cipher")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return core.SignedApproval{}, errors.New("cannot initialize key decryption AEAD")
	}
	aad := []byte(keyWrapAADPrefix + kf.Fingerprint)
	seed, decErr := gcm.Open(nil, gcmNonce, ciphertext, aad)
	if decErr != nil || len(seed) != ed25519.SeedSize {
		clear(seed)
		return core.SignedApproval{}, recordFailure()
	}
	defer clear(seed)

	priv := ed25519.NewKeyFromSeed(seed)
	defer clear(priv)
	pub := priv.Public().(ed25519.PublicKey)
	if core.FormatEd25519PublicKey(pub) != kf.PublicKey || core.Ed25519PublicKeyFingerprint(pub) != kf.Fingerprint {
		if aErr := s.audit().Emit(core.SecurityAuditInput{
			Event:                  core.AuditEventSigningUnlockFailed,
			Outcome:                core.AuditOutcomeDenied,
			Channel:                core.AuditChannelCLI,
			TargetRef:              "signing_key:workstation",
			ReasonCode:             "pubkey_metadata_mismatch",
			ApproverKeyFingerprint: kf.Fingerprint,
		}); aErr != nil {
			s.recordAuditWarning(fmt.Sprintf("security audit warning (signing.unlock_failed): %s", core.FormatSafeError(aErr)))
		}
		return core.SignedApproval{}, errors.New("decrypted signing key does not match recorded public key metadata")
	}

	// Reset failed attempts on verified unlock.
	if lf.FailedAttempts != 0 {
		lf.FailedAttempts = 0
		lf.LastFailedAt = ""
		if wErr := s.writeLockoutFile(lf); wErr != nil {
			return core.SignedApproval{}, fmt.Errorf("failed to reset lockout state: %w", wErr)
		}
	}

	nonceHex, err := core.GenerateSignedApprovalNonce()
	if err != nil {
		return core.SignedApproval{}, err
	}
	issuedAt := s.now()
	expiresAt := issuedAt.Add(ttl)

	sa := core.SignedApproval{
		Version:                core.SignedApprovalVersion,
		SubjectHostID:          req.SubjectHostID,
		ProposalID:             req.ProposalID,
		ContentHash:            strings.ToLower(strings.TrimSpace(req.ContentHash)),
		Action:                 core.SignedApprovalActionApproveExport,
		ForceDrift:             req.ForceDrift,
		Nonce:                  nonceHex,
		IssuedAt:               issuedAt.Format(time.RFC3339),
		ExpiresAt:              expiresAt.Format(time.RFC3339),
		ApproverKeyFingerprint: kf.Fingerprint,
	}
	canonical, err := core.CanonicalSignedApprovalBytes(sa)
	if err != nil {
		return core.SignedApproval{}, err
	}
	targetRef := "host:" + sa.SubjectHostID + "/proposal:" + sa.ProposalID
	// Branch A intent-first fail-closed: refuse to produce a signed approval
	// when the required security audit sink cannot record the signing attempt.
	if aErr := s.audit().Emit(core.SecurityAuditInput{
		Event:                  core.AuditEventSigningApprovalSigned,
		Outcome:                core.AuditOutcomeAttempted,
		Channel:                core.AuditChannelCLI,
		TargetRef:              targetRef,
		ForceDrift:             sa.ForceDrift,
		ContentHashPrefix:      sa.ContentHash,
		ProposalHash:           sa.ContentHash,
		ApproverKeyFingerprint: kf.Fingerprint,
		ApprovalExpiresAt:      sa.ExpiresAt,
	}); aErr != nil {
		return core.SignedApproval{}, fmt.Errorf("refusing to sign approval because required security audit write failed: %s", core.FormatSafeError(aErr))
	}

	sig := ed25519.Sign(priv, canonical)
	sa.Signature = base64.StdEncoding.EncodeToString(sig)

	if aErr := s.audit().Emit(core.SecurityAuditInput{
		Event:                  core.AuditEventSigningApprovalSigned,
		Outcome:                core.AuditOutcomeSuccess,
		Channel:                core.AuditChannelCLI,
		TargetRef:              targetRef,
		ForceDrift:             sa.ForceDrift,
		ContentHashPrefix:      sa.ContentHash,
		ProposalHash:           sa.ContentHash,
		ApproverKeyFingerprint: kf.Fingerprint,
		ApprovalExpiresAt:      sa.ExpiresAt,
	}); aErr != nil {
		s.recordAuditWarning(fmt.Sprintf("security audit warning (signing.approval_signed): %s", core.FormatSafeError(aErr)))
	}
	return sa, nil
}
