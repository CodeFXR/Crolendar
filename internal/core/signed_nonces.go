package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ErrSignedNonceReplayed is returned when a signed-approval nonce has already
// been recorded in the persistent replay ledger.
var ErrSignedNonceReplayed = errors.New("signed approval nonce already consumed (replay refused)")

const (
	signedNonceStoreSchemaVersion = 1
	signedNonceFilename           = "signed_approval_nonces.json"
	maxConsumedNonces             = 4096
	maxSignedNonceFileBytes       = 512 * 1024
)

type consumedNonceEntry struct {
	Nonce     string `json:"nonce"`
	ExpiresAt string `json:"expires_at"`
}

type consumedNonceFile struct {
	SchemaVersion int                  `json:"schema_version"`
	Nonces        []consumedNonceEntry `json:"nonces"`
}

// ResolveSignedNonceStorePath resolves ${XDG_CONFIG_HOME:-~/.config}/crolendar/signed_approval_nonces.json
// (or a validated override path).
func ResolveSignedNonceStorePath(override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return validateConfigPath(override)
	}
	cfgPath, err := ResolveConfigPath("")
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(cfgPath), signedNonceFilename), nil
}

// SignedNonceStore is a bounded, 0600/O_NOFOLLOW/flock-serialized persistent
// replay-protection ledger for consumed signed-approval nonces on a subject host.
// Nonces are retained until expires_at + SignedApprovalNonceRetentionMargin
// before pruning, and any corrupt/unreadable/symlink/full ledger fails closed.
type SignedNonceStore struct {
	path string
}

// NewSignedNonceStore creates a SignedNonceStore bound to a validated path.
func NewSignedNonceStore(path string) (*SignedNonceStore, error) {
	resolved, err := ResolveSignedNonceStorePath(path)
	if err != nil {
		return nil, err
	}
	return &SignedNonceStore{path: resolved}, nil
}

// Path returns the resolved nonce store path.
func (s *SignedNonceStore) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

func (s *SignedNonceStore) loadLocked(now time.Time) ([]consumedNonceEntry, error) {
	f, _, err := openConfigFileReadOnly(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("cannot open signed approval nonce ledger: %w", err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxSignedNonceFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read signed approval nonce ledger: %w", err)
	}
	if len(raw) > maxSignedNonceFileBytes {
		return nil, errors.New("signed approval nonce ledger exceeds size bound (fail closed)")
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("signed approval nonce ledger is empty/corrupt (fail closed)")
	}
	if err := rejectDuplicateJSONKeys(raw, 8); err != nil {
		return nil, errors.New("signed approval nonce ledger is corrupt (duplicate keys; fail closed)")
	}
	var env consumedNonceFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, errors.New("signed approval nonce ledger is corrupt (fail closed)")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("signed approval nonce ledger has trailing data (fail closed)")
	}
	if env.SchemaVersion != signedNonceStoreSchemaVersion {
		return nil, errors.New("signed approval nonce ledger has unsupported schema version (fail closed)")
	}
	if len(env.Nonces) > maxConsumedNonces {
		return nil, errors.New("signed approval nonce ledger exceeds entry cap (fail closed)")
	}
	seen := make(map[string]struct{}, len(env.Nonces))
	kept := make([]consumedNonceEntry, 0, len(env.Nonces))
	for _, entry := range env.Nonces {
		if err := ValidateSignedApprovalNonce(entry.Nonce); err != nil {
			return nil, errors.New("signed approval nonce ledger contains malformed nonce (fail closed)")
		}
		exp, err := parseStrictUTCApprovalTime(entry.ExpiresAt)
		if err != nil {
			return nil, errors.New("signed approval nonce ledger contains malformed expiry (fail closed)")
		}
		if _, dup := seen[entry.Nonce]; dup {
			return nil, errors.New("signed approval nonce ledger contains duplicate entry (fail closed)")
		}
		seen[entry.Nonce] = struct{}{}
		// Only prune after expires_at + SignedApprovalNonceRetentionMargin has strictly elapsed.
		if now.After(exp.Add(SignedApprovalNonceRetentionMargin)) {
			continue
		}
		kept = append(kept, consumedNonceEntry{
			Nonce:     entry.Nonce,
			ExpiresAt: exp.UTC().Format(time.RFC3339),
		})
	}
	return kept, nil
}

// CheckUnseen verifies under advisory lock that nonce has not been consumed.
func (s *SignedNonceStore) CheckUnseen(ctx context.Context, nonce string, now time.Time) error {
	if s == nil {
		return errors.New("signed approval nonce store unavailable")
	}
	if err := ValidateSignedApprovalNonce(nonce); err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	unlock, err := acquireProposalsFileLockContext(ctx, s.path)
	if err != nil {
		return fmt.Errorf("acquire signed approval nonce lock: %w", err)
	}
	defer unlock()

	kept, err := s.loadLocked(now)
	if err != nil {
		return err
	}
	for _, entry := range kept {
		if entry.Nonce == nonce {
			return ErrSignedNonceReplayed
		}
	}
	if len(kept) >= maxConsumedNonces {
		return errors.New("signed approval nonce ledger is full of unexpired entries (fail closed)")
	}
	return nil
}

// RecordConsumed atomically verifies nonce is unseen, prunes expired entries
// past the retention margin, appends nonce, and persists the ledger with 0600
// atomic write under advisory lock.
func (s *SignedNonceStore) RecordConsumed(ctx context.Context, nonce string, expiresAt, now time.Time) error {
	if s == nil {
		return errors.New("signed approval nonce store unavailable")
	}
	if err := ValidateSignedApprovalNonce(nonce); err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if expiresAt.IsZero() {
		return errors.New("signed approval expiry is required for nonce ledger")
	}
	unlock, err := acquireProposalsFileLockContext(ctx, s.path)
	if err != nil {
		return fmt.Errorf("acquire signed approval nonce lock: %w", err)
	}
	defer unlock()

	kept, err := s.loadLocked(now)
	if err != nil {
		return err
	}
	for _, entry := range kept {
		if entry.Nonce == nonce {
			return ErrSignedNonceReplayed
		}
	}
	if len(kept) >= maxConsumedNonces {
		return errors.New("signed approval nonce ledger is full of unexpired entries (fail closed)")
	}
	kept = append(kept, consumedNonceEntry{
		Nonce:     nonce,
		ExpiresAt: expiresAt.UTC().Format(time.RFC3339),
	})
	sort.Slice(kept, func(i, j int) bool {
		if kept[i].ExpiresAt != kept[j].ExpiresAt {
			return kept[i].ExpiresAt < kept[j].ExpiresAt
		}
		return kept[i].Nonce < kept[j].Nonce
	})
	payload := consumedNonceFile{
		SchemaVersion: signedNonceStoreSchemaVersion,
		Nonces:        kept,
	}
	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("encode signed approval nonce ledger: %w", err)
	}
	encoded = append(encoded, '\n')
	if len(encoded) > maxSignedNonceFileBytes {
		return errors.New("encoded signed approval nonce ledger exceeds size limit")
	}
	return writeConfigFileAtomic(s.path, encoded)
}
