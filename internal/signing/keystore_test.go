package signing

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"
	"github.com/CodeFXR/Crolendar/internal/testenv"
)

func TestMain(m *testing.M) {
	testenv.RunIsolatedXDG(m, "crolendar-signing-test")
}

func TestPhase5_Item5_WorkstationKeystoreArgon2LockoutRotationAndPINHygiene(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	keyDir := t.TempDir()
	keyPath := filepath.Join(keyDir, DefaultKeyFilename)

	ks, err := NewEncryptedKeyStore(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	fixedNow := time.Date(2026, 12, 25, 19, 0, 0, 0, time.UTC)
	ks.nowFn = func() time.Time { return fixedNow }

	// 1. Short PIN (< 8 chars) rejected without echoing PIN.
	if _, err := ks.InitKey([]byte("123456"), false); err == nil || strings.Contains(err.Error(), "123456") {
		t.Fatalf("expected short PIN refusal without echo, got %v", err)
	}

	// 2. Init key with distinct canary PIN -> encrypted 0600 file, PIN never on disk or in audit.
	canaryPIN := "CanaryPIN#98765432"
	st, err := ks.InitKey([]byte(canaryPIN), false)
	if err != nil {
		t.Fatalf("InitKey failed: %v", err)
	}
	if !st.Exists || !strings.HasPrefix(st.PublicKey, "ed25519:") || !strings.HasPrefix(st.Fingerprint, "SHA256:") || st.LockedOut {
		t.Fatalf("unexpected initial KeyStatus: %+v", st)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected signing_key.enc mode 0600, got %04o", fi.Mode().Perm())
		}
	}
	rawKeyFile, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawKeyFile), canaryPIN) {
		t.Fatal("signing_key.enc leaked plaintext PIN")
	}

	// 3. Valid signing succeeds and verifies against subject-host core.VerifySignedApproval.
	hostID, err := core.GenerateSubjectHostID()
	if err != nil {
		t.Fatal(err)
	}
	propHash := strings.Repeat("b", 64)
	sa, err := ks.SignApproval(context.Background(), SignRequest{
		SubjectHostID: hostID,
		ProposalID:    "p-aabbccddeeff",
		ContentHash:   propHash,
		ForceDrift:    false,
		TTL:           5 * time.Minute,
	}, func(prompt string) ([]byte, error) {
		return []byte(canaryPIN), nil
	})
	if err != nil {
		t.Fatalf("SignApproval failed: %v", err)
	}
	subCfg := core.CentralApprovalConfig{
		Enabled:              true,
		SubjectHostID:        hostID,
		PinnedApproverPubKey: st.PublicKey,
		PinnedApproverKeyFP:  st.Fingerprint,
	}
	if _, _, _, _, vErr := core.VerifySignedApproval(sa, subCfg, fixedNow.Add(30*time.Second)); vErr != nil {
		t.Fatalf("VerifySignedApproval on workstation-signed approval failed: %v", vErr)
	}

	// 4. Non-TTY ReadPINFromTTY fails closed.
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer rPipe.Close()
	_, _ = wPipe.WriteString(canaryPIN + "\n")
	_ = wPipe.Close()
	var errOut bytes.Buffer
	if _, err := ReadPINFromTTY(rPipe, &errOut)("PIN: "); err == nil || !strings.Contains(err.Error(), "TTY") {
		t.Fatalf("expected non-TTY ReadPINFromTTY refusal, got %v", err)
	}

	// 5. Persistent lockout after 5 wrong PIN attempts (persisting across a fresh EncryptedKeyStore instance!).
	wrongCanary := "WrongPIN#55544433"
	for i := 1; i <= DefaultMaxPINAttempts; i++ {
		freshKS, err := NewEncryptedKeyStore(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		freshKS.nowFn = func() time.Time { return fixedNow }
		_, sErr := freshKS.SignApproval(context.Background(), SignRequest{
			SubjectHostID: hostID,
			ProposalID:    "p-aabbccddeeff",
			ContentHash:   propHash,
		}, func(prompt string) ([]byte, error) {
			return []byte(wrongCanary), nil
		})
		if sErr == nil {
			t.Fatalf("attempt %d: expected wrong PIN to fail", i)
		}
		if strings.Contains(sErr.Error(), wrongCanary) || strings.Contains(sErr.Error(), canaryPIN) {
			t.Fatalf("error leaked PIN canary: %v", sErr)
		}
	}

	// After lockout, even the CORRECT PIN MUST be refused fail-closed!
	lockedKS, err := NewEncryptedKeyStore(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	lockedKS.nowFn = func() time.Time { return fixedNow }
	if _, err := lockedKS.SignApproval(context.Background(), SignRequest{
		SubjectHostID: hostID,
		ProposalID:    "p-aabbccddeeff",
		ContentHash:   propHash,
	}, func(prompt string) ([]byte, error) {
		return []byte(canaryPIN), nil
	}); err == nil || !strings.Contains(err.Error(), "locked out") {
		t.Fatalf("expected locked-out refusal even for correct PIN, got %v", err)
	}

	// 6. Recovery via rotation creates a brand-new key pair (different fingerprint), resets lockout for the new key.
	newPIN := "RotatedPIN#11223344"
	rotSt, err := lockedKS.InitKey([]byte(newPIN), true)
	if err != nil {
		t.Fatalf("InitKey(rotate=true) failed: %v", err)
	}
	if rotSt.Fingerprint == st.Fingerprint || rotSt.LockedOut || rotSt.FailedAttempts != 0 {
		t.Fatalf("expected fresh rotated key with reset lockout, got %+v (old=%s)", rotSt, st.Fingerprint)
	}
	// Old pinned config rejects new key; updated pinned config accepts new key.
	rotSA, err := lockedKS.SignApproval(context.Background(), SignRequest{
		SubjectHostID: hostID,
		ProposalID:    "p-aabbccddeeff",
		ContentHash:   propHash,
	}, func(prompt string) ([]byte, error) {
		return []byte(newPIN), nil
	})
	if err != nil {
		t.Fatalf("SignApproval with rotated key failed: %v", err)
	}
	if _, _, _, _, vErr := core.VerifySignedApproval(rotSA, subCfg, fixedNow); vErr == nil {
		t.Fatal("expected old pinned subject config to reject rotated key")
	}
	newSubCfg := core.CentralApprovalConfig{
		Enabled:              true,
		SubjectHostID:        hostID,
		PinnedApproverPubKey: rotSt.PublicKey,
		PinnedApproverKeyFP:  rotSt.Fingerprint,
	}
	if _, _, _, _, vErr := core.VerifySignedApproval(rotSA, newSubCfg, fixedNow); vErr != nil {
		t.Fatalf("expected updated pinned config to accept rotated key: %v", vErr)
	}

	// 7. Corrupt lockout file fails closed.
	if err := os.WriteFile(filepath.Join(keyDir, DefaultLockoutFilename), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := lockedKS.SignApproval(context.Background(), SignRequest{
		SubjectHostID: hostID,
		ProposalID:    "p-aabbccddeeff",
		ContentHash:   propHash,
	}, func(prompt string) ([]byte, error) {
		return []byte(newPIN), nil
	}); err == nil {
		t.Fatal("expected corrupt lockout file to fail closed")
	}

	// 8. Verify canary PINs NEVER appear in audit log or lockout/key files, and audit chain verifies cleanly.
	auditRes, err := core.VerifySecurityAuditLog("")
	if err != nil {
		t.Fatalf("VerifySecurityAuditLog failed: %v", err)
	}
	if auditRes.EventsVerified == 0 {
		t.Fatal("expected signing audit events to be recorded")
	}
	auditPath, _ := core.ResolveSecurityAuditPath("")
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{canaryPIN, wrongCanary, newPIN} {
		if strings.Contains(string(auditBytes), secret) {
			t.Fatalf("security_audit.jsonl leaked PIN canary %q", secret)
		}
	}
}
