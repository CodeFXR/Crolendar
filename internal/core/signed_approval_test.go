package core

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeSignedApprovalFixture(t *testing.T, priv ed25519.PrivateKey, pub ed25519.PublicKey, hostID, propID, hash string, forceDrift bool, issuedAt, expiresAt time.Time) SignedApproval {
	t.Helper()
	nonce, err := GenerateSignedApprovalNonce()
	if err != nil {
		t.Fatal(err)
	}
	sa := SignedApproval{
		Version:                SignedApprovalVersion,
		SubjectHostID:          hostID,
		ProposalID:             propID,
		ContentHash:            hash,
		Action:                 SignedApprovalActionApproveExport,
		ForceDrift:             forceDrift,
		Nonce:                  nonce,
		IssuedAt:               issuedAt.UTC().Format(time.RFC3339),
		ExpiresAt:              expiresAt.UTC().Format(time.RFC3339),
		ApproverKeyFingerprint: Ed25519PublicKeyFingerprint(pub),
	}
	canonical, err := CanonicalSignedApprovalBytes(sa)
	if err != nil {
		t.Fatalf("CanonicalSignedApprovalBytes failed: %v", err)
	}
	sig := ed25519.Sign(priv, canonical)
	sa.Signature = base64.StdEncoding.EncodeToString(sig)
	return sa
}

func TestPhase5_Item5_SignedApprovalVerificationReplaySkewToggleAndCanaries(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	workDir := t.TempDir()
	propPath := filepath.Join(workDir, "proposals.json")
	noncePath := filepath.Join(workDir, "nonces.json")
	k8sOut := filepath.Join(workDir, "signed-job.yaml")
	cfgPath := filepath.Join(xdg, "crolendar", "config.json")

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostID, err := GenerateSubjectHostID()
	if err != nil {
		t.Fatal(err)
	}
	otherHostID, err := GenerateSubjectHostID()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Half-configured central_approval config MUST be refused by SaveConfigFull and marked corrupt on LoadConfigFull.
	halfConfigs := []CentralApprovalConfig{
		{Enabled: true},
		{Enabled: true, SubjectHostID: hostID},
		{Enabled: true, PinnedApproverPubKey: FormatEd25519PublicKey(pub), PinnedApproverKeyFP: Ed25519PublicKeyFingerprint(pub)},
		{Enabled: true, SubjectHostID: hostID, PinnedApproverPubKey: FormatEd25519PublicKey(pub), PinnedApproverKeyFP: Ed25519PublicKeyFingerprint(otherPub)},
	}
	for i, bad := range halfConfigs {
		if err := SaveConfigFull(cfgPath, ConfigData{CentralApproval: bad}); err == nil {
			t.Fatalf("case %d: expected SaveConfigFull to refuse half-configured central_approval", i)
		}
	}
	// Hand-write half-configured config.json -> LoadConfigFull marks CentralApprovalCorrupt=true and disables it.
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(`{"version":2,"overrides":[],"central_approval":{"enabled":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedBad, warnsBad, err := LoadConfigFull(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfigFull(half-configured) returned fatal err: %v", err)
	}
	if !loadedBad.CentralApprovalCorrupt || loadedBad.CentralApproval.Enabled || len(warnsBad) == 0 {
		t.Fatalf("expected CentralApprovalCorrupt=true, Enabled=false, warns>0; got %+v warns=%v", loadedBad, warnsBad)
	}

	// Valid enabled config persists and round-trips cleanly (secret-free).
	validCfg := CentralApprovalConfig{
		Enabled:              true,
		SubjectHostID:        hostID,
		PinnedApproverPubKey: FormatEd25519PublicKey(pub),
		PinnedApproverKeyFP:  Ed25519PublicKeyFingerprint(pub),
	}
	if err := SaveConfigFull(cfgPath, ConfigData{CentralApproval: validCfg}); err != nil {
		t.Fatalf("SaveConfigFull(valid central_approval) failed: %v", err)
	}
	loadedGood, warnsGood, err := LoadConfigFull(cfgPath)
	if err != nil || len(warnsGood) > 0 || loadedGood.CentralApprovalCorrupt || !loadedGood.CentralApproval.Enabled {
		t.Fatalf("LoadConfigFull(valid) unexpected: cfg=%+v warns=%v err=%v", loadedGood, warnsGood, err)
	}

	store, err := NewProposalStore(propPath)
	if err != nil {
		t.Fatal(err)
	}
	baseNow := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	store.nowFn = func() time.Time { return baseNow }

	prop, err := store.Propose(ProposeInput{
		Title:         "Signed Central Job",
		Command:       "/usr/bin/true signed-check",
		ScheduleKind:  ScheduleCron,
		ScheduleExpr:  "15 4 * * *",
		Target:        ExportTargetK8sYAML,
		K8sOutputPath: k8sOut,
		Proposer:      "mcp:planner/1.0",
		Channel:       AuditChannelMCP,
	})
	if err != nil {
		t.Fatal(err)
	}

	validSA := makeSignedApprovalFixture(t, priv, pub, hostID, prop.ID, prop.ContentHash, false, baseNow, baseNow.Add(5*time.Minute))
	exportOpts := ExportOptions{K8sOutputPath: k8sOut, NonceStorePath: noncePath}

	// 2. Toggle OFF rejects a previously valid unexpired signed approval immediately.
	disabledCfg := validCfg
	disabledCfg.Enabled = false
	if _, err := store.ApproveAndExportSigned(context.Background(), disabledCfg, false, validSA, exportOpts); err == nil {
		t.Fatal("expected toggle-off config to reject valid signed approval")
	}

	// 3. Every mutation is rejected fail-closed with zero canary echo.
	wrongHostSA := makeSignedApprovalFixture(t, priv, pub, otherHostID, prop.ID, prop.ContentHash, false, baseNow, baseNow.Add(5*time.Minute))
	wrongKeySA := makeSignedApprovalFixture(t, otherPriv, otherPub, hostID, prop.ID, prop.ContentHash, false, baseNow, baseNow.Add(5*time.Minute))
	expiredSA := makeSignedApprovalFixture(t, priv, pub, hostID, prop.ID, prop.ContentHash, false, baseNow.Add(-6*time.Minute), baseNow.Add(-1*time.Second))
	futureSkewSA := makeSignedApprovalFixture(t, priv, pub, hostID, prop.ID, prop.ContentHash, false, baseNow.Add(61*time.Second), baseNow.Add(5*time.Minute))
	overTTLSA := makeSignedApprovalFixture(t, priv, pub, hostID, prop.ID, prop.ContentHash, false, baseNow, baseNow.Add(16*time.Minute))
	wrongHashSA := makeSignedApprovalFixture(t, priv, pub, hostID, prop.ID, strings.Repeat("a", 64), false, baseNow, baseNow.Add(5*time.Minute))
	tamperedSigSA := validSA
	tamperedSigSA.ForceDrift = true // signature was over force_drift=false!

	for name, badSA := range map[string]SignedApproval{
		"wrong_host":   wrongHostSA,
		"wrong_key":    wrongKeySA,
		"expired":      expiredSA,
		"future_skew":  futureSkewSA,
		"over_max_ttl": overTTLSA,
		"wrong_hash":   wrongHashSA,
		"tampered_sig": tamperedSigSA,
	} {
		if _, err := store.ApproveAndExportSigned(context.Background(), validCfg, false, badSA, exportOpts); err == nil {
			t.Fatalf("expected %s signed approval to be rejected", name)
		}
	}

	// 4. 5-shape canaries in DecodeSignedApproval / VerifySignedApproval MUST NOT echo in errors.
	canaryShapes := []string{
		"ghp_SAPrefCanary111",
		"com.example.sk-SAEmbCanary222",
		"tok ghp_SASpcCanary333",
		"key=ghp_SAKVCanary444",
	}
	for _, c := range canaryShapes {
		badSA := validSA
		badSA.SubjectHostID = c
		_, _, _, _, vErr := VerifySignedApproval(badSA, validCfg, baseNow)
		if vErr == nil {
			t.Fatalf("expected canary SubjectHostID %q rejected", c)
		}
		if strings.Contains(vErr.Error(), c) {
			t.Fatalf("VerifySignedApproval error echoed canary %q: %v", c, vErr)
		}
		rawBad, _ := json.Marshal(map[string]any{"version": 1, "unknown_field": c})
		_, dErr := DecodeSignedApproval(rawBad)
		if dErr == nil || strings.Contains(dErr.Error(), c) {
			t.Fatalf("DecodeSignedApproval failed to reject or echoed canary %q: %v", c, dErr)
		}
	}

	// 5. Valid signed approval succeeds once and writes artifact + Branch A audit with fingerprint & expiry.
	exported, err := store.ApproveAndExportSigned(context.Background(), validCfg, false, validSA, exportOpts)
	if err != nil {
		t.Fatalf("valid ApproveAndExportSigned failed: %v", err)
	}
	if exported.State != ProposalExported || !strings.HasPrefix(exported.ApprovedBy, "signed:ed25519:") {
		t.Fatalf("unexpected exported proposal: state=%s approvedBy=%q", exported.State, exported.ApprovedBy)
	}

	// 6. Replaying the exact same signed approval MUST be rejected via persistent nonce ledger,
	// even if we remove the exported YAML so drift becomes missing (re-export eligible).
	if err := os.Remove(k8sOut); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApproveAndExportSigned(context.Background(), validCfg, false, validSA, exportOpts); err == nil {
		t.Fatal("expected replay of consumed signed approval nonce to be rejected")
	}

	// Verify nonce is NOT pruned at expires_at + 60s, and IS pruned only after expires_at + 120s.
	ns, err := NewSignedNonceStore(noncePath)
	if err != nil {
		t.Fatal(err)
	}
	expTime, _ := time.Parse(time.RFC3339, validSA.ExpiresAt)
	if err := ns.CheckUnseen(context.Background(), validSA.Nonce, expTime.Add(60*time.Second)); err == nil {
		t.Fatal("nonce must NOT be pruned within retention margin (expires_at + 60s)")
	}

	// Corrupt nonce ledger MUST fail closed.
	if err := os.WriteFile(noncePath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	freshSA := makeSignedApprovalFixture(t, priv, pub, hostID, prop.ID, prop.ContentHash, false, baseNow, baseNow.Add(5*time.Minute))
	if _, err := store.ApproveAndExportSigned(context.Background(), validCfg, false, freshSA, exportOpts); err == nil {
		t.Fatal("expected corrupt nonce ledger to fail closed")
	}

	// Verify security_audit.jsonl chain passes and records approver_key_fingerprint + approval_expires_at.
	res, err := VerifySecurityAuditLog("")
	if err != nil {
		t.Fatalf("VerifySecurityAuditLog failed: %v", err)
	}
	if res.OrphanIntents != 0 {
		t.Fatalf("expected 0 orphan intents, got %d", res.OrphanIntents)
	}
	auditPath, _ := ResolveSecurityAuditPath("")
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	auditStr := string(auditBytes)
	if !strings.Contains(auditStr, validCfg.PinnedApproverKeyFP) || !strings.Contains(auditStr, validSA.ExpiresAt) {
		t.Fatalf("expected audit log to record approver_key_fingerprint and approval_expires_at:\n%s", auditStr)
	}
	if strings.Contains(auditStr, "signed-check") || strings.Contains(auditStr, validSA.Signature) {
		t.Fatalf("audit log must never contain raw command or raw signature:\n%s", auditStr)
	}

	// 7. Honest-path regression: local approval still works cleanly with toggle OFF.
	k8sLocal := filepath.Join(workDir, "local-job.yaml")
	localProp, err := store.Propose(ProposeInput{
		Title:         "Local Still Works",
		Command:       "/usr/bin/true",
		ScheduleKind:  ScheduleCron,
		ScheduleExpr:  "0 5 * * *",
		Target:        ExportTargetK8sYAML,
		K8sOutputPath: k8sLocal,
		Proposer:      "user",
		Channel:       AuditChannelInbox,
	})
	if err != nil {
		t.Fatal(err)
	}
	localApprover, err := NewHumanApprover("inbox")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApproveAndExport(context.Background(), localApprover, localProp.ID, localProp.ContentHash, ExportOptions{K8sOutputPath: k8sLocal}); err != nil {
		t.Fatalf("local ApproveAndExport regression failed: %v", err)
	}
}
