//go:build unix

package core

import (
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAuditFix_M4_FIFOHangPrevention(t *testing.T) {
	tmp := t.TempDir()
	fifoPath := filepath.Join(tmp, "security_audit.jsonl")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo failed: %v", err)
	}

	done := make(chan error, 2)
	go func() {
		l := NewSecurityAuditLogger(fifoPath)
		done <- l.Emit(SecurityAuditInput{
			Event:   AuditEventProposalCreated,
			Outcome: AuditOutcomeSuccess,
			Channel: AuditChannelCLI,
		})
		_, vErr := VerifySecurityAuditLog(fifoPath)
		done <- vErr
	}()

	for i, label := range []string{"Emit", "VerifySecurityAuditLog"} {
		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("M-4: %s on FIFO must fail closed, got nil", label)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("M-4: %s hung on FIFO at step %d", label, i)
		}
	}

	// Also verify a FIFO planted at the .1 backup path fails promptly without hanging.
	activePath := filepath.Join(tmp, "active_audit.jsonl")
	if err := unix.Mkfifo(activePath+".1", 0o600); err != nil {
		t.Fatalf("mkfifo .1 failed: %v", err)
	}
	doneBackup := make(chan error, 2)
	go func() {
		l := NewSecurityAuditLogger(activePath)
		doneBackup <- l.Emit(SecurityAuditInput{
			Event:   AuditEventProposalCreated,
			Outcome: AuditOutcomeSuccess,
			Channel: AuditChannelCLI,
		})
		_, vErr := VerifySecurityAuditLog(activePath)
		doneBackup <- vErr
	}()
	for _, label := range []string{"Emit(.1 FIFO)", "VerifySecurityAuditLog(.1 FIFO)"} {
		select {
		case err := <-doneBackup:
			if err == nil {
				t.Fatalf("M-4: %s must fail closed, got nil", label)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("M-4: %s hung on .1 FIFO", label)
		}
	}
}
