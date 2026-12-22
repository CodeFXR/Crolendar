//go:build unix

package core

import (
	"context"
	"os"
	"path/filepath"
	"strings"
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

func TestAuditFix_M2_BranchA_HeldFlockRefusesApproveFailClosed(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	workDir := t.TempDir()
	k8sOut := filepath.Join(workDir, "job.yaml")
	store, err := NewProposalStore(filepath.Join(workDir, "proposals.json"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := store.Propose(ProposeInput{
		Title: "M2 Flock Timeout", Command: "/usr/bin/true", ScheduleKind: ScheduleCron, ScheduleExpr: "0 4 * * *", Target: ExportTargetK8sYAML, K8sOutputPath: k8sOut, Proposer: "user", Channel: AuditChannelCLI,
	})
	if err != nil {
		t.Fatal(err)
	}
	auditPath, err := ResolveSecurityAuditPath("")
	if err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(filepath.Dir(auditPath), "."+filepath.Base(auditPath)+".lock")
	lockFD, err := unix.Open(lockPath, unix.O_RDWR|unix.O_CREAT, 0o600)
	if err != nil {
		t.Fatalf("open lock file: %v", err)
	}
	defer unix.Close(lockFD)
	if err := unix.Flock(lockFD, unix.LOCK_EX); err != nil {
		t.Fatalf("flock failed: %v", err)
	}
	defer unix.Flock(lockFD, unix.LOCK_UN)

	approver, _ := NewHumanApprover("cli")
	_, err = store.ApproveAndExport(context.Background(), approver, p.ID, p.ContentHash, ExportOptions{})
	if err == nil || !strings.Contains(err.Error(), "timed out waiting for security audit lock") {
		t.Fatalf("M-2: expected fail-closed refusal on held audit flock, got: %v", err)
	}
	if _, statErr := os.Stat(k8sOut); !os.IsNotExist(statErr) {
		t.Fatal("M-2: k8s artifact must not be exported when audit lock times out")
	}
	got, getErr := store.Get(p.ID)
	if getErr != nil || got.State != ProposalPending {
		t.Fatalf("M-2: proposal must remain pending after flock refusal, got state=%q err=%v", got.State, getErr)
	}
}
