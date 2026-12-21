//go:build unix

package sshinit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func fallbackHostTrustAuditDir() (string, error) {
	tmpDir := strings.TrimSpace(os.TempDir())
	if tmpDir == "" {
		return "", errors.New("no temp directory available for host trust audit")
	}
	return filepath.Join(tmpDir, fmt.Sprintf("crolendar-audit-%d", os.Geteuid())), nil
}

func checkHostTrustAuditFileOwnershipAndMode(mode, uid, euid uint32, label string) error {
	if mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("refusing symlink or non-regular %s", label)
	}
	if uid != euid {
		return fmt.Errorf("refusing %s not owned by current user", label)
	}
	if mode&0o077 != 0 {
		return fmt.Errorf("refusing group- or world-accessible %s (expected 0600, got %04o)", label, mode&0o777)
	}
	return nil
}

func openPrivateAuditDir(dir string) (int, error) {
	dirFD, err := openPrivateSSHDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return -1, fmt.Errorf("cannot create host trust audit directory: %w", mkErr)
		}
		dirFD, err = openPrivateSSHDir(dir)
	}
	if err != nil {
		return -1, fmt.Errorf("cannot open private host trust audit directory: %w", err)
	}
	return dirFD, nil
}

func acquireHostTrustAuditLock(auditPath string, euid uint32) (func(), error) {
	lockDirFD, err := openKnownHostsLockDir(euid)
	if err != nil {
		return nil, err
	}
	defer unix.Close(lockDirFD)

	canonical := filepath.Clean(auditPath)
	if abs, err := filepath.Abs(canonical); err == nil {
		canonical = abs
	}
	sum := sha256.Sum256([]byte(canonical))
	lockName := "host_trust_audit." + hex.EncodeToString(sum[:8]) + ".lock"

	lockFD, err := unix.Openat(lockDirFD, lockName, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, errors.New("refusing symlinked host trust audit lock file")
		}
		return nil, fmt.Errorf("cannot open host trust audit lock file: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(lockFD, &st); err != nil {
		_ = unix.Close(lockFD)
		return nil, fmt.Errorf("cannot stat host trust audit lock file: %w", err)
	}
	if err := checkLockFileOwnershipAndMode(uint32(st.Mode), st.Uid, euid, "host trust audit"); err != nil {
		_ = unix.Close(lockFD)
		return nil, err
	}
	deadline := time.Now().Add(knownHostsLockWait)
	for {
		err := unix.Flock(lockFD, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
			_ = unix.Close(lockFD)
			return nil, fmt.Errorf("cannot lock host trust audit file: %w", err)
		}
		if time.Now().After(deadline) {
			_ = unix.Close(lockFD)
			return nil, errors.New("timed out waiting for host trust audit lock")
		}
		time.Sleep(15 * time.Millisecond)
	}
	return func() {
		_ = unix.Flock(lockFD, unix.LOCK_UN)
		_ = unix.Close(lockFD)
	}, nil
}

// verifyHostTrustAuditTarget validates the audit directory and any existing
// audit file + .1 backup (O_NOFOLLOW, user-owned, strict 0600) before
// known_hosts is mutated so a symlinked or tampered audit target fails closed.
func verifyHostTrustAuditTarget(path string) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	dirFD, err := openPrivateAuditDir(dir)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	euid := uint32(os.Geteuid())
	for _, item := range []struct {
		name  string
		label string
	}{
		{name: base, label: "host trust audit file"},
		{name: base + ".1", label: "host trust audit backup"},
	} {
		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, item.name, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
			if err := checkHostTrustAuditFileOwnershipAndMode(uint32(st.Mode), st.Uid, euid, item.label); err != nil {
				return err
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("cannot inspect %s: %w", item.label, err)
		}
	}
	return nil
}

// appendHostTrustAuditLine appends one JSONL trust record atomically under
// O_NOFOLLOW, strict 0600 permissions, ownership/mode checks, and a 1 MiB
// rotation cap with an explicit rotation tombstone record.
func appendHostTrustAuditLine(path string, line []byte) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	dirFD, err := openPrivateAuditDir(dir)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	euid := uint32(os.Geteuid())
	unlock, err := acquireHostTrustAuditLock(path, euid)
	if err != nil {
		return err
	}
	defer unlock()

	// Always verify .1 backup (if present) before mutating anything so a planted
	// symlink or permissive .1 file fails closed immediately.
	backupName := base + ".1"
	var backupSt unix.Stat_t
	if bErr := unix.Fstatat(dirFD, backupName, &backupSt, unix.AT_SYMLINK_NOFOLLOW); bErr == nil {
		if err := checkHostTrustAuditFileOwnershipAndMode(uint32(backupSt.Mode), backupSt.Uid, euid, "host trust audit backup"); err != nil {
			return err
		}
	} else if !errors.Is(bErr, unix.ENOENT) {
		return fmt.Errorf("cannot inspect host trust audit backup: %w", bErr)
	}

	// Rotate to .1 when appending would exceed maxHostTrustAuditBytes (1 MiB) and
	// prepend an explicit audit_log_rotated tombstone to the new file.
	var tombstoneLine []byte
	var existingSt unix.Stat_t
	if err := unix.Fstatat(dirFD, base, &existingSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if err := checkHostTrustAuditFileOwnershipAndMode(uint32(existingSt.Mode), existingSt.Uid, euid, "host trust audit file"); err != nil {
			return err
		}
		if existingSt.Size+int64(len(line)) > maxHostTrustAuditBytes {
			tombstoneLine, err = buildHostTrustRotationTombstone(backupName, existingSt.Size, time.Now())
			if err != nil {
				return err
			}
			if err := unix.Renameat(dirFD, base, dirFD, backupName); err != nil {
				return fmt.Errorf("cannot rotate host trust audit file: %w", err)
			}
			_ = unix.Fsync(dirFD)
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("cannot inspect host trust audit file: %w", err)
	}

	fd, err := unix.Openat(dirFD, base, unix.O_WRONLY|unix.O_CREAT|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return errors.New("refusing symlinked host trust audit file")
		}
		return fmt.Errorf("cannot open host trust audit file: %w", err)
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = unix.Close(fd)
		return errors.New("cannot wrap host trust audit descriptor")
	}
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("cannot stat host trust audit file: %w", err)
	}
	if err := checkHostTrustAuditFileOwnershipAndMode(uint32(st.Mode), st.Uid, euid, "host trust audit file"); err != nil {
		return err
	}
	if len(tombstoneLine) > 0 {
		if _, err := f.Write(tombstoneLine); err != nil {
			return fmt.Errorf("cannot write host trust rotation tombstone: %w", err)
		}
	}
	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("cannot write host trust audit entry: %w", err)
	}
	if err := unix.Fsync(fd); err != nil {
		return fmt.Errorf("cannot sync host trust audit file: %w", err)
	}
	_ = unix.Fsync(dirFD)
	return nil
}
