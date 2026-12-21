//go:build unix

package core

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const securityAuditLockTimeout = 500 * time.Millisecond

func checkSecurityAuditFileModeAndOwner(mode, uid, euid uint32, label string) error {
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

func openSecurityAuditDir(dir string) (int, error) {
	dirFD, _, err := openPrivateConfigDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return -1, fmt.Errorf("create security audit directory: %w", mkErr)
		}
		dirFD, _, err = openPrivateConfigDir(dir)
	}
	if err != nil {
		return -1, fmt.Errorf("open security audit directory: %w", err)
	}
	return dirFD, nil
}

func acquireSecurityAuditLock(dirFD int, base string, euid uint32) (func(), error) {
	lockName := "." + base + ".lock"
	fd, err := unix.Openat(dirFD, lockName, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, errors.New("refusing symlinked security audit lock file")
		}
		return nil, fmt.Errorf("open security audit lock: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("stat security audit lock: %w", err)
	}
	if err := checkSecurityAuditFileModeAndOwner(uint32(st.Mode), st.Uid, euid, "security audit lock file"); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}

	deadline := time.Now().Add(securityAuditLockTimeout)
	for {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("lock security audit log: %w", err)
		}
		if time.Now().After(deadline) {
			_ = unix.Close(fd)
			return nil, errors.New("timed out waiting for security audit lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return func() {
		_ = unix.Flock(fd, unix.LOCK_UN)
		_ = unix.Close(fd)
	}, nil
}

func readSecurityAuditTail(dirFD int, base string, euid uint32) (tail []byte, size int64, exists bool, err error) {
	fd, err := unix.Openat(dirFD, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, 0, false, nil
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, 0, false, errors.New("refusing symlinked security audit file")
		}
		return nil, 0, false, fmt.Errorf("open security audit file: %w", err)
	}
	f := os.NewFile(uintptr(fd), base)
	if f == nil {
		_ = unix.Close(fd)
		return nil, 0, false, errors.New("wrap security audit descriptor")
	}
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, 0, false, fmt.Errorf("stat security audit file: %w", err)
	}
	if err := checkSecurityAuditFileModeAndOwner(uint32(st.Mode), st.Uid, euid, "security audit file"); err != nil {
		return nil, 0, false, err
	}
	if st.Size == 0 {
		return nil, 0, true, nil
	}
	start := int64(0)
	if st.Size > maxSecurityAuditTailBytes {
		start = st.Size - maxSecurityAuditTailBytes
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil, 0, false, fmt.Errorf("seek security audit tail: %w", err)
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxSecurityAuditTailBytes))
	if err != nil {
		return nil, 0, false, fmt.Errorf("read security audit tail: %w", err)
	}
	return buf, st.Size, true, nil
}

func (l *SecurityAuditLogger) appendChained(path string, rec SecurityAuditRecord, maxBytes int64) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	dirFD, err := openSecurityAuditDir(dir)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	euid := uint32(os.Geteuid())
	unlock, err := acquireSecurityAuditLock(dirFD, base, euid)
	if err != nil {
		return err
	}
	defer unlock()

	// Verify .1 backup (if present) before mutating anything so a planted
	// symlink or permissive backup fails closed.
	backupName := base + ".1"
	var backupSt unix.Stat_t
	if bErr := unix.Fstatat(dirFD, backupName, &backupSt, unix.AT_SYMLINK_NOFOLLOW); bErr == nil {
		if err := checkSecurityAuditFileModeAndOwner(uint32(backupSt.Mode), backupSt.Uid, euid, "security audit backup"); err != nil {
			return err
		}
	} else if !errors.Is(bErr, unix.ENOENT) {
		return fmt.Errorf("inspect security audit backup: %w", bErr)
	}

	tail, existingSize, exists, err := readSecurityAuditTail(dirFD, base, euid)
	if err != nil {
		return err
	}
	lastSeq, lastHash, _, err := parseLastChainState(tail)
	if err != nil {
		return err
	}

	nextSeq := lastSeq + 1
	_, candidateLine, err := finalizeSecurityAuditLine(rec, nextSeq, lastHash)
	if err != nil {
		return err
	}

	var toWrite []byte
	if exists && existingSize+int64(len(candidateLine)) > maxBytes {
		now := time.Now().UTC()
		if l.nowFn != nil {
			now = l.nowFn().UTC()
		}
		tombRec, tombLine, err := buildSecurityAuditRotationTombstone(backupName, existingSize, nextSeq, lastHash, now, rec.OSUser)
		if err != nil {
			return err
		}
		_, chainedLine, err := finalizeSecurityAuditLine(rec, nextSeq+1, tombRec.EntryHash)
		if err != nil {
			return err
		}
		if err := unix.Renameat(dirFD, base, dirFD, backupName); err != nil {
			return fmt.Errorf("rotate security audit file: %w", err)
		}
		_ = unix.Fsync(dirFD)
		toWrite = append(tombLine, chainedLine...)
	} else {
		toWrite = candidateLine
	}

	fd, err := unix.Openat(dirFD, base, unix.O_WRONLY|unix.O_CREAT|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return errors.New("refusing symlinked security audit file")
		}
		return fmt.Errorf("open security audit file for append: %w", err)
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = unix.Close(fd)
		return errors.New("wrap security audit descriptor")
	}
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("stat security audit file: %w", err)
	}
	if err := checkSecurityAuditFileModeAndOwner(uint32(st.Mode), st.Uid, euid, "security audit file"); err != nil {
		return err
	}
	if _, err := f.Write(toWrite); err != nil {
		return fmt.Errorf("write security audit entry: %w", err)
	}
	if err := unix.Fsync(fd); err != nil {
		return fmt.Errorf("sync security audit file: %w", err)
	}
	_ = unix.Fsync(dirFD)
	return nil
}
