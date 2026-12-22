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

// openAuditFileReadOnlyNonBlock opens path without blocking on FIFOs and
// rejects symlinks and non-regular files before any read (M-4).
func openAuditFileReadOnlyNonBlock(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, errors.New("refusing symlinked security audit file")
		}
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, errors.New("refusing non-regular security audit file")
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = unix.Close(fd)
		return nil, errors.New("wrap security audit descriptor")
	}
	return f, nil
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
	fd, err := unix.Openat(dirFD, lockName, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o600)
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

func readSecurityAuditTail(dirFD int, base string, euid uint32, label string) (tail []byte, size int64, exists bool, err error) {
	fd, err := unix.Openat(dirFD, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, 0, false, nil
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, 0, false, fmt.Errorf("refusing symlinked %s", label)
		}
		return nil, 0, false, fmt.Errorf("open %s: %w", label, err)
	}
	f := os.NewFile(uintptr(fd), base)
	if f == nil {
		_ = unix.Close(fd)
		return nil, 0, false, fmt.Errorf("wrap %s descriptor", label)
	}
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, 0, false, fmt.Errorf("stat %s: %w", label, err)
	}
	if err := checkSecurityAuditFileModeAndOwner(uint32(st.Mode), st.Uid, euid, label); err != nil {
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
		return nil, 0, false, fmt.Errorf("seek %s tail: %w", label, err)
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxSecurityAuditTailBytes))
	if err != nil {
		return nil, 0, false, fmt.Errorf("read %s tail: %w", label, err)
	}
	return buf, st.Size, true, nil
}

func truncateSecurityAuditFile(dirFD int, base string, euid uint32, newSize int64) error {
	fd, err := unix.Openat(dirFD, base, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open security audit file for torn-tail truncation: %w", err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("stat security audit file for truncation: %w", err)
	}
	if err := checkSecurityAuditFileModeAndOwner(uint32(st.Mode), st.Uid, euid, "security audit file"); err != nil {
		return err
	}
	if err := unix.Ftruncate(fd, newSize); err != nil {
		return fmt.Errorf("truncate torn security audit tail: %w", err)
	}
	return unix.Fsync(fd)
}

func (l *SecurityAuditLogger) appendChained(path string, rec SecurityAuditRecord, maxBytes int64) (SecurityAuditRecord, error) {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	dirFD, err := openSecurityAuditDir(dir)
	if err != nil {
		return SecurityAuditRecord{}, err
	}
	defer unix.Close(dirFD)

	euid := uint32(os.Geteuid())
	unlock, err := acquireSecurityAuditLock(dirFD, base, euid)
	if err != nil {
		return SecurityAuditRecord{}, err
	}
	defer unlock()

	// Verify .1 backup (if present) before mutating anything so a planted
	// symlink, FIFO, or permissive backup fails closed (M-4).
	backupName := base + ".1"
	var backupSt unix.Stat_t
	backupExists := false
	if bErr := unix.Fstatat(dirFD, backupName, &backupSt, unix.AT_SYMLINK_NOFOLLOW); bErr == nil {
		if err := checkSecurityAuditFileModeAndOwner(uint32(backupSt.Mode), backupSt.Uid, euid, "security audit backup"); err != nil {
			return SecurityAuditRecord{}, err
		}
		backupExists = true
	} else if !errors.Is(bErr, unix.ENOENT) {
		return SecurityAuditRecord{}, fmt.Errorf("inspect security audit backup: %w", bErr)
	}

	tail, existingSize, exists, err := readSecurityAuditTail(dirFD, base, euid, "security audit file")
	if err != nil {
		return SecurityAuditRecord{}, err
	}
	state, err := inspectSecurityAuditTail(tail, existingSize)
	if err != nil {
		return SecurityAuditRecord{}, err
	}

	now := time.Now().UTC()
	if l.nowFn != nil {
		now = l.nowFn().UTC()
	}

	var prefixBytes []byte
	lastSeq := state.lastSeq
	lastHash := state.lastHash
	recoveredTorn := false

	// M-3: Fail closed before mutating files if sequence space is near exhaustion.
	if state.lastSeq+3 >= maxSecurityAuditSeq {
		return SecurityAuditRecord{}, fmt.Errorf("security audit sequence %d reached upper bound; archive and rotate manually", state.lastSeq)
	}

	// M-3: If final line was a torn partial write, truncate back to the last
	// intact newline under lock and prepare an explicit audit.tail_recovered record.
	if state.torn {
		if err := truncateSecurityAuditFile(dirFD, base, euid, state.truncateToSize); err != nil {
			return SecurityAuditRecord{}, err
		}
		existingSize = state.truncateToSize
		state.needsLeadingNewline = false
		recoveredTorn = true
	} else if exists && existingSize > 0 && !state.hasRecords {
		// Whitespace-only active file: normalize to empty so .1 continuation
		// resumes cleanly instead of forking back to seq=1/genesis.
		if err := truncateSecurityAuditFile(dirFD, base, euid, 0); err != nil {
			return SecurityAuditRecord{}, err
		}
		existingSize = 0
		state.needsLeadingNewline = false
	}

	// M-3: If active file is missing or has no intact records (e.g. crash right
	// after Renameat during rotation, whitespace-only file, or torn first line
	// truncated to 0) and .1 exists, resume chain from .1 with an explicit
	// audit.log_rotated tombstone so the chain never forks back to seq=1/genesis.
	if (!exists || !state.hasRecords) && backupExists && backupSt.Size > 0 {
		bTail, bSize, _, bErr := readSecurityAuditTail(dirFD, backupName, euid, "security audit backup")
		if bErr != nil {
			return SecurityAuditRecord{}, bErr
		}
		bState, bErr := inspectSecurityAuditTail(bTail, bSize)
		if bErr != nil {
			return SecurityAuditRecord{}, fmt.Errorf("security audit backup tail is corrupt: %w", bErr)
		}
		if bState.torn {
			return SecurityAuditRecord{}, errors.New("security audit backup tail is corrupt (incomplete trailing line)")
		}
		if bState.lastSeq+3 >= maxSecurityAuditSeq {
			return SecurityAuditRecord{}, fmt.Errorf("security audit backup sequence %d reached upper bound; archive and rotate manually", bState.lastSeq)
		}
		if bState.hasRecords {
			tombRec, tombLine, tErr := buildSecurityAuditRotationTombstone(backupName, bSize, bState.lastSeq+1, bState.lastHash, now, rec.OSUser)
			if tErr != nil {
				return SecurityAuditRecord{}, tErr
			}
			prefixBytes = append(prefixBytes, tombLine...)
			lastSeq = tombRec.Seq
			lastHash = tombRec.EntryHash
		}
	}

	if recoveredTorn {
		recovRec, recovLine, rErr := buildSecurityAuditTailRecovery(lastSeq+1, lastHash, now, rec.OSUser)
		if rErr != nil {
			return SecurityAuditRecord{}, rErr
		}
		prefixBytes = append(prefixBytes, recovLine...)
		lastSeq = recovRec.Seq
		lastHash = recovRec.EntryHash
	}

	nextSeq := lastSeq + 1
	finalRec, candidateLine, err := finalizeSecurityAuditLine(rec, nextSeq, lastHash)
	if err != nil {
		return SecurityAuditRecord{}, err
	}

	var toWrite []byte
	if exists && existingSize > 0 && existingSize+int64(len(prefixBytes))+int64(len(candidateLine)) > maxBytes {
		// Need rotation: compute tombstone + final record after any recovery prefix.
		// If prefixBytes (tail recovery) existed, flush it to the old file before renaming
		// or carry the recovery record cleanly into the rotated file after the tombstone.
		tombSeq := state.lastSeq + 1
		tombPrev := state.lastHash
		tombRec, tombLine, tErr := buildSecurityAuditRotationTombstone(backupName, existingSize, tombSeq, tombPrev, now, rec.OSUser)
		if tErr != nil {
			return SecurityAuditRecord{}, tErr
		}
		curSeq := tombRec.Seq
		curHash := tombRec.EntryHash
		toWrite = append(toWrite, tombLine...)
		if recoveredTorn {
			recovRec, recovLine, rErr := buildSecurityAuditTailRecovery(curSeq+1, curHash, now, rec.OSUser)
			if rErr != nil {
				return SecurityAuditRecord{}, rErr
			}
			toWrite = append(toWrite, recovLine...)
			curSeq = recovRec.Seq
			curHash = recovRec.EntryHash
		}
		finalRec, candidateLine, err = finalizeSecurityAuditLine(rec, curSeq+1, curHash)
		if err != nil {
			return SecurityAuditRecord{}, err
		}
		toWrite = append(toWrite, candidateLine...)
		if err := unix.Renameat(dirFD, base, dirFD, backupName); err != nil {
			return SecurityAuditRecord{}, fmt.Errorf("rotate security audit file: %w", err)
		}
		_ = unix.Fsync(dirFD)
	} else {
		if state.needsLeadingNewline {
			toWrite = append(toWrite, '\n')
		}
		toWrite = append(toWrite, prefixBytes...)
		toWrite = append(toWrite, candidateLine...)
	}

	fd, err := unix.Openat(dirFD, base, unix.O_WRONLY|unix.O_CREAT|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return SecurityAuditRecord{}, errors.New("refusing symlinked security audit file")
		}
		return SecurityAuditRecord{}, fmt.Errorf("open security audit file for append: %w", err)
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = unix.Close(fd)
		return SecurityAuditRecord{}, errors.New("wrap security audit descriptor")
	}
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return SecurityAuditRecord{}, fmt.Errorf("stat security audit file: %w", err)
	}
	if err := checkSecurityAuditFileModeAndOwner(uint32(st.Mode), st.Uid, euid, "security audit file"); err != nil {
		return SecurityAuditRecord{}, err
	}
	if _, err := f.Write(toWrite); err != nil {
		return SecurityAuditRecord{}, fmt.Errorf("write security audit entry: %w", err)
	}
	if err := unix.Fsync(fd); err != nil {
		return SecurityAuditRecord{}, fmt.Errorf("sync security audit file: %w", err)
	}
	_ = unix.Fsync(dirFD)
	return finalRec, nil
}
