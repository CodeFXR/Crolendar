//go:build unix

package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const proposalsLockTimeout = 5 * time.Second

// acquireProposalsFileLock takes an exclusive advisory flock on a sibling lock
// file in the validated private config directory via dirFD + O_NOFOLLOW with
// bounded retry so concurrent processes serialize safely without symlink/TOCTOU
// traversal or unbounded hangs (EB-15, G-03, L2).
func acquireProposalsFileLock(proposalsPath string) (func(), error) {
	dir := filepath.Dir(proposalsPath)
	dirFD, _, err := openPrivateConfigDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return nil, fmt.Errorf("create proposals directory: %w", mkErr)
		}
		dirFD, _, err = openPrivateConfigDir(dir)
	}
	if err != nil {
		return nil, fmt.Errorf("open proposals directory: %w", err)
	}
	defer unix.Close(dirFD)

	lockBase := "." + filepath.Base(proposalsPath) + ".lock"
	fd, err := unix.Openat(dirFD, lockBase, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, errors.New("refusing symlinked proposals lock file")
		}
		return nil, fmt.Errorf("open proposals lock: %w", err)
	}

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("stat proposals lock: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, errors.New("refusing non-regular proposals lock file")
	}
	if uint32(st.Mode)&0o020 != 0 {
		_ = unix.Close(fd)
		return nil, errors.New("refusing group-writable proposals lock file")
	}
	if _, modeErr := checkPrivateFileOwnershipAndMode(
		uint32(st.Mode), st.Uid, st.Gid, uint32(os.Geteuid()), uint32(os.Getegid()), processSupplementaryGroups(), "locking",
	); modeErr != nil {
		_ = unix.Close(fd)
		return nil, modeErr
	}

	deadline := time.Now().Add(proposalsLockTimeout)
	for {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("lock proposals store: %w", err)
		}
		if time.Now().After(deadline) {
			_ = unix.Close(fd)
			return nil, errors.New("timed out waiting for proposals store lock")
		}
		time.Sleep(15 * time.Millisecond)
	}

	return func() {
		_ = unix.Flock(fd, unix.LOCK_UN)
		_ = unix.Close(fd)
	}, nil
}
