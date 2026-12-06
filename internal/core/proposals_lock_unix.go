//go:build unix

package core

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// acquireProposalsFileLock takes an exclusive advisory flock on a sibling lock
// file in the private config directory so concurrent processes (e.g. MCP + TUI
// or two CLI invocations) serialize proposal state transitions safely (EB-15).
func acquireProposalsFileLock(proposalsPath string) (func(), error) {
	dir := filepath.Dir(proposalsPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create proposals directory: %w", err)
	}
	lockPath := filepath.Join(dir, "."+filepath.Base(proposalsPath)+".lock")
	fd, err := unix.Open(lockPath, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open proposals lock: %w", err)
	}
	if err := unix.Flock(fd, unix.LOCK_EX); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("lock proposals store: %w", err)
	}
	return func() {
		_ = unix.Flock(fd, unix.LOCK_UN)
		_ = unix.Close(fd)
	}, nil
}
