//go:build unix

package sshinit

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const maxKnownHostsBytes = 4 * 1024 * 1024 // 4 MiB safety cap

func checkSSHDirOwnershipAndMode(mode, uid, euid uint32) error {
	if mode&unix.S_IFMT != unix.S_IFDIR {
		return errors.New("ssh directory path is not a directory")
	}
	if uid != euid {
		return errors.New("refusing ssh directory not owned by current user")
	}
	if mode&0o002 != 0 {
		return errors.New("refusing world-writable ssh directory")
	}
	return nil
}

func checkKnownHostsOwnershipAndMode(mode, uid, euid uint32) error {
	if mode&unix.S_IFMT != unix.S_IFREG {
		return errors.New("refusing symlink or non-regular known_hosts file")
	}
	if uid != euid {
		return errors.New("refusing known_hosts file not owned by current user")
	}
	if mode&0o002 != 0 {
		return errors.New("refusing world-writable known_hosts file")
	}
	return nil
}

func openPrivateSSHDir(dir string) (int, error) {
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return -1, os.ErrNotExist
		}
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return -1, errors.New("refusing symlinked or non-directory ssh parent")
		}
		return -1, fmt.Errorf("cannot open ssh directory: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(dirFD, &st); err != nil {
		_ = unix.Close(dirFD)
		return -1, fmt.Errorf("cannot stat ssh directory: %w", err)
	}
	if err := checkSSHDirOwnershipAndMode(uint32(st.Mode), st.Uid, uint32(os.Geteuid())); err != nil {
		_ = unix.Close(dirFD)
		return -1, err
	}
	return dirFD, nil
}

// appendKnownHostsAtomic appends validated host-key lines to path with symlink refusal
// (O_NOFOLLOW / dirfd), ownership/mode validation, and atomic rename (0600 on create,
// preserving existing non-world-writable mode up to 0644).
func appendKnownHostsAtomic(path string, lines []string) error {
	if len(lines) == 0 {
		return errors.New("no host key lines to append")
	}
	dir := filepath.Dir(path)
	base := filepath.Base(path)

	dirFD, err := openPrivateSSHDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return fmt.Errorf("cannot create ssh directory: %w", mkErr)
		}
		dirFD, err = openPrivateSSHDir(dir)
	}
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	euid := uint32(os.Geteuid())
	targetMode := uint32(0o600)
	var existing []byte

	inFD, err := unix.Openat(dirFD, base, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err == nil {
		var st unix.Stat_t
		if stErr := unix.Fstat(inFD, &st); stErr != nil {
			_ = unix.Close(inFD)
			return fmt.Errorf("cannot stat known_hosts: %w", stErr)
		}
		if modeErr := checkKnownHostsOwnershipAndMode(uint32(st.Mode), st.Uid, euid); modeErr != nil {
			_ = unix.Close(inFD)
			return modeErr
		}
		if st.Size > maxKnownHostsBytes {
			_ = unix.Close(inFD)
			return fmt.Errorf("known_hosts exceeds %d byte limit", maxKnownHostsBytes)
		}
		if perm := uint32(st.Mode) & 0o644; perm != 0 {
			targetMode = perm &^ 0o022
			if targetMode&0o600 != 0o600 {
				targetMode = 0o600
			}
		}
		f := os.NewFile(uintptr(inFD), path)
		if f == nil {
			_ = unix.Close(inFD)
			return errors.New("cannot wrap known_hosts file descriptor")
		}
		data, readErr := io.ReadAll(io.LimitReader(f, maxKnownHostsBytes+1))
		_ = f.Close()
		if readErr != nil {
			return fmt.Errorf("cannot read known_hosts: %w", readErr)
		}
		if len(data) > maxKnownHostsBytes {
			return fmt.Errorf("known_hosts exceeds %d byte limit", maxKnownHostsBytes)
		}
		existing = data
	} else if !errors.Is(err, unix.ENOENT) {
		if errors.Is(err, unix.ELOOP) {
			return errors.New("refusing symlinked known_hosts file")
		}
		return fmt.Errorf("cannot open known_hosts: %w", err)
	}

	var buf bytes.Buffer
	buf.Write(existing)
	if len(existing) > 0 && existing[len(existing)-1] != '\n' {
		buf.WriteByte('\n')
	}
	for _, line := range lines {
		buf.WriteString(line)
		buf.WriteByte('\n')
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("cannot generate temp filename: %w", err)
	}
	tmpName := fmt.Sprintf(".%s.tmp.%s", base, hex.EncodeToString(rnd[:]))

	tmpFD, err := unix.Openat(dirFD, tmpName, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, targetMode)
	if err != nil {
		return fmt.Errorf("cannot create temp known_hosts file: %w", err)
	}
	tmpFile := os.NewFile(uintptr(tmpFD), filepath.Join(dir, tmpName))
	if tmpFile == nil {
		_ = unix.Close(tmpFD)
		_ = unix.Unlinkat(dirFD, tmpName, 0)
		return errors.New("cannot wrap temp known_hosts descriptor")
	}

	renamed := false
	defer func() {
		if !renamed {
			_ = unix.Unlinkat(dirFD, tmpName, 0)
		}
	}()

	if err := unix.Fchmod(tmpFD, targetMode); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("cannot set known_hosts permissions: %w", err)
	}
	if _, err := tmpFile.Write(buf.Bytes()); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("cannot write temp known_hosts: %w", err)
	}
	if err := unix.Fsync(tmpFD); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("cannot sync temp known_hosts: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("cannot close temp known_hosts: %w", err)
	}

	// Re-check target right before atomic rename.
	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, base, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if modeErr := checkKnownHostsOwnershipAndMode(uint32(st.Mode), st.Uid, euid); modeErr != nil {
			return modeErr
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("cannot inspect known_hosts before replace: %w", err)
	}

	if err := unix.Renameat(dirFD, tmpName, dirFD, base); err != nil {
		return fmt.Errorf("cannot atomically replace known_hosts: %w", err)
	}
	renamed = true
	_ = unix.Fsync(dirFD)
	return nil
}
