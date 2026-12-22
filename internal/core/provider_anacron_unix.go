//go:build unix

package core

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

// openRegularFileNoFollowReadOnly opens path strictly read-only without blocking on
// FIFOs/devices (O_NONBLOCK) and refusing symlinks (O_NOFOLLOW) and non-regular files.
func openRegularFileNoFollowReadOnly(path, label string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("refusing symlinked %s", label)
		}
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("stat %s: %w", label, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("refusing non-regular %s", label)
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("wrap %s descriptor", label)
	}
	return f, nil
}

// openDirNoFollowReadOnly opens a directory strictly read-only with
// O_NOFOLLOW|O_DIRECTORY|O_NONBLOCK|O_CLOEXEC, refusing symlinks and non-directories.
func openDirNoFollowReadOnly(path, label string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("refusing symlinked %s", label)
		}
		if errors.Is(err, unix.ENOTDIR) {
			// On Linux, open(2) with O_NOFOLLOW|O_DIRECTORY on a symlink returns ENOTDIR
			// (macOS/BSD return ELOOP). Distinguish symlinks explicitly for clear diagnostics.
			if info, lErr := os.Lstat(path); lErr == nil && info.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("refusing symlinked %s", label)
			}
			return nil, fmt.Errorf("refusing non-directory %s", label)
		}
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("stat %s: %w", label, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("refusing non-directory %s", label)
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("wrap %s descriptor", label)
	}
	return f, nil
}

// openRegularFileAtNoFollowReadOnly opens a single direct child filename inside
// an already-opened directory FD using Openat with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC
// and S_IFREG verification, eliminating parent-directory swap TOCTOU.
func openRegularFileAtNoFollowReadOnly(dir *os.File, name, label string) (*os.File, error) {
	if dir == nil || name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return nil, fmt.Errorf("invalid %s filename", label)
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	runtime.KeepAlive(dir)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("refusing symlinked %s", label)
		}
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("stat %s: %w", label, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("refusing non-regular %s", label)
	}
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("wrap %s descriptor", label)
	}
	return f, nil
}
