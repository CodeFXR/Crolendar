//go:build !windows

package signing

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

func checkSigningDirSafe(dir string) error {
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return errors.New("signing directory is a symlink or not a directory")
	}
	if dirInfo.Mode().Perm()&0o002 != 0 {
		return errors.New("refusing world-writable signing directory")
	}
	if sys, ok := dirInfo.Sys().(*syscall.Stat_t); ok {
		if int(sys.Uid) != os.Geteuid() {
			return errors.New("refusing signing directory not owned by invoking user")
		}
		if dirInfo.Mode().Perm()&0o020 != 0 {
			ownGroup := int(sys.Gid) == os.Getegid()
			if !ownGroup {
				if groups, gErr := os.Getgroups(); gErr == nil {
					for _, g := range groups {
						if g == int(sys.Gid) {
							ownGroup = true
							break
						}
					}
				}
			}
			if !ownGroup {
				return errors.New("refusing group-writable signing directory owned by another group")
			}
		}
	}
	return nil
}

func openPrivateFileReadOnly(path string, maxBytes int64) ([]byte, error) {
	if err := checkSigningDirSafe(filepath.Dir(path)); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, os.ErrNotExist
		}
		if errors.Is(err, syscall.ELOOP) {
			return nil, errors.New("refusing symlink signing file")
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("refusing non-regular signing file")
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("refusing overly permissive signing file mode %04o (require 0600)", st.Mode().Perm())
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Geteuid() {
		return nil, errors.New("refusing signing file not owned by invoking user")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("signing file exceeds %d-byte limit", maxBytes)
	}
	return raw, nil
}

func writePrivateFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := checkSigningDirSafe(dir); err != nil {
		return err
	}
	if existing, err := os.Lstat(path); err == nil {
		if existing.Mode()&os.ModeSymlink != 0 || !existing.Mode().IsRegular() {
			return errors.New("refusing to overwrite symlink or non-regular signing file")
		}
		if sys, ok := existing.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Geteuid() {
			return errors.New("refusing to overwrite signing file owned by another user")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".crolendar-signing-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func acquirePrivateFileLock(path string) (func(), error) {
	lockPath := path + ".lock"
	dir := filepath.Dir(lockPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := checkSigningDirSafe(dir); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open signing lock: %w", err)
	}
	f := os.NewFile(uintptr(fd), lockPath)
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("refusing non-regular signing lock file")
	}
	if st.Mode().Perm()&0o077 != 0 {
		_ = f.Close()
		return nil, errors.New("refusing overly permissive signing lock file")
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Geteuid() {
		_ = f.Close()
		return nil, errors.New("refusing signing lock file not owned by invoking user")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		} else if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = f.Close()
			return nil, fmt.Errorf("flock signing lock: %w", err)
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, errors.New("timed out waiting for signing lock")
		}
		time.Sleep(15 * time.Millisecond)
	}
}
