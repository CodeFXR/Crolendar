//go:build unix

package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func processSupplementaryGroups() []int {
	groups, err := os.Getgroups()
	if err != nil {
		return nil
	}
	return groups
}

func isProcessOwnGroup(gid, egid uint32, suppGroups []int) bool {
	if gid == egid {
		return true
	}
	for _, g := range suppGroups {
		if g >= 0 && uint32(g) == gid {
			return true
		}
	}
	return false
}

func checkPrivateDirOwnershipAndMode(mode, uid, gid, euid, egid uint32, suppGroups []int) (groupWritable bool, err error) {
	if mode&unix.S_IFMT != unix.S_IFDIR {
		return false, errors.New("config parent is not a directory")
	}
	if uid != euid {
		return false, errors.New("refusing config directory not owned by current user (use a private 0700 directory owned by your user)")
	}
	if mode&0o002 != 0 {
		return false, errors.New("refusing world-writable config directory (use a private 0700 directory owned by your user)")
	}
	if mode&0o020 != 0 {
		if !isProcessOwnGroup(gid, egid, suppGroups) {
			return false, errors.New("refusing group-writable config directory owned by another group (use a private 0700 directory)")
		}
		return true, nil
	}
	return false, nil
}

func openPrivateConfigDir(dir string) (int, bool, error) {
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return -1, false, os.ErrNotExist
		}
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return -1, false, errors.New("refusing symlinked or non-directory config parent")
		}
		return -1, false, fmt.Errorf("cannot open config directory: %w", err)
	}

	var st unix.Stat_t
	if err := unix.Fstat(dirFD, &st); err != nil {
		_ = unix.Close(dirFD)
		return -1, false, fmt.Errorf("cannot stat config directory: %w", err)
	}
	groupWritable, modeErr := checkPrivateDirOwnershipAndMode(
		uint32(st.Mode), st.Uid, st.Gid, uint32(os.Geteuid()), uint32(os.Getegid()), processSupplementaryGroups(),
	)
	if modeErr != nil {
		_ = unix.Close(dirFD)
		return -1, false, modeErr
	}
	return dirFD, groupWritable, nil
}

func checkPrivateFileOwnershipAndMode(mode, uid, gid, euid, egid uint32, suppGroups []int, verb string) (groupWritable bool, err error) {
	if uid != euid {
		return false, fmt.Errorf("refusing %s config file not owned by current user", verb)
	}
	if mode&0o002 != 0 {
		return false, fmt.Errorf("refusing %s world-writable config file", verb)
	}
	if mode&0o020 != 0 {
		if !isProcessOwnGroup(gid, egid, suppGroups) {
			return false, fmt.Errorf("refusing %s group-writable config file owned by another group", verb)
		}
		return true, nil
	}
	return false, nil
}

func openConfigFileReadOnly(path string) (*os.File, []string, error) {
	return openConfigFileReadOnlyWithLimit(path, maxConfigBytes)
}

func openConfigFileReadOnlyWithLimit(path string, maxBytes int64) (*os.File, []string, error) {
	dir := filepath.Dir(path)
	base := filepath.Base(path)

	dirFD, groupWritable, err := openPrivateConfigDir(dir)
	if err != nil {
		return nil, nil, err
	}
	defer unix.Close(dirFD)

	var warns []string
	if groupWritable {
		warns = append(warns, "config directory is group-writable; recommend chmod 0700")
	}

	fd, err := unix.Openat(dirFD, base, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, warns, os.ErrNotExist
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, nil, errors.New("refusing symlinked config file")
		}
		return nil, nil, fmt.Errorf("cannot open config file: %w", err)
	}

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, nil, fmt.Errorf("cannot stat config file: %w", err)
	}
	mode := uint32(st.Mode)
	if mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, nil, errors.New("config path must be a regular file")
	}
	fileGroupWritable, modeErr := checkPrivateFileOwnershipAndMode(mode, st.Uid, st.Gid, uint32(os.Geteuid()), uint32(os.Getegid()), processSupplementaryGroups(), "to read")
	if modeErr != nil {
		_ = unix.Close(fd)
		return nil, nil, modeErr
	}
	if fileGroupWritable {
		warns = append(warns, "config file is group-writable; recommend chmod 0600")
	}
	if maxBytes > 0 && st.Size > maxBytes {
		_ = unix.Close(fd)
		return nil, nil, fmt.Errorf("config file exceeds %d byte limit", maxBytes)
	}

	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = unix.Close(fd)
		return nil, nil, errors.New("cannot wrap config file descriptor")
	}
	return f, warns, nil
}

func checkTargetRegularOrAbsentAt(dirFD int, base string, euid uint32) error {
	var st unix.Stat_t
	err := unix.Fstatat(dirFD, base, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("cannot inspect target config file: %w", err)
	}
	mode := uint32(st.Mode)
	if mode&unix.S_IFMT != unix.S_IFREG {
		return errors.New("refusing to overwrite symlink or non-regular config file")
	}
	if _, modeErr := checkPrivateFileOwnershipAndMode(mode, st.Uid, st.Gid, euid, uint32(os.Getegid()), processSupplementaryGroups(), "to overwrite"); modeErr != nil {
		return modeErr
	}
	return nil
}

func writeConfigFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)

	dirFD, _, err := openPrivateConfigDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return fmt.Errorf("cannot create config directory: %w", mkErr)
		}
		dirFD, _, err = openPrivateConfigDir(dir)
	}
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	euid := uint32(os.Geteuid())
	if err := checkTargetRegularOrAbsentAt(dirFD, base, euid); err != nil {
		return err
	}

	suffix, err := randomTempSuffix()
	if err != nil {
		return fmt.Errorf("cannot generate temp filename: %w", err)
	}
	tmpName := fmt.Sprintf(".%s.tmp.%s", base, suffix)

	tmpFD, err := unix.Openat(dirFD, tmpName, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("cannot create temp config file: %w", err)
	}
	tmpFile := os.NewFile(uintptr(tmpFD), filepath.Join(dir, tmpName))
	if tmpFile == nil {
		_ = unix.Close(tmpFD)
		_ = unix.Unlinkat(dirFD, tmpName, 0)
		return errors.New("cannot wrap temp config file descriptor")
	}

	renamed := false
	defer func() {
		if !renamed {
			_ = unix.Unlinkat(dirFD, tmpName, 0)
		}
	}()

	if err := unix.Fchmod(tmpFD, 0o600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("cannot set temp config permissions: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("cannot write temp config file: %w", err)
	}
	if err := unix.Fsync(tmpFD); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("cannot sync temp config file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("cannot close temp config file: %w", err)
	}

	if err := checkTargetRegularOrAbsentAt(dirFD, base, euid); err != nil {
		return err
	}

	if err := unix.Renameat(dirFD, tmpName, dirFD, base); err != nil {
		return fmt.Errorf("cannot atomically replace config file: %w", err)
	}
	renamed = true

	if err := unix.Fsync(dirFD); err != nil && !isIgnorableDirSyncErr(err) {
		return fmt.Errorf("cannot sync config directory: %w", err)
	}
	return nil
}

func isIgnorableDirSyncErr(err error) bool {
	return errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.EROFS) ||
		errors.Is(err, unix.ENOTSUP) ||
		errors.Is(err, unix.EOPNOTSUPP)
}
