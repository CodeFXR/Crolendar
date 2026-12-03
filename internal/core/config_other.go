//go:build !unix

package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func openConfigFileReadOnly(path string) (*os.File, []string, error) {
	return openConfigFileReadOnlyWithLimit(path, maxConfigBytes)
}

func openConfigFileReadOnlyWithLimit(path string, maxBytes int64) (*os.File, []string, error) {
	dir := filepath.Dir(path)
	base := filepath.Base(path)

	dirInfo, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, os.ErrNotExist
		}
		return nil, nil, fmt.Errorf("cannot inspect config directory: %w", err)
	}
	if !dirInfo.Mode().IsDir() {
		return nil, nil, errors.New("refusing symlinked or non-directory config parent")
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, os.ErrNotExist
		}
		return nil, nil, fmt.Errorf("cannot open config directory root: %w", err)
	}
	defer root.Close()

	linfo, err := root.Lstat(base)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, os.ErrNotExist
		}
		return nil, nil, fmt.Errorf("cannot inspect config file: %w", err)
	}
	if !linfo.Mode().IsRegular() {
		return nil, nil, errors.New("config path must be a regular file")
	}

	f, err := root.Open(base)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot open config file: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("cannot stat config file: %w", err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, errors.New("config path must be a regular file")
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		_ = f.Close()
		return nil, nil, fmt.Errorf("config file exceeds %d byte limit", maxBytes)
	}
	return f, nil, nil
}

func writeConfigFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)

	if info, err := os.Lstat(dir); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cannot inspect config directory: %w", err)
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("cannot create config directory: %w", err)
		}
	} else if !info.Mode().IsDir() {
		return errors.New("refusing symlinked or non-directory config parent")
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("cannot open config directory root: %w", err)
	}
	defer root.Close()

	if info, err := root.Lstat(base); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("refusing to overwrite symlink or non-regular config file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot inspect target config file: %w", err)
	}

	suffix, err := randomTempSuffix()
	if err != nil {
		return fmt.Errorf("cannot generate temp filename: %w", err)
	}
	tmpName := fmt.Sprintf(".%s.tmp.%s", base, suffix)

	tmpFile, err := root.OpenFile(tmpName, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("cannot create temp config file: %w", err)
	}

	renamed := false
	defer func() {
		if !renamed {
			_ = root.Remove(tmpName)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("cannot write temp config file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("cannot sync temp config file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("cannot close temp config file: %w", err)
	}

	if info, err := root.Lstat(base); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("refusing to overwrite symlink or non-regular config file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot inspect target config file: %w", err)
	}

	if err := root.Rename(tmpName, base); err != nil {
		return fmt.Errorf("cannot atomically replace config file: %w", err)
	}
	renamed = true
	return nil
}
