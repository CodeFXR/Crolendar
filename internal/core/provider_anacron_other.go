//go:build !unix

package core

import (
	"errors"
	"fmt"
	"os"
)

// openRegularFileNoFollowReadOnly verifies path is not a symlink and is a regular
// file before and after opening strictly read-only.
func openRegularFileNoFollowReadOnly(path, label string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlinked %s", label)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular %s", label)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fdInfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat %s: %w", label, err)
	}
	if !fdInfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("refusing non-regular " + label)
	}
	return f, nil
}
