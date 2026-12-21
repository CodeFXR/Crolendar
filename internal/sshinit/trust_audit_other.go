//go:build !unix

package sshinit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func fallbackHostTrustAuditDir() (string, error) {
	tmpDir := strings.TrimSpace(os.TempDir())
	if tmpDir == "" {
		return "", errors.New("no temp directory available for host trust audit")
	}
	return filepath.Join(tmpDir, "crolendar-audit"), nil
}

func verifyHostTrustAuditTarget(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("cannot create host trust audit directory: %w", err)
	}
	for _, p := range []string{path, path + ".1"} {
		if info, err := os.Lstat(p); err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return errors.New("refusing symlink or non-regular host trust audit file")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cannot inspect host trust audit file: %w", err)
		}
	}
	return nil
}

func appendHostTrustAuditLine(path string, line []byte) error {
	if err := verifyHostTrustAuditTarget(path); err != nil {
		return err
	}
	var tombstone []byte
	if info, err := os.Lstat(path); err == nil && info.Size()+int64(len(line)) > maxHostTrustAuditBytes {
		backup := path + ".1"
		tombstone, err = buildHostTrustRotationTombstone(filepath.Base(backup), info.Size(), time.Now())
		if err != nil {
			return err
		}
		_ = os.Remove(backup)
		if err := os.Rename(path, backup); err != nil {
			return fmt.Errorf("cannot rotate host trust audit file: %w", err)
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("cannot open host trust audit file: %w", err)
	}
	defer f.Close()
	if len(tombstone) > 0 {
		if _, err := f.Write(tombstone); err != nil {
			return fmt.Errorf("cannot write host trust rotation tombstone: %w", err)
		}
	}
	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("cannot write host trust audit entry: %w", err)
	}
	return f.Sync()
}
