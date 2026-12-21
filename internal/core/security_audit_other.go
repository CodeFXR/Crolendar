//go:build !unix

package core

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

func (l *SecurityAuditLogger) appendChained(path string, rec SecurityAuditRecord, maxBytes int64) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create security audit directory: %w", err)
	}
	backupPath := path + ".1"
	if info, err := os.Lstat(backupPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("refusing symlink or non-regular security audit backup")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect security audit backup: %w", err)
	}

	var tail []byte
	var existingSize int64
	exists := false
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("refusing symlink or non-regular security audit file")
		}
		exists = true
		existingSize = info.Size()
		if existingSize > 0 {
			rf, rErr := os.Open(path)
			if rErr != nil {
				return fmt.Errorf("open security audit file: %w", rErr)
			}
			start := int64(0)
			if existingSize > maxSecurityAuditTailBytes {
				start = existingSize - maxSecurityAuditTailBytes
			}
			_, sErr := rf.Seek(start, io.SeekStart)
			if sErr == nil {
				tail, rErr = io.ReadAll(io.LimitReader(rf, maxSecurityAuditTailBytes))
			}
			_ = rf.Close()
			if sErr != nil {
				return fmt.Errorf("seek security audit tail: %w", sErr)
			}
			if rErr != nil {
				return fmt.Errorf("read security audit tail: %w", rErr)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect security audit file: %w", err)
	}

	lastSeq, lastHash, _, err := parseLastChainState(tail)
	if err != nil {
		return err
	}
	nextSeq := lastSeq + 1
	_, candidateLine, err := finalizeSecurityAuditLine(rec, nextSeq, lastHash)
	if err != nil {
		return err
	}

	var toWrite []byte
	if exists && existingSize+int64(len(candidateLine)) > maxBytes {
		now := time.Now().UTC()
		if l.nowFn != nil {
			now = l.nowFn().UTC()
		}
		tombRec, tombLine, err := buildSecurityAuditRotationTombstone(filepath.Base(backupPath), existingSize, nextSeq, lastHash, now, rec.OSUser)
		if err != nil {
			return err
		}
		_, chainedLine, err := finalizeSecurityAuditLine(rec, nextSeq+1, tombRec.EntryHash)
		if err != nil {
			return err
		}
		_ = os.Remove(backupPath)
		if err := os.Rename(path, backupPath); err != nil {
			return fmt.Errorf("rotate security audit file: %w", err)
		}
		toWrite = append(tombLine, chainedLine...)
	} else {
		toWrite = candidateLine
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open security audit file: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(toWrite); err != nil {
		return fmt.Errorf("write security audit entry: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync security audit file: %w", err)
	}
	return nil
}
