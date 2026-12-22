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

func openAuditFileReadOnlyNonBlock(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("refusing symlink or non-regular security audit file")
	}
	return os.Open(path)
}

func readNonUnixAuditTail(path string) (tail []byte, size int64, exists bool, err error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, false, nil
		}
		return nil, 0, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, 0, false, errors.New("refusing symlink or non-regular security audit file")
	}
	size = info.Size()
	if size == 0 {
		return nil, 0, true, nil
	}
	rf, err := os.Open(path)
	if err != nil {
		return nil, 0, false, err
	}
	defer rf.Close()
	start := int64(0)
	if size > maxSecurityAuditTailBytes {
		start = size - maxSecurityAuditTailBytes
	}
	if _, err := rf.Seek(start, io.SeekStart); err != nil {
		return nil, 0, false, err
	}
	tail, err = io.ReadAll(io.LimitReader(rf, maxSecurityAuditTailBytes))
	if err != nil {
		return nil, 0, false, err
	}
	return tail, size, true, nil
}

func (l *SecurityAuditLogger) appendChained(path string, rec SecurityAuditRecord, maxBytes int64) (SecurityAuditRecord, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return SecurityAuditRecord{}, fmt.Errorf("create security audit directory: %w", err)
	}
	backupPath := path + ".1"
	backupExists := false
	var backupSize int64
	if info, err := os.Lstat(backupPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return SecurityAuditRecord{}, errors.New("refusing symlink or non-regular security audit backup")
		}
		backupExists = true
		backupSize = info.Size()
	} else if !errors.Is(err, os.ErrNotExist) {
		return SecurityAuditRecord{}, fmt.Errorf("inspect security audit backup: %w", err)
	}

	tail, existingSize, exists, err := readNonUnixAuditTail(path)
	if err != nil {
		return SecurityAuditRecord{}, err
	}
	state, err := inspectSecurityAuditTail(tail, existingSize)
	if err != nil {
		return SecurityAuditRecord{}, err
	}

	now := time.Now().UTC()
	if l.nowFn != nil {
		now = l.nowFn().UTC()
	}

	var prefixBytes []byte
	lastSeq := state.lastSeq
	lastHash := state.lastHash
	recoveredTorn := false

	if state.lastSeq+3 >= maxSecurityAuditSeq {
		return SecurityAuditRecord{}, fmt.Errorf("security audit sequence %d reached upper bound; archive and rotate manually", state.lastSeq)
	}

	if state.torn {
		if err := os.Truncate(path, state.truncateToSize); err != nil {
			return SecurityAuditRecord{}, fmt.Errorf("truncate torn security audit tail: %w", err)
		}
		existingSize = state.truncateToSize
		state.needsLeadingNewline = false
		recoveredTorn = true
	} else if exists && existingSize > 0 && !state.hasRecords {
		if err := os.Truncate(path, 0); err != nil {
			return SecurityAuditRecord{}, fmt.Errorf("truncate whitespace security audit file: %w", err)
		}
		existingSize = 0
		state.needsLeadingNewline = false
	}

	if (!exists || !state.hasRecords) && backupExists && backupSize > 0 {
		bTail, bSize, _, bErr := readNonUnixAuditTail(backupPath)
		if bErr != nil {
			return SecurityAuditRecord{}, bErr
		}
		bState, bErr := inspectSecurityAuditTail(bTail, bSize)
		if bErr != nil || bState.torn {
			return SecurityAuditRecord{}, errors.New("security audit backup tail is corrupt")
		}
		if bState.lastSeq+3 >= maxSecurityAuditSeq {
			return SecurityAuditRecord{}, fmt.Errorf("security audit backup sequence %d reached upper bound; archive and rotate manually", bState.lastSeq)
		}
		if bState.hasRecords {
			tombRec, tombLine, tErr := buildSecurityAuditRotationTombstone(filepath.Base(backupPath), bSize, bState.lastSeq+1, bState.lastHash, now, rec.OSUser)
			if tErr != nil {
				return SecurityAuditRecord{}, tErr
			}
			prefixBytes = append(prefixBytes, tombLine...)
			lastSeq = tombRec.Seq
			lastHash = tombRec.EntryHash
		}
	}

	if recoveredTorn {
		recovRec, recovLine, rErr := buildSecurityAuditTailRecovery(lastSeq+1, lastHash, now, rec.OSUser)
		if rErr != nil {
			return SecurityAuditRecord{}, rErr
		}
		prefixBytes = append(prefixBytes, recovLine...)
		lastSeq = recovRec.Seq
		lastHash = recovRec.EntryHash
	}

	finalRec, candidateLine, err := finalizeSecurityAuditLine(rec, lastSeq+1, lastHash)
	if err != nil {
		return SecurityAuditRecord{}, err
	}

	var toWrite []byte
	if exists && existingSize > 0 && existingSize+int64(len(prefixBytes))+int64(len(candidateLine)) > maxBytes {
		tombRec, tombLine, tErr := buildSecurityAuditRotationTombstone(filepath.Base(backupPath), existingSize, state.lastSeq+1, state.lastHash, now, rec.OSUser)
		if tErr != nil {
			return SecurityAuditRecord{}, tErr
		}
		curSeq := tombRec.Seq
		curHash := tombRec.EntryHash
		toWrite = append(toWrite, tombLine...)
		if recoveredTorn {
			recovRec, recovLine, rErr := buildSecurityAuditTailRecovery(curSeq+1, curHash, now, rec.OSUser)
			if rErr != nil {
				return SecurityAuditRecord{}, rErr
			}
			toWrite = append(toWrite, recovLine...)
			curSeq = recovRec.Seq
			curHash = recovRec.EntryHash
		}
		finalRec, candidateLine, err = finalizeSecurityAuditLine(rec, curSeq+1, curHash)
		if err != nil {
			return SecurityAuditRecord{}, err
		}
		toWrite = append(toWrite, candidateLine...)
		_ = os.Remove(backupPath)
		if err := os.Rename(path, backupPath); err != nil {
			return SecurityAuditRecord{}, fmt.Errorf("rotate security audit file: %w", err)
		}
	} else {
		if state.needsLeadingNewline {
			toWrite = append(toWrite, '\n')
		}
		toWrite = append(toWrite, prefixBytes...)
		toWrite = append(toWrite, candidateLine...)
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return SecurityAuditRecord{}, fmt.Errorf("open security audit file: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(toWrite); err != nil {
		return SecurityAuditRecord{}, fmt.Errorf("write security audit entry: %w", err)
	}
	if err := f.Sync(); err != nil {
		return SecurityAuditRecord{}, fmt.Errorf("sync security audit file: %w", err)
	}
	return finalRec, nil
}
