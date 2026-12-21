//go:build !unix

package sshinit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maxKnownHostsBytes = 4 * 1024 * 1024

func appendKnownHostsAtomic(path string, expectedPattern string, lines []string) error {
	if len(lines) == 0 {
		return errors.New("no host key lines to append")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("cannot create ssh directory: %w", err)
	}
	var existing []byte
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("refusing symlink or non-regular known_hosts file")
		}
		if info.Size() > maxKnownHostsBytes {
			return fmt.Errorf("known_hosts exceeds %d byte limit", maxKnownHostsBytes)
		}
		f, openErr := os.Open(path)
		if openErr != nil {
			return fmt.Errorf("cannot open known_hosts: %w", openErr)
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
		if expectedPattern != "" {
			desiredKeys := make(map[string]struct{}, len(lines))
			for _, dl := range lines {
				df := strings.Fields(strings.TrimSpace(dl))
				if len(df) >= 3 {
					desiredKeys[df[1]+" "+df[2]] = struct{}{}
				}
			}
			existingKeys := make(map[string]struct{})
			matched := false
			for _, rawLine := range strings.Split(string(existing), "\n") {
				line := strings.TrimSpace(rawLine)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) < 3 {
					continue
				}
				hostField := fields[0]
				keyIdx := 1
				marker := ""
				if strings.HasPrefix(hostField, "@") {
					if len(fields) < 4 {
						continue
					}
					marker = hostField
					hostField = fields[1]
					keyIdx = 2
				}
				for _, tok := range strings.Split(hostField, ",") {
					if tok == expectedPattern {
						if marker != "" {
							return fmt.Errorf("existing %s host key entry for %s appeared in %s before trust (refusing to treat marker as trusted; TR-1)", marker, expectedPattern, path)
						}
						matched = true
						existingKeys[fields[keyIdx]+" "+fields[keyIdx+1]] = struct{}{}
						break
					}
				}
			}
			if matched {
				if len(existingKeys) == len(desiredKeys) && len(existingKeys) > 0 {
					allMatch := true
					for k := range desiredKeys {
						if _, ok := existingKeys[k]; !ok {
							allMatch = false
							break
						}
					}
					if allMatch {
						return nil
					}
				}
				return fmt.Errorf("existing host key for %s appeared in %s before trust", expectedPattern, path)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot inspect known_hosts: %w", err)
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

	tmp, err := os.CreateTemp(dir, ".known_hosts.tmp.*")
	if err != nil {
		return fmt.Errorf("cannot create temp known_hosts: %w", err)
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("cannot write temp known_hosts: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("cannot sync temp known_hosts: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("cannot close temp known_hosts: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return fmt.Errorf("cannot set permissions on temp known_hosts: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("cannot replace known_hosts: %w", err)
	}
	renamed = true
	return nil
}
