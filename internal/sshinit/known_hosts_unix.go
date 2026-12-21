//go:build unix

package sshinit

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxKnownHostsBytes = 4 * 1024 * 1024 // 4 MiB safety cap
	knownHostsLockWait = 5 * time.Second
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

func checkSSHDirOwnershipAndMode(mode, uid, gid, euid, egid uint32, suppGroups []int) error {
	if mode&unix.S_IFMT != unix.S_IFDIR {
		return errors.New("ssh directory path is not a directory")
	}
	if uid != euid {
		return errors.New("refusing ssh directory not owned by current user")
	}
	if mode&0o002 != 0 {
		return errors.New("refusing world-writable ssh directory")
	}
	if mode&0o020 != 0 && !isProcessOwnGroup(gid, egid, suppGroups) {
		return errors.New("refusing group-writable ssh directory owned by another group")
	}
	return nil
}

func checkKnownHostsOwnershipAndMode(mode, uid, gid, euid, egid uint32, suppGroups []int) error {
	if mode&unix.S_IFMT != unix.S_IFREG {
		return errors.New("refusing symlink or non-regular known_hosts file")
	}
	if uid != euid {
		return errors.New("refusing known_hosts file not owned by current user")
	}
	if mode&0o002 != 0 {
		return errors.New("refusing world-writable known_hosts file")
	}
	if mode&0o020 != 0 && !isProcessOwnGroup(gid, egid, suppGroups) {
		return errors.New("refusing group-writable known_hosts file owned by another group")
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
	if err := checkSSHDirOwnershipAndMode(
		uint32(st.Mode), st.Uid, st.Gid, uint32(os.Geteuid()), uint32(os.Getegid()), processSupplementaryGroups(),
	); err != nil {
		_ = unix.Close(dirFD)
		return -1, err
	}
	return dirFD, nil
}

// knownHostsHashCheckRunner is used to invoke `ssh-keygen -F` when checking
// hashed known_hosts files; tests may override it cleanly.
var knownHostsHashCheckRunner = defaultRunner

func checkLockFileOwnershipAndMode(mode, uid, euid uint32, label string) error {
	if mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("refusing symlink or non-regular %s lock file", label)
	}
	if uid != euid {
		return fmt.Errorf("refusing %s lock file not owned by current user", label)
	}
	if mode&0o002 != 0 {
		return fmt.Errorf("refusing world-writable %s lock file", label)
	}
	if mode&0o020 != 0 {
		return fmt.Errorf("refusing group-writable %s lock file", label)
	}
	return nil
}

// openKnownHostsLockDir opens a private 0700 directory outside ~/.ssh (preferring
// XDG cache/config dir, then a user-owned private directory under os.TempDir())
// so Crolendar NEVER leaves lock dotfiles inside ~/.ssh (F3).
func openKnownHostsLockDir(euid uint32) (int, error) {
	var candidates []string
	if dir, err := os.UserCacheDir(); err == nil && strings.TrimSpace(dir) != "" {
		candidates = append(candidates, filepath.Join(dir, "crolendar", "locks"))
	}
	if dir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(dir) != "" {
		candidates = append(candidates, filepath.Join(dir, "crolendar", "locks"))
	}
	if tmpDir := strings.TrimSpace(os.TempDir()); tmpDir != "" {
		candidates = append(candidates, filepath.Join(tmpDir, fmt.Sprintf("crolendar-locks-%d", euid)))
	}
	var lastErr error
	for _, lockDir := range candidates {
		fd, err := openPrivateSSHDir(lockDir)
		if errors.Is(err, os.ErrNotExist) {
			if mkErr := os.MkdirAll(lockDir, 0o700); mkErr == nil {
				fd, err = openPrivateSSHDir(lockDir)
			} else {
				err = mkErr
			}
		}
		if err == nil {
			return fd, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no private external lock directory available")
	}
	return -1, fmt.Errorf("cannot open private known_hosts lock directory outside ~/.ssh: %w", lastErr)
}

func acquireKnownHostsLock(knownHostsPath string, euid uint32) (func(), error) {
	lockDirFD, err := openKnownHostsLockDir(euid)
	if err != nil {
		return nil, err
	}
	defer unix.Close(lockDirFD)

	canonical := filepath.Clean(knownHostsPath)
	if abs, err := filepath.Abs(canonical); err == nil {
		canonical = abs
	}
	sum := sha256.Sum256([]byte(canonical))
	lockName := "known_hosts." + hex.EncodeToString(sum[:8]) + ".lock"

	lockFD, err := unix.Openat(lockDirFD, lockName, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, errors.New("refusing symlinked known_hosts lock file")
		}
		return nil, fmt.Errorf("cannot open known_hosts lock file: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(lockFD, &st); err != nil {
		_ = unix.Close(lockFD)
		return nil, fmt.Errorf("cannot stat known_hosts lock file: %w", err)
	}
	if err := checkLockFileOwnershipAndMode(uint32(st.Mode), st.Uid, euid, "known_hosts"); err != nil {
		_ = unix.Close(lockFD)
		return nil, err
	}
	deadline := time.Now().Add(knownHostsLockWait)
	for {
		err := unix.Flock(lockFD, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
			_ = unix.Close(lockFD)
			return nil, fmt.Errorf("cannot lock known_hosts: %w", err)
		}
		if time.Now().After(deadline) {
			_ = unix.Close(lockFD)
			return nil, errors.New("timed out waiting for known_hosts lock")
		}
		time.Sleep(15 * time.Millisecond)
	}
	return func() {
		_ = unix.Flock(lockFD, unix.LOCK_UN)
		_ = unix.Close(lockFD)
	}, nil
}

func knownHostsKeyPairFromLine(line string) (string, bool) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 3 {
		return "", false
	}
	if strings.HasPrefix(fields[0], "@") {
		return "", false
	}
	return fields[1] + " " + fields[2], true
}

func knownHostsSetsEqual(existingKeys, desiredKeys map[string]struct{}) bool {
	if len(existingKeys) == 0 || len(existingKeys) != len(desiredKeys) {
		return false
	}
	for k := range desiredKeys {
		if _, ok := existingKeys[k]; !ok {
			return false
		}
	}
	return true
}

// knownHostsHasExistingPattern checks whether expectedPattern already appears in
// known_hosts. Returns (alreadyPresent=true, nil) only when the existing key set
// for expectedPattern matches desiredLines identically (R2 idempotent retry);
// any differing or conflicting key fails closed (TR-1).
func knownHostsHasExistingPattern(existing []byte, knownHostsPath, expectedPattern string, desiredLines []string) (bool, error) {
	if expectedPattern == "" || len(existing) == 0 {
		return false, nil
	}
	desiredKeys := make(map[string]struct{}, len(desiredLines))
	for _, dl := range desiredLines {
		if kp, ok := knownHostsKeyPairFromLine(dl); ok {
			desiredKeys[kp] = struct{}{}
		}
	}
	existingKeys := make(map[string]struct{})
	matchedPlain := false
	hasHashed := false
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
		if strings.HasPrefix(hostField, "|1|") {
			hasHashed = true
			continue
		}
		for _, tok := range strings.Split(hostField, ",") {
			if tok == expectedPattern {
				if marker != "" {
					return false, fmt.Errorf("existing %s host key entry for %s appeared in %s before trust (refusing to treat marker as trusted; TR-1)", marker, expectedPattern, knownHostsPath)
				}
				matchedPlain = true
				existingKeys[fields[keyIdx]+" "+fields[keyIdx+1]] = struct{}{}
				break
			}
		}
	}
	matchedHashed := false
	if hasHashed {
		cctx, cancel := context.WithTimeout(context.Background(), defaultCommandTimeout)
		defer cancel()
		stdout, stderr, exitCode, runErr := knownHostsHashCheckRunner(cctx, nil, "ssh-keygen", "-F", expectedPattern, "-f", knownHostsPath)
		if exitCode == 0 && strings.TrimSpace(string(stdout)) != "" {
			matchedHashed = true
			for _, outLine := range strings.Split(string(stdout), "\n") {
				trimmed := strings.TrimSpace(outLine)
				if trimmed == "" || strings.HasPrefix(trimmed, "#") {
					continue
				}
				outFields := strings.Fields(trimmed)
				if len(outFields) >= 4 && strings.HasPrefix(outFields[0], "@") {
					return false, fmt.Errorf("existing hashed %s host key entry for %s appeared in %s before trust (refusing to treat marker as trusted; TR-1)", outFields[0], expectedPattern, knownHostsPath)
				}
				if kp, ok := knownHostsKeyPairFromLine(trimmed); ok {
					existingKeys[kp] = struct{}{}
				}
			}
		} else if errors.Is(runErr, exec.ErrNotFound) || exitCode != 1 || strings.TrimSpace(string(stderr)) != "" {
			// F3 fail-closed: only ssh-keygen -F exit code 1 with empty stderr proves
			// the hashed entry is absent. Missing ssh-keygen (exec.ErrNotFound), non-1
			// exits, or stderr output MUST refuse appending.
			return false, fmt.Errorf("failed to re-verify hashed known_hosts %s before trust (ssh-keygen -F required)", knownHostsPath)
		}
	}
	if !matchedPlain && !matchedHashed {
		return false, nil
	}
	if knownHostsSetsEqual(existingKeys, desiredKeys) {
		return true, nil
	}
	if matchedHashed && !matchedPlain {
		return false, fmt.Errorf("existing hashed host key for %s appeared in %s before trust (refusing to overwrite; TR-1)", expectedPattern, knownHostsPath)
	}
	return false, fmt.Errorf("existing host key for %s appeared in %s before trust (refusing to overwrite; TR-1)", expectedPattern, knownHostsPath)
}

// appendKnownHostsAtomic appends validated host-key lines to path with symlink refusal
// (O_NOFOLLOW / dirfd), ownership/mode validation (including foreign-group-writable
// refusal), serialized advisory locking, and atomic rename (0600 on create, preserving
// existing non-world-writable mode up to 0644).
func appendKnownHostsAtomic(path string, expectedPattern string, lines []string) error {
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
	egid := uint32(os.Getegid())
	suppGroups := processSupplementaryGroups()

	unlock, lockErr := acquireKnownHostsLock(path, euid)
	if lockErr != nil {
		return lockErr
	}
	defer unlock()

	targetMode := uint32(0o600)
	var existing []byte

	inFD, err := unix.Openat(dirFD, base, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err == nil {
		var st unix.Stat_t
		if stErr := unix.Fstat(inFD, &st); stErr != nil {
			_ = unix.Close(inFD)
			return fmt.Errorf("cannot stat known_hosts: %w", stErr)
		}
		if modeErr := checkKnownHostsOwnershipAndMode(uint32(st.Mode), st.Uid, st.Gid, euid, egid, suppGroups); modeErr != nil {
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
		alreadyPresent, existErr := knownHostsHasExistingPattern(existing, path, expectedPattern, lines)
		if existErr != nil {
			return existErr
		}
		if alreadyPresent {
			return nil
		}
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
		if modeErr := checkKnownHostsOwnershipAndMode(uint32(st.Mode), st.Uid, st.Gid, euid, egid, suppGroups); modeErr != nil {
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
