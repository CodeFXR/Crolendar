//go:build unix

package sshinit

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAuditF5G05_KnownHostsForeignGroupWritableAndConcurrentAppend(t *testing.T) {
	// G-05: foreign-group-writable dir and known_hosts must be refused; own-group passes.
	if err := checkSSHDirOwnershipAndMode(unix.S_IFDIR|0o770, 1000, 9999, 1000, 1000, []int{1000}); err == nil {
		t.Fatal("G-05 expected foreign-group-writable ssh dir to be refused")
	}
	if err := checkSSHDirOwnershipAndMode(unix.S_IFDIR|0o770, 1000, 1000, 1000, 1000, []int{1000}); err != nil {
		t.Fatalf("G-05 expected own-group-writable ssh dir to be allowed: %v", err)
	}
	if err := checkKnownHostsOwnershipAndMode(unix.S_IFREG|0o660, 1000, 9999, 1000, 1000, []int{1000}); err == nil {
		t.Fatal("G-05 expected foreign-group-writable known_hosts to be refused")
	}
	if err := checkKnownHostsOwnershipAndMode(unix.S_IFREG|0o660, 1000, 42, 1000, 1000, []int{1000, 42}); err != nil {
		t.Fatalf("G-05 expected supplementary own-group-writable known_hosts to be allowed: %v", err)
	}

	// F5: concurrent appendKnownHostsAtomic calls serialize via file lock without clobbering each other.
	tmpDir := t.TempDir()
	sshDir := filepath.Join(tmpDir, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	kh := filepath.Join(sshDir, "known_hosts")
	b64 := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

	hosts := []string{"host-a.example", "host-b.example", "host-c.example", "host-d.example"}
	var wg sync.WaitGroup
	errs := make(chan error, len(hosts))
	for _, h := range hosts {
		h := h
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- appendKnownHostsAtomic(kh, h, []string{h + " ssh-ed25519 " + b64})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("F5 concurrent appendKnownHostsAtomic failed: %v", err)
		}
	}
	data, err := os.ReadFile(kh)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	for _, h := range hosts {
		if !strings.Contains(content, h+" ssh-ed25519 "+b64) {
			t.Fatalf("F5 lost host %s during concurrent append; file:\n%s", h, content)
		}
	}
}
