package sshinit

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseSSHConfigOutput(t *testing.T) {
	out := `
user ops
hostname 10.20.30.40
port 2222
userknownhostsfile ~/.ssh/known_hosts ~/.ssh/known_hosts2
globalknownhostsfile /etc/ssh/ssh_known_hosts
identityfile ~/.ssh/id_ed25519
hashknownhosts yes
proxyjump none
`
	cfg, err := parseSSHConfigOutput("prod-db", out)
	if err != nil {
		t.Fatalf("parseSSHConfigOutput failed: %v", err)
	}
	if cfg.HostName != "10.20.30.40" || cfg.Port != 2222 || cfg.User != "ops" {
		t.Fatalf("unexpected resolved host: %+v", cfg)
	}
	if got := cfg.KnownHostsPattern(); got != "[10.20.30.40]:2222" {
		t.Fatalf("expected [10.20.30.40]:2222, got %q", got)
	}
	if !cfg.HashKnownHosts {
		t.Fatalf("expected HashKnownHosts=true")
	}
	if cfg.ViaProxy {
		t.Fatalf("expected ViaProxy=false when proxyjump=none")
	}

	proxyCfg, err := parseSSHConfigOutput("internal", "hostname 10.0.0.9\nport 22\nproxyjump bastion\n")
	if err != nil {
		t.Fatalf("parseSSHConfigOutput proxy failed: %v", err)
	}
	if !proxyCfg.ViaProxy {
		t.Fatalf("expected ViaProxy=true when proxyjump=bastion")
	}
}

func TestParseAndValidateKeyscanLinesRejectsInjection(t *testing.T) {
	validB64 := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	raw := strings.Join([]string{
		"# comment line",
		"@cert-authority * ssh-ed25519 " + validB64,
		"evil.host ssh-ed25519 " + validB64,
		"192.168.1.50 ssh-unknown " + validB64,
		"192.168.1.50 ssh-ed25519 not-valid-base64!!!",
		"192.168.1.50 ssh-ed25519 " + validB64 + " extra-trailing-field",
		"192.168.1.50 ssh-ed25519 " + validB64,
		"192.168.1.50 ssh-rsa " + validB64,
	}, "\n")

	got := parseAndValidateKeyscanLines(raw, "192.168.1.50", false)
	if len(got) != 2 {
		t.Fatalf("expected exactly 2 valid lines, got %d: %+v", len(got), got)
	}
	if got[0].keyType != "ssh-ed25519" || got[1].keyType != "ssh-rsa" {
		t.Fatalf("unexpected key types: %+v", got)
	}
}

func TestInspectHostKeyChangedHardStopsAndRefusesTrust(t *testing.T) {
	tmpDir := t.TempDir()
	kh := filepath.Join(tmpDir, "known_hosts")
	if err := os.WriteFile(kh, []byte("192.168.1.50 ssh-ed25519 AAAAoldkey\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, int, error) {
		switch name {
		case "ssh":
			return []byte("hostname 192.168.1.50\nport 22\nuserknownhostsfile " + kh + "\n"), nil, 0, nil
		case "ssh-keygen":
			if len(args) > 0 && args[0] == "-F" {
				return []byte("# Host 192.168.1.50 found: line 1\n192.168.1.50 ssh-ed25519 AAAAoldkey\n"), nil, 0, nil
			}
		}
		t.Fatalf("unexpected command invocation: %s %v", name, args)
		return nil, nil, 1, nil
	}

	insp := inspectHostKeyWithRunner(context.Background(), "ops@192.168.1.50", runner)
	if insp.State != HostKeyChanged {
		t.Fatalf("expected HostKeyChanged, got %q (err=%q)", insp.State, insp.Error)
	}
	if err := TrustHostKeys(insp); err == nil {
		t.Fatalf("expected TrustHostKeys to refuse HostKeyChanged")
	}
}

func TestInspectHostKeyUnknownAndTrustAtomicAppend(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
	sshDir := filepath.Join(tmpDir, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	kh := filepath.Join(sshDir, "known_hosts")
	existing := "other.host ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExistingKeyBytesHere\n"
	if err := os.WriteFile(kh, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}

	validB64 := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	runner := func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, int, error) {
		switch name {
		case "ssh":
			return []byte("hostname 192.168.1.50\nport 22\nuserknownhostsfile " + kh + "\n"), nil, 0, nil
		case "ssh-keygen":
			if len(args) > 0 && args[0] == "-F" {
				return nil, nil, 1, nil // not found
			}
			if len(args) > 0 && args[0] == "-E" {
				return []byte("256 SHA256:abcdef0123456789ABCDEF0123456789abcdef01234 192.168.1.50 (ED25519)\n"), nil, 0, nil
			}
		case "ssh-keyscan":
			return []byte("192.168.1.50 ssh-ed25519 " + validB64 + "\n"), nil, 0, nil
		}
		t.Fatalf("unexpected command: %s %v", name, args)
		return nil, nil, 1, nil
	}

	insp := inspectHostKeyWithRunner(context.Background(), "ops@192.168.1.50", runner)
	if insp.State != HostKeyUnknown {
		t.Fatalf("expected HostKeyUnknown, got %q (err=%q)", insp.State, insp.Error)
	}
	if len(insp.Keys) != 1 || insp.Keys[0].KeyType != "ssh-ed25519" || !strings.HasPrefix(insp.Keys[0].Fingerprint, "SHA256:") {
		t.Fatalf("unexpected scanned keys: %+v", insp.Keys)
	}

	if err := TrustHostKeys(insp); err != nil {
		t.Fatalf("TrustHostKeys failed: %v", err)
	}
	data, err := os.ReadFile(kh)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	if !strings.Contains(got, existing) || !strings.Contains(got, "192.168.1.50 ssh-ed25519 "+validB64+"\n") {
		t.Fatalf("expected preserved existing + appended key, got:\n%s", got)
	}
}

func TestTrustHostKeysRefusesSymlinkKnownHosts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test on unix only")
	}
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
	sshDir := filepath.Join(tmpDir, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	realFile := filepath.Join(tmpDir, "victim")
	if err := os.WriteFile(realFile, []byte("untouched\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(sshDir, "known_hosts")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Fatal(err)
	}

	validB64 := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	insp := HostKeyInspection{
		Target: "192.168.1.50",
		Resolved: ResolvedSSHConfig{
			Target:   "192.168.1.50",
			HostName: "192.168.1.50",
			Port:     22,
		},
		State:          HostKeyUnknown,
		KnownHostsPath: linkPath,
		Keys: []ScannedKey{{
			KeyType:     "ssh-ed25519",
			Fingerprint: "SHA256:abcdef0123456789ABCDEF0123456789",
			Line:        "192.168.1.50 ssh-ed25519 " + validB64,
		}},
	}
	if err := TrustHostKeys(insp); err == nil {
		t.Fatalf("expected TrustHostKeys to refuse symlinked known_hosts")
	}
	after, _ := os.ReadFile(realFile)
	if string(after) != "untouched\n" {
		t.Fatalf("symlink target was modified: %q", string(after))
	}
}

func TestBuildCopyIDCmdStrictAndOptionSafe(t *testing.T) {
	if _, err := BuildCopyIDCmd("-oProxyCommand=id", ""); err == nil {
		t.Fatalf("expected BuildCopyIDCmd to reject leading '-' target")
	}
	cmd, err := BuildCopyIDCmd("ops@192.168.1.50", "/home/jvm/.ssh/id_ed25519.pub")
	if err != nil {
		t.Fatalf("BuildCopyIDCmd failed: %v", err)
	}
	joined := strings.Join(cmd.Args, " ")
	if !strings.Contains(joined, "-o StrictHostKeyChecking=yes") || !strings.Contains(joined, "-o IdentitiesOnly=yes") {
		t.Fatalf("expected StrictHostKeyChecking=yes and IdentitiesOnly=yes in args, got %q", joined)
	}
	if _, err := BuildCopyIDCmd("ops@192.168.1.50", ""); err == nil {
		t.Fatal("expected BuildCopyIDCmd to refuse empty pubKeyPath")
	}
	if !strings.Contains(joined, "-o UpdateHostKeys=no") || !strings.Contains(joined, "-o ForwardAgent=no") || !strings.Contains(joined, "-o ClearAllForwardings=yes") {
		t.Fatalf("expected UpdateHostKeys=no, ForwardAgent=no, ClearAllForwardings=yes in args, got %q", joined)
	}
	if !strings.Contains(joined, "-- ops@192.168.1.50") {
		t.Fatalf("expected -- terminator before target, got %q", joined)
	}
	// F7: shell metacharacters in identity path must be rejected and SSH_ASKPASS stripped.
	if _, err := BuildCopyIDCmd("ops@192.168.1.50", "/tmp/$(id).pub"); err == nil {
		t.Fatal("F7 expected BuildCopyIDCmd to reject shell metacharacters in pubKeyPath")
	}
	t.Setenv("SSH_ASKPASS", "/tmp/evil-askpass")
	t.Setenv("SSH_ASKPASS_REQUIRE", "force")
	cmdEnv, err := BuildCopyIDCmd("ops@192.168.1.50", "/home/jvm/.ssh/id_ed25519.pub")
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range cmdEnv.Env {
		if strings.HasPrefix(kv, "SSH_ASKPASS=") || strings.HasPrefix(kv, "SSH_ASKPASS_REQUIRE=") {
			t.Fatalf("F7 expected SSH_ASKPASS* stripped from cmd.Env, found %q", kv)
		}
	}
	interCmd, err := BuildInteractiveHostKeyCmd("ops@192.168.1.50")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(interCmd.Args, " "), "-o UpdateHostKeys=no") {
		t.Fatalf("F2 expected UpdateHostKeys=no in BuildInteractiveHostKeyCmd: %v", interCmd.Args)
	}
}

func TestAuditF3F5_FailClosedKeygenAndUnmodeledSSHConfig(t *testing.T) {
	// F3: ssh-keygen -F error must fail closed (never fall through to HostKeyUnknown).
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
	kh := filepath.Join(tmpDir, "known_hosts")
	if err := os.WriteFile(kh, []byte("other.host ssh-ed25519 AAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	errRunner := func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, int, error) {
		switch name {
		case "ssh":
			return []byte("hostname 192.168.1.50\nport 22\nuserknownhostsfile " + kh + "\n"), nil, 0, nil
		case "ssh-keygen":
			return nil, []byte("permission denied"), 255, os.ErrPermission
		}
		t.Fatalf("must not proceed to %s after ssh-keygen -F error", name)
		return nil, nil, 1, nil
	}
	insp := inspectHostKeyWithRunner(context.Background(), "192.168.1.50", errRunner)
	if insp.State != HostKeyUnreachable {
		t.Fatalf("F3 expected HostKeyUnreachable on ssh-keygen -F failure, got %q", insp.State)
	}

	// F3: Unmodeled OpenSSH config options must fail closed.
	for name, cfgOut := range map[string]string{
		"knownhostscommand":       "hostname 192.168.1.50\nport 22\nknownhostscommand /usr/bin/kh\n",
		"hostkeyalias":            "hostname 192.168.1.50\nport 22\nhostkeyalias alias-name\n",
		"canonicalizehostname":    "hostname 192.168.1.50\nport 22\ncanonicalizehostname yes\n",
		"userknownhostsfile_none": "hostname 192.168.1.50\nport 22\nuserknownhostsfile none\n",
	} {
		t.Run(name, func(t *testing.T) {
			r := func(ctx context.Context, stdin []byte, cmd string, args ...string) ([]byte, []byte, int, error) {
				if cmd == "ssh" {
					return []byte(cfgOut), nil, 0, nil
				}
				t.Fatalf("unexpected cmd %s for %s", cmd, name)
				return nil, nil, 1, nil
			}
			got := inspectHostKeyWithRunner(context.Background(), "192.168.1.50", r)
			if got.State != HostKeyUnreachable {
				t.Fatalf("F3 (%s) expected HostKeyUnreachable, got %q", name, got.State)
			}
		})
	}

	// F3: TrustHostKeys refuses when a DIFFERENT key for the same pattern already appeared in known_hosts (race/TOCTOU protection).
	sshDir := filepath.Join(tmpDir, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	khRace := filepath.Join(sshDir, "known_hosts")
	validB64 := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	otherB64 := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210fedcba9876543210"))
	if err := os.WriteFile(khRace, []byte("192.168.1.50 ssh-ed25519 "+otherB64+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raceInsp := HostKeyInspection{
		Target: "192.168.1.50",
		Resolved: ResolvedSSHConfig{
			Target:   "192.168.1.50",
			HostName: "192.168.1.50",
			Port:     22,
		},
		State:          HostKeyUnknown,
		KnownHostsPath: khRace,
		Keys: []ScannedKey{{
			KeyType:     "ssh-ed25519",
			Fingerprint: "SHA256:abcdef0123456789ABCDEF0123456789",
			Line:        "192.168.1.50 ssh-ed25519 " + validB64,
		}},
	}
	if err := TrustHostKeys(raceInsp); err == nil {
		t.Fatal("F3 expected TrustHostKeys to refuse when host already exists in known_hosts")
	}
}

func TestFormatCoreInstallInfo(t *testing.T) {
	amd := FormatCoreInstallInfo("Linux x86_64\n", "0.1.0")
	if amd.OS != "linux" || amd.Arch != "amd64" {
		t.Fatalf("expected linux/amd64, got %+v", amd)
	}
	if !strings.Contains(amd.InstallCmd, "mktemp -d") ||
		!strings.Contains(amd.InstallCmd, "crolendar-core_0.1.0_linux_amd64.tar.gz") ||
		!strings.Contains(amd.InstallCmd, "sha256sum -c -") ||
		!strings.Contains(amd.InstallCmd, "/usr/local/bin/crolendar-core") {
		t.Fatalf("unexpected install cmd: %q", amd.InstallCmd)
	}
	if !strings.Contains(amd.InboxInstallCmd, "mktemp -d") ||
		!strings.Contains(amd.InboxInstallCmd, "crolendar-inbox_0.1.0_linux_amd64.tar.gz") ||
		!strings.Contains(amd.InboxInstallCmd, "sha256sum -c -") ||
		!strings.Contains(amd.InboxInstallCmd, "/usr/local/bin/crolendar-inbox") {
		t.Fatalf("unexpected inbox install cmd: %q", amd.InboxInstallCmd)
	}
	if strings.Contains(amd.InstallCmd, "| bash") || strings.Contains(amd.InstallCmd, "| sh ") || strings.HasSuffix(amd.InstallCmd, "| sh") {
		t.Fatalf("must never emit curl|bash: %q", amd.InstallCmd)
	}

	arm := FormatCoreInstallInfo("Linux aarch64", "dev+abc1234")
	if arm.Arch != "arm64" || !strings.Contains(arm.InstallCmd, "crolendar-core_0.4.0_linux_arm64.tar.gz") {
		t.Fatalf("expected arm64 fallback version 0.4.0, got %+v", arm)
	}

	fbsdAmd := FormatCoreInstallInfo("FreeBSD amd64\n", "0.4.0")
	if fbsdAmd.OS != "freebsd" || fbsdAmd.Arch != "amd64" {
		t.Fatalf("expected freebsd/amd64, got %+v", fbsdAmd)
	}
	if !strings.Contains(fbsdAmd.InstallCmd, "fetch -o crolendar-core_0.4.0_freebsd_amd64.tar.gz") ||
		!strings.Contains(fbsdAmd.InstallCmd, "sha256sum -c -") ||
		!strings.Contains(fbsdAmd.InboxInstallCmd, "fetch -o crolendar-inbox_0.4.0_freebsd_amd64.tar.gz") {
		t.Fatalf("unexpected FreeBSD install cmd: core=%q inbox=%q", fbsdAmd.InstallCmd, fbsdAmd.InboxInstallCmd)
	}
	fbsdArm := FormatCoreInstallInfo("FreeBSD arm64", "0.4.0")
	if fbsdArm.OS != "freebsd" || fbsdArm.Arch != "arm64" || !strings.Contains(fbsdArm.InstallCmd, "crolendar-core_0.4.0_freebsd_arm64.tar.gz") {
		t.Fatalf("unexpected FreeBSD arm64 install info: %+v", fbsdArm)
	}

	mac := FormatCoreInstallInfo("Darwin arm64", "0.1.0")
	if mac.InstallCmd != "" || !strings.Contains(mac.Note, "go install") {
		t.Fatalf("expected unsupported note for Darwin, got %+v", mac)
	}
}

func TestAuditR2_F2_DetectRemoteArchEnforcesUpdateHostKeysNo(t *testing.T) {
	var gotName string
	var gotArgs []string
	info := detectRemoteArchWithRunner(context.Background(), "prod-1", "0.4.0", func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, int, error) {
		gotName = name
		gotArgs = append([]string(nil), args...)
		return []byte("Linux x86_64\n"), nil, 0, nil
	})
	if gotName != "ssh" {
		t.Fatalf("expected ssh binary, got %q", gotName)
	}
	joined := strings.Join(gotArgs, " ")
	for _, want := range []string{"BatchMode=yes", "StrictHostKeyChecking=yes", "UpdateHostKeys=no", "PermitLocalCommand=no", "-- prod-1"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("F2: detectRemoteArch missing %q in argv: %v", want, gotArgs)
		}
	}
	if info.OS != "linux" || info.Arch != "amd64" {
		t.Fatalf("expected linux/amd64 arch info, got %+v", info)
	}
	// Also assert PermitLocalCommand=no and IdentitiesOnly=yes on interactive onboarding builders.
	copyCmd, err := BuildCopyIDCmd("ops@192.168.1.50", "/home/jvm/.ssh/id_ed25519.pub")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(copyCmd.Args, " "), "PermitLocalCommand=no") ||
		!strings.Contains(strings.Join(copyCmd.Args, " "), "IdentitiesOnly=yes") {
		t.Fatalf("expected PermitLocalCommand=no and IdentitiesOnly=yes in BuildCopyIDCmd: %v", copyCmd.Args)
	}
	interCmd, err := BuildInteractiveHostKeyCmd("ops@192.168.1.50")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(interCmd.Args, " "), "PermitLocalCommand=no") {
		t.Fatalf("expected PermitLocalCommand=no in BuildInteractiveHostKeyCmd: %v", interCmd.Args)
	}
}

func TestPhase5_Item4_BuildCopyIDCmdRefusesEmptyKeyAndEnforcesIdentitiesOnly(t *testing.T) {
	if _, err := BuildCopyIDCmd("ops@192.168.1.50", ""); err == nil {
		t.Fatal("expected BuildCopyIDCmd to refuse empty pubKeyPath (offer-all disabled)")
	}
	cmd, err := BuildCopyIDCmd("ops@192.168.1.50", "/home/jvm/.ssh/id_ed25519.pub")
	if err != nil {
		t.Fatalf("BuildCopyIDCmd(explicit key) failed: %v", err)
	}
	joined := strings.Join(cmd.Args, " ")
	if !strings.Contains(joined, "-o IdentitiesOnly=yes") {
		t.Fatalf("expected -o IdentitiesOnly=yes in BuildCopyIDCmd args, got %v", cmd.Args)
	}
	iCount := 0
	for _, a := range cmd.Args {
		if a == "-i" {
			iCount++
		}
	}
	if iCount != 1 {
		t.Fatalf("expected exactly one -i flag in BuildCopyIDCmd args, got %d (%v)", iCount, cmd.Args)
	}
}

func TestPhase5_Item4_InspectLocalKeysMultiIdentityCanariesAndPrepareCopyID(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Real-shape base64 SSH public key blobs (51 bytes -> 68 base64 chars each).
	makeBlob := func(tag byte) string {
		raw := make([]byte, 51)
		copy(raw, []byte{0, 0, 0, 11})
		copy(raw[4:], []byte("ssh-ed25519"))
		copy(raw[15:], []byte{0, 0, 0, 32})
		for i := 19; i < 51; i++ {
			raw[i] = tag
		}
		return base64.StdEncoding.EncodeToString(raw)
	}
	blob1 := makeBlob(1)
	blob2 := makeBlob(2)
	blob3 := makeBlob(3)
	blob4 := makeBlob(4)
	blob5 := makeBlob(5)
	blobFile := makeBlob(6)

	// Put blob1 on disk as ~/.ssh/id_ed25519.pub (dedupes with agent key 1) and blobFile as ~/.ssh/id_ecdsa.pub.
	edPub := filepath.Join(sshDir, "id_ed25519.pub")
	if err := os.WriteFile(edPub, []byte("ssh-ed25519 "+blob1+" ops@workstation\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileOnlyPub := filepath.Join(sshDir, "id_ecdsa.pub")
	if err := os.WriteFile(fileOnlyPub, []byte("ssh-ed25519 "+blobFile+" alice.smith@corp-mbp\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Real-shape ssh-add -L output with honest key + 5-shape canary comments.
	agentOutput := strings.Join([]string{
		"ssh-ed25519 " + blob1 + " ops@workstation",
		"ssh-ed25519 " + blob2 + " ghp_AgentPrefCanary111",
		"ssh-ed25519 " + blob3 + " com.example.sk-AgentEmbCanary222@host",
		"ssh-ed25519 " + blob4 + " deploy token AgentSpcCanary333",
		"ssh-ed25519 " + blob5 + " api_key=ghp_AgentKVCanary444",
	}, "\n") + "\n"

	var keygenSawCanary bool
	runner := func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, int, error) {
		switch name {
		case "ssh-add":
			return []byte(agentOutput), nil, 0, nil
		case "ssh-keygen":
			// Verify comment was stripped before calling ssh-keygen -lf -.
			for _, c := range []string{"AgentPrefCanary111", "AgentEmbCanary222", "AgentSpcCanary333", "AgentKVCanary444"} {
				if strings.Contains(string(stdin), c) {
					keygenSawCanary = true
				}
			}
			return []byte("256 SHA256:FakeKeygenFP1234567890123456789012345678901 no comment (ED25519)\n"), nil, 0, nil
		case "ssh":
			return []byte("hostname 192.168.1.50\nport 22\n"), nil, 0, nil
		default:
			return nil, nil, 1, errors.New("unexpected binary " + name)
		}
	}

	info := inspectLocalKeysWithRunner(context.Background(), "ops@192.168.1.50", runner)
	if keygenSawCanary {
		t.Fatal("ssh-keygen -lf - must never receive untrusted key comments")
	}
	if !info.HasAgentKeys || len(info.Keys) != 6 {
		t.Fatalf("expected 6 deduplicated keys (5 agent + 1 file-only), got hasAgent=%v len=%d", info.HasAgentKeys, len(info.Keys))
	}
	if info.Keys[0].Source != "file+ssh-agent" || info.Keys[0].PubKeyPath != edPub || info.Keys[0].Comment != "ops@workstation" {
		t.Fatalf("expected first key merged as file+ssh-agent with honest comment, got %+v", info.Keys[0])
	}
	if info.Keys[5].Source != "file" || info.Keys[5].Comment != "alice.smith@corp-mbp" {
		t.Fatalf("expected file-only honest comment preserved, got %+v", info.Keys[5])
	}
	// Verify all canary comments were redacted on DisplayLine() and struct fields.
	for _, k := range info.Keys {
		disp := k.DisplayLine()
		for _, c := range []string{"AgentPrefCanary111", "AgentEmbCanary222", "AgentSpcCanary333", "AgentKVCanary444"} {
			if strings.Contains(disp, c) || strings.Contains(k.Comment, c) || strings.Contains(k.PublicKeyLine, c) {
				t.Fatalf("SSH key candidate leaked canary %q in %+v / %q", c, k, disp)
			}
		}
	}

	// Agent-only key -> PrepareCopyIDCmd writes single public blob to temp 0600 file (comment stripped),
	// passes exactly one -i and -o IdentitiesOnly=yes, and cleanup removes it.
	cmd, cleanup, err := PrepareCopyIDCmd("ops@192.168.1.50", info.Keys[1])
	if err != nil {
		t.Fatalf("PrepareCopyIDCmd(agent-only) failed: %v", err)
	}
	var tmpPub string
	iCount := 0
	for idx, a := range cmd.Args {
		if a == "-i" && idx+1 < len(cmd.Args) {
			iCount++
			tmpPub = cmd.Args[idx+1]
		}
	}
	if iCount != 1 || tmpPub == "" || !strings.Contains(strings.Join(cmd.Args, " "), "-o IdentitiesOnly=yes") || !strings.Contains(strings.Join(cmd.Args, " "), " -f ") {
		t.Fatalf("PrepareCopyIDCmd(agent-only) missing -f, single -i, or IdentitiesOnly=yes: %v", cmd.Args)
	}
	// File-backed local key must NOT pass -f (its sibling private key is on disk).
	cmdFile, cleanupFile, err := PrepareCopyIDCmd("ops@192.168.1.50", info.Keys[0])
	if err != nil {
		t.Fatalf("PrepareCopyIDCmd(file-backed) failed: %v", err)
	}
	cleanupFile()
	if strings.Contains(" "+strings.Join(cmdFile.Args, " ")+" ", " -f ") {
		t.Fatalf("PrepareCopyIDCmd(file-backed) should not pass -f: %v", cmdFile.Args)
	}
	rawTmp, err := os.ReadFile(tmpPub)
	if err != nil {
		t.Fatalf("expected temp pub key file to exist before cleanup: %v", err)
	}
	if strings.Contains(string(rawTmp), "AgentPrefCanary111") || !strings.Contains(string(rawTmp), blob2) {
		t.Fatalf("unexpected temp pub key content: %q", string(rawTmp))
	}
	cleanup()
	if _, err := os.Stat(tmpPub); !os.IsNotExist(err) {
		t.Fatalf("expected cleanup to remove temp pub key file %q", tmpPub)
	}

	// Zero-keys fail closed.
	emptyInfo := LocalKeyInfo{HasAgentKeys: true} // no enumerated Keys and no PubKeyPath
	if emptyInfo.HasAnyKey() {
		t.Fatal("HasAnyKey must return false when no selectable candidate was enumerated")
	}
	if _, _, err := PrepareCopyIDCmd("ops@192.168.1.50", LocalKeyCandidate{}); err == nil {
		t.Fatal("PrepareCopyIDCmd must fail closed on empty LocalKeyCandidate")
	}
}
