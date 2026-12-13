package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestEmbeddedSkillMatchesRepoFile(t *testing.T) {
	diskBytes, err := os.ReadFile(filepath.Join("..", "..", "skills", "crolendar", "SKILL.md"))
	if err != nil {
		t.Fatalf("read repo skills/crolendar/SKILL.md: %v", err)
	}
	if !bytes.Equal(embeddedSkillMD, diskBytes) {
		t.Fatalf("embedded SKILL.md (%d bytes) differs from repo skills/crolendar/SKILL.md (%d bytes)", len(embeddedSkillMD), len(diskBytes))
	}
	if !strings.Contains(string(embeddedSkillMD), "## Agents Must Never") {
		t.Fatalf("expected embedded SKILL.md to carry the restrained Agents Must Never section")
	}
}

func TestSkillInstallFreshHomeIdempotencyConflictAndForce(t *testing.T) {
	home := t.TempDir()
	homeFn := func() (string, error) { return home, nil }

	var out, errOut bytes.Buffer
	rc := runSkillSubcommandIO([]string{"install"}, "0.1.0", homeFn, &out, &errOut)
	if rc != 0 {
		t.Fatalf("first install failed rc=%d stderr=%q", rc, errOut.String())
	}

	dest := filepath.Join(home, ".agents", "skills", "crolendar", "SKILL.md")
	if !strings.Contains(out.String(), "installed: "+dest) {
		t.Fatalf("expected installed message for %s, got stdout=%q", dest, out.String())
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read installed SKILL.md: %v", err)
	}
	want := renderInstalledSkill(embeddedSkillMD, "0.1.0")
	if !bytes.Equal(got, want) {
		t.Fatalf("installed SKILL.md content mismatch")
	}
	if !strings.Contains(string(got), "<!-- crolendar-skill-version: 0.1.0 -->") {
		t.Fatalf("expected version stamp in installed SKILL.md")
	}
	if !bytes.HasPrefix(got, embeddedSkillMD) {
		t.Fatalf("expected installed SKILL.md to match embedded SKILL.md byte-for-byte before version stamp")
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(dest)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o644 {
			t.Fatalf("expected file mode 0644, got %04o", st.Mode().Perm())
		}
		dirSt, err := os.Stat(filepath.Dir(dest))
		if err != nil {
			t.Fatal(err)
		}
		if dirSt.Mode().Perm()&0o022 != 0 {
			t.Fatalf("expected non-group/world-writable skill dir, got %04o", dirSt.Mode().Perm())
		}
	}

	// Second run must be an idempotent no-op.
	out.Reset()
	errOut.Reset()
	rc = runSkillSubcommandIO([]string{"install"}, "0.1.0", homeFn, &out, &errOut)
	if rc != 0 {
		t.Fatalf("second install failed rc=%d stderr=%q", rc, errOut.String())
	}
	if !strings.Contains(out.String(), "unchanged: "+dest) {
		t.Fatalf("expected unchanged on second run, got stdout=%q", out.String())
	}

	// Hand-edit destination: must refuse without --force and name exact path.
	customContent := []byte("# hand edited skill\n")
	if err := os.WriteFile(dest, customContent, 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	rc = runSkillSubcommandIO([]string{"install"}, "0.1.0", homeFn, &out, &errOut)
	if rc == 0 {
		t.Fatalf("expected refusal when destination differs without --force")
	}
	if !strings.Contains(errOut.String(), dest) || !strings.Contains(errOut.String(), "--force") {
		t.Fatalf("expected error naming %s and --force, got %q", dest, errOut.String())
	}
	stillCustom, _ := os.ReadFile(dest)
	if !bytes.Equal(stillCustom, customContent) {
		t.Fatalf("refused install modified existing file")
	}

	// Re-run with --force: overwrites cleanly.
	out.Reset()
	errOut.Reset()
	rc = runSkillSubcommandIO([]string{"install", "--force"}, "0.1.0", homeFn, &out, &errOut)
	if rc != 0 {
		t.Fatalf("forced install failed rc=%d stderr=%q", rc, errOut.String())
	}
	if !strings.Contains(out.String(), "overwritten: "+dest) {
		t.Fatalf("expected overwritten message, got stdout=%q", out.String())
	}
	restored, _ := os.ReadFile(dest)
	if !bytes.Equal(restored, want) {
		t.Fatalf("forced install did not write expected content")
	}
}

func TestSkillInstallMultipleAgentRootsAllOrNothingAndSymlinkSkip(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	homeFn := func() (string, error) { return home, nil }

	if err := os.Mkdir(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, ".gemini"), 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		// Symlinked agent root should be skipped with a warning, never followed outside HOME.
		if err := os.Symlink(outside, filepath.Join(home, ".codex")); err != nil {
			t.Fatal(err)
		}
	}

	var out, errOut bytes.Buffer
	rc := runSkillSubcommandIO([]string{"install"}, "0.1.0", homeFn, &out, &errOut)
	if rc != 0 {
		t.Fatalf("multi-root install failed rc=%d stderr=%q", rc, errOut.String())
	}
	claudeDest := filepath.Join(home, ".claude", "skills", "crolendar", "SKILL.md")
	geminiDest := filepath.Join(home, ".gemini", "skills", "crolendar", "SKILL.md")
	for _, p := range []string{claudeDest, geminiDest} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected %s installed: %v", p, err)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "skills", "crolendar", "SKILL.md")); !os.IsNotExist(err) {
		t.Fatalf("symlinked .codex root was traversed outside HOME")
	}

	// All-or-nothing check: bump version so both differ, modify gemini only? Actually with version 0.2.0
	// BOTH differ; verify neither is mutated without --force.
	out.Reset()
	errOut.Reset()
	rc = runSkillSubcommandIO([]string{"install"}, "0.2.0", homeFn, &out, &errOut)
	if rc == 0 {
		t.Fatalf("expected refusal when version stamp differs without --force")
	}
	gotClaude, _ := os.ReadFile(claudeDest)
	if !strings.Contains(string(gotClaude), "0.1.0") {
		t.Fatalf("expected claude SKILL.md untouched on refused multi-target install")
	}
}

func TestSkillInstallExplicitDirSymlinkRefusalAndScopeFence(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	homeFn := func() (string, error) { return base, nil }

	// 1. --dir <custom> writes <custom>/crolendar/SKILL.md
	custom := filepath.Join(base, "my-skills")
	var out, errOut bytes.Buffer
	rc := runSkillSubcommandIO([]string{"install", "--dir", custom}, "0.1.0", homeFn, &out, &errOut)
	if rc != 0 {
		t.Fatalf("--dir install failed rc=%d stderr=%q", rc, errOut.String())
	}
	dest := filepath.Join(custom, "crolendar", "SKILL.md")
	if _, err := os.Stat(dest); err != nil {
		t.Fatalf("expected %s to exist: %v", dest, err)
	}

	// 2. --dir <custom>/crolendar does not double-nest crolendar/crolendar
	out.Reset()
	errOut.Reset()
	rc = runSkillSubcommandIO([]string{"install", "--dir", filepath.Join(custom, "crolendar")}, "0.1.0", homeFn, &out, &errOut)
	if rc != 0 || !strings.Contains(out.String(), "unchanged: "+dest) {
		t.Fatalf("expected --dir .../crolendar to target %s unchanged, rc=%d out=%q err=%q", dest, rc, out.String(), errOut.String())
	}

	if runtime.GOOS != "windows" {
		// 3. Symlinked --dir (even when target already contains crolendar/) must be refused.
		if err := os.Mkdir(filepath.Join(outside, "crolendar"), 0o755); err != nil {
			t.Fatal(err)
		}
		symDir := filepath.Join(base, "sym-skills")
		if err := os.Symlink(outside, symDir); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errOut.Reset()
		rc = runSkillSubcommandIO([]string{"install", "--dir", symDir}, "0.1.0", homeFn, &out, &errOut)
		if rc == 0 || !strings.Contains(errOut.String(), "symlink") {
			t.Fatalf("expected symlinked --dir refused, rc=%d err=%q", rc, errOut.String())
		}

		// 4. Symlinked SKILL.md destination must be refused even with --force.
		symFileDir := filepath.Join(base, "sym-file-skills", "crolendar")
		if err := os.MkdirAll(symFileDir, 0o755); err != nil {
			t.Fatal(err)
		}
		outsideFile := filepath.Join(outside, "target.md")
		if err := os.WriteFile(outsideFile, []byte("keep"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideFile, filepath.Join(symFileDir, "SKILL.md")); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errOut.Reset()
		rc = runSkillSubcommandIO([]string{"install", "--dir", filepath.Join(base, "sym-file-skills"), "--force"}, "0.1.0", homeFn, &out, &errOut)
		if rc == 0 || !strings.Contains(errOut.String(), "symlink") {
			t.Fatalf("expected symlinked SKILL.md refused even with --force, rc=%d err=%q", rc, errOut.String())
		}
		gotOutside, _ := os.ReadFile(outsideFile)
		if string(gotOutside) != "keep" {
			t.Fatalf("outside symlink target was modified: %q", string(gotOutside))
		}
	}

	// 5. Scope fence: unknown subcommands (e.g. uninstall) exit 2.
	out.Reset()
	errOut.Reset()
	if rc := runSkillSubcommandIO([]string{"uninstall"}, "0.1.0", homeFn, &out, &errOut); rc != 2 {
		t.Fatalf("expected exit 2 for unknown skill subcommand, got %d", rc)
	}
}
