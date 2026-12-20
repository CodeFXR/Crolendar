package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/CodeFXR/Crolendar/internal/core"
	"github.com/CodeFXR/Crolendar/skills"
)

var embeddedSkillMD = skills.CrolendarSkillMD

const (
	skillDirName      = "crolendar"
	skillFileName     = "SKILL.md"
	maxSkillReadBytes = 1 << 20 // 1 MiB
)

// knownAgentSkillRoots lists standard home-relative agent root directories
// searched during `crolendar skill install` when --dir is not specified.
// If none exist under $HOME, installation defaults to ~/.agents/skills/crolendar/SKILL.md.
var knownAgentSkillRoots = []string{
	".agents",
	".claude",
	".gemini",
	".codex",
	".cursor",
}

type skillInstallAction string

const (
	skillActionInstalled   skillInstallAction = "installed"
	skillActionUnchanged   skillInstallAction = "unchanged"
	skillActionOverwritten skillInstallAction = "overwritten"
)

type skillInstallTarget struct {
	rootBase    string   // existing verified non-symlink directory passed to os.OpenRoot
	relDirs     []string // relative directory components beneath rootBase (e.g. [".claude", "skills", "crolendar"])
	displayPath string   // full human-readable destination path for SKILL.md
}

type skillInstallResult struct {
	Path   string
	Action skillInstallAction
}

func renderInstalledSkill(raw []byte, ver string) []byte {
	resolved := strings.TrimSpace(core.ResolveVersion(ver))
	if resolved == "" {
		resolved = "dev"
	}
	var b bytes.Buffer
	b.Grow(len(raw) + 64)
	b.Write(raw)
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "\n<!-- crolendar-skill-version: %s -->\n", core.SanitizeText(resolved))
	return b.Bytes()
}

func hasUnsafeSkillPath(p string) bool {
	if !utf8.ValidString(p) {
		return true
	}
	for _, r := range p {
		if r == 0 || r == '\r' || r == '\n' || core.IsBlockedControlRune(r) {
			return true
		}
	}
	return false
}

func runSkillSubcommand(args []string) int {
	return runSkillSubcommandIO(args, version, os.UserHomeDir, os.Stdout, os.Stderr)
}

func runSkillSubcommandIO(args []string, ver string, homeFn func() (string, error), stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: crolendar skill install [--dir <path>] [--force]")
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprintln(stdout, "usage: crolendar skill install [--dir <path>] [--force]")
		return 0
	case "install":
		return runSkillInstallIO(args[1:], ver, homeFn, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "crolendar skill error: unknown subcommand %q (supported: install)\n", core.SanitizeText(args[0]))
		return 2
	}
}

func runSkillInstallIO(args []string, ver string, homeFn func() (string, error), stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("skill install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dirFlag := fs.String("dir", "", "Explicit skills target directory (installs <dir>/crolendar/SKILL.md, or <dir>/SKILL.md if basename is crolendar)")
	force := fs.Bool("force", false, "Overwrite an existing SKILL.md whose content differs")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "crolendar skill install error: unexpected positional arguments")
		return 2
	}

	results, warnings, err := installEmbeddedSkill(strings.TrimSpace(*dirFlag), *force, ver, homeFn)
	for _, w := range warnings {
		fmt.Fprintf(stderr, "warning: %s\n", core.SanitizeText(w))
	}
	if err != nil {
		fmt.Fprintf(stderr, "crolendar skill install error: %s\n", core.FormatSafeError(err))
		return 1
	}
	for _, r := range results {
		fmt.Fprintf(stdout, "%s: %s\n", r.Action, r.Path)
	}
	return 0
}

func installEmbeddedSkill(explicitDir string, force bool, ver string, homeFn func() (string, error)) ([]skillInstallResult, []string, error) {
	if len(embeddedSkillMD) == 0 {
		return nil, nil, errors.New("embedded SKILL.md is empty")
	}
	rendered := renderInstalledSkill(embeddedSkillMD, ver)

	var targets []skillInstallTarget
	var warnings []string
	var err error

	if explicitDir != "" {
		t, tErr := resolveExplicitSkillTarget(explicitDir)
		if tErr != nil {
			return nil, nil, tErr
		}
		targets = []skillInstallTarget{t}
	} else {
		if homeFn == nil {
			homeFn = os.UserHomeDir
		}
		home, hErr := homeFn()
		if hErr != nil || strings.TrimSpace(home) == "" {
			return nil, nil, fmt.Errorf("cannot resolve user home directory: %w", hErr)
		}
		targets, warnings, err = discoverHomeSkillTargets(home)
		if err != nil {
			return nil, warnings, err
		}
	}

	// Pass 1: validate every target before mutating any file (all-or-nothing on conflicts/symlinks).
	planned := make([]skillInstallAction, len(targets))
	for i, t := range targets {
		action, checkErr := inspectSkillTarget(t, rendered, force)
		if checkErr != nil {
			return nil, warnings, checkErr
		}
		planned[i] = action
	}

	// Pass 2: apply writes cleanly inside pinned os.Root handles.
	results := make([]skillInstallResult, 0, len(targets))
	for i, t := range targets {
		if planned[i] == skillActionUnchanged {
			results = append(results, skillInstallResult{Path: t.displayPath, Action: skillActionUnchanged})
			continue
		}
		if err := writeSkillTarget(t, rendered); err != nil {
			return results, warnings, err
		}
		results = append(results, skillInstallResult{Path: t.displayPath, Action: planned[i]})
	}
	return results, warnings, nil
}

func resolveExplicitSkillTarget(rawDir string) (skillInstallTarget, error) {
	if hasUnsafeSkillPath(rawDir) {
		return skillInstallTarget{}, errors.New("target directory contains invalid control characters")
	}
	absDir, err := filepath.Abs(rawDir)
	if err != nil {
		return skillInstallTarget{}, fmt.Errorf("invalid target directory: %w", err)
	}
	absDir = filepath.Clean(absDir)

	// Walk upward from absDir itself (before appending skillDirName) so an explicit
	// symlinked --dir is always rejected even if its target already contains crolendar/.
	anc := absDir
	var missing []string
	for {
		info, err := os.Lstat(anc)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return skillInstallTarget{}, fmt.Errorf("refusing to traverse symlinked directory %s", anc)
			}
			if !info.IsDir() {
				return skillInstallTarget{}, fmt.Errorf("target path %s is not a directory", anc)
			}
			break
		}
		if !os.IsNotExist(err) {
			return skillInstallTarget{}, fmt.Errorf("cannot inspect %s: %w", anc, err)
		}
		parent := filepath.Dir(anc)
		if parent == anc {
			return skillInstallTarget{}, fmt.Errorf("cannot find existing ancestor directory for %s", absDir)
		}
		missing = append(missing, filepath.Base(anc))
		anc = parent
	}
	// Reverse missing components so they order top-down beneath anc.
	for i, j := 0, len(missing)-1; i < j; i, j = i+1, j-1 {
		missing[i], missing[j] = missing[j], missing[i]
	}
	finalDir := absDir
	if filepath.Base(absDir) != skillDirName {
		missing = append(missing, skillDirName)
		finalDir = filepath.Join(absDir, skillDirName)
	}
	return skillInstallTarget{
		rootBase:    anc,
		relDirs:     missing,
		displayPath: filepath.Join(finalDir, skillFileName),
	}, nil
}

func discoverHomeSkillTargets(home string) ([]skillInstallTarget, []string, error) {
	if hasUnsafeSkillPath(home) {
		return nil, nil, errors.New("home directory contains invalid control characters")
	}
	absHome, err := filepath.Abs(home)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid home directory: %w", err)
	}
	absHome = filepath.Clean(absHome)
	info, err := os.Lstat(absHome)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot inspect home directory %s: %w", absHome, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("refusing to install beneath symlinked home directory %s", absHome)
	}
	if !info.IsDir() {
		return nil, nil, fmt.Errorf("home path %s is not a directory", absHome)
	}

	root, err := os.OpenRoot(absHome)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot open home directory %s: %w", absHome, err)
	}
	defer root.Close()

	var targets []skillInstallTarget
	var warnings []string
	for _, agentRoot := range knownAgentSkillRoots {
		st, err := root.Lstat(agentRoot)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			warnings = append(warnings, fmt.Sprintf("skipping %s: %v", filepath.Join(absHome, agentRoot), err))
			continue
		}
		if st.Mode()&os.ModeSymlink != 0 {
			warnings = append(warnings, fmt.Sprintf("skipping symlinked agent directory %s", filepath.Join(absHome, agentRoot)))
			continue
		}
		if !st.IsDir() {
			continue
		}
		targets = append(targets, skillInstallTarget{
			rootBase:    absHome,
			relDirs:     []string{agentRoot, "skills", skillDirName},
			displayPath: filepath.Join(absHome, agentRoot, "skills", skillDirName, skillFileName),
		})
	}

	if len(targets) == 0 {
		// Default fallback on fresh machines without any pre-existing agent root.
		targets = append(targets, skillInstallTarget{
			rootBase:    absHome,
			relDirs:     []string{".agents", "skills", skillDirName},
			displayPath: filepath.Join(absHome, ".agents", "skills", skillDirName, skillFileName),
		})
	}
	return targets, warnings, nil
}

func inspectSkillTarget(t skillInstallTarget, rendered []byte, force bool) (skillInstallAction, error) {
	root, err := os.OpenRoot(t.rootBase)
	if err != nil {
		return "", fmt.Errorf("cannot open target root %s: %w", t.rootBase, err)
	}
	defer root.Close()

	cur := ""
	allDirsExist := true
	for _, seg := range t.relDirs {
		if cur == "" {
			cur = seg
		} else {
			cur = path.Join(cur, seg)
		}
		info, err := root.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				allDirsExist = false
				break
			}
			return "", fmt.Errorf("cannot inspect %s: %w", filepath.Join(t.rootBase, filepath.FromSlash(cur)), err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing to traverse symlinked directory %s", filepath.Join(t.rootBase, filepath.FromSlash(cur)))
		}
		if !info.IsDir() {
			return "", fmt.Errorf("target path %s is not a directory", filepath.Join(t.rootBase, filepath.FromSlash(cur)))
		}
	}

	if !allDirsExist {
		return skillActionInstalled, nil
	}

	destRel := skillFileName
	if cur != "" {
		destRel = path.Join(cur, skillFileName)
	}
	info, err := root.Lstat(destRel)
	if err != nil {
		if os.IsNotExist(err) {
			return skillActionInstalled, nil
		}
		return "", fmt.Errorf("cannot inspect %s: %w", t.displayPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("refusing to overwrite symlink %s", t.displayPath)
	}
	if info.IsDir() {
		return "", fmt.Errorf("target path %s is a directory", t.displayPath)
	}

	f, err := root.Open(destRel)
	if err != nil {
		return "", fmt.Errorf("cannot read existing %s: %w", t.displayPath, err)
	}
	existing, readErr := io.ReadAll(io.LimitReader(f, maxSkillReadBytes+1))
	_ = f.Close()
	if readErr != nil {
		return "", fmt.Errorf("cannot read existing %s: %w", t.displayPath, readErr)
	}
	if len(existing) <= maxSkillReadBytes && bytes.Equal(existing, rendered) {
		return skillActionUnchanged, nil
	}
	if !force {
		return "", fmt.Errorf("%s already exists with different content (re-run with --force to overwrite)", t.displayPath)
	}
	return skillActionOverwritten, nil
}

func writeSkillTarget(t skillInstallTarget, rendered []byte) error {
	root, err := os.OpenRoot(t.rootBase)
	if err != nil {
		return fmt.Errorf("cannot open target root %s: %w", t.rootBase, err)
	}
	defer root.Close()

	cur := ""
	for _, seg := range t.relDirs {
		if cur == "" {
			cur = seg
		} else {
			cur = path.Join(cur, seg)
		}
		info, err := root.Lstat(cur)
		if err != nil {
			if !os.IsNotExist(err) {
				return fmt.Errorf("cannot inspect %s: %w", filepath.Join(t.rootBase, filepath.FromSlash(cur)), err)
			}
			if mkErr := root.Mkdir(cur, 0o755); mkErr != nil {
				return fmt.Errorf("cannot create directory %s: %w", filepath.Join(t.rootBase, filepath.FromSlash(cur)), mkErr)
			}
			info, err = root.Lstat(cur)
			if err != nil {
				return fmt.Errorf("cannot verify created directory %s: %w", filepath.Join(t.rootBase, filepath.FromSlash(cur)), err)
			}
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to traverse symlinked directory %s", filepath.Join(t.rootBase, filepath.FromSlash(cur)))
		}
		if !info.IsDir() {
			return fmt.Errorf("target path %s is not a directory", filepath.Join(t.rootBase, filepath.FromSlash(cur)))
		}
	}

	destRel := skillFileName
	if cur != "" {
		destRel = path.Join(cur, skillFileName)
	}
	if info, err := root.Lstat(destRel); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %s", t.displayPath)
		}
		if info.IsDir() {
			return fmt.Errorf("target path %s is a directory", t.displayPath)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("cannot inspect %s: %w", t.displayPath, err)
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("cannot generate temp filename: %w", err)
	}
	tmpName := ".SKILL.md.tmp-" + hex.EncodeToString(rnd[:])
	tmpRel := tmpName
	if cur != "" {
		tmpRel = path.Join(cur, tmpName)
	}

	f, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("cannot create temp file for %s: %w", t.displayPath, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmpRel)
		}
	}()

	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		return fmt.Errorf("cannot set permissions on %s: %w", t.displayPath, err)
	}
	if _, err := f.Write(rendered); err != nil {
		_ = f.Close()
		return fmt.Errorf("cannot write %s: %w", t.displayPath, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("cannot sync %s: %w", t.displayPath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("cannot close %s: %w", t.displayPath, err)
	}
	if err := root.Rename(tmpRel, destRel); err != nil {
		return fmt.Errorf("cannot install %s: %w", t.displayPath, err)
	}
	cleanup = false
	return nil
}
