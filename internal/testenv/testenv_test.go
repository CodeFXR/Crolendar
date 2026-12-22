package testenv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditFix_R1_EveryTestPackageUsesIsolatedTestMain(t *testing.T) {
	// Walk repository root (two levels up from internal/testenv) and verify every
	// package containing *_test.go files declares a TestMain calling RunIsolatedXDG.
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	pkgHasTests := make(map[string]bool)
	pkgHasGuard := make(map[string]bool)
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "site" || base == "docs" || base == "scripts" || base == "threat-model" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		dir := filepath.Dir(path)
		rel, err := filepath.Rel(root, dir)
		if err != nil {
			return err
		}
		if filepath.ToSlash(rel) == "internal/testenv" {
			return nil
		}
		pkgHasTests[rel] = true
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), "testenv.RunIsolatedXDG") {
			pkgHasGuard[rel] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgHasTests) < 9 {
		t.Fatalf("R-1: expected at least 9 test packages, found %d: %v", len(pkgHasTests), pkgHasTests)
	}
	for pkg := range pkgHasTests {
		if !pkgHasGuard[pkg] {
			t.Errorf("R-1: test package %q has *_test.go files but no TestMain calling testenv.RunIsolatedXDG", pkg)
		}
	}
}
