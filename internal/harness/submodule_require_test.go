package harness

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// coreModulePath is the path of the repository's core module. A submodule that
// uses the core module keeps a replace directive so local builds resolve it
// from the checkout, but its require must still name a published version: Go
// ignores a dependency's replace directives, so a consumer that runs "go get"
// on the submodule resolves the require as written, and a require of the
// v0.0.0 placeholder fails with "unknown revision".
const coreModulePath = "github.com/tehmaze/bpf"

// TestSubmodulesRequireAPublishedCore walks the checkout and checks every
// submodule that replaces the core module: its require of the core module must
// name a published version, not a v0.0.0 placeholder. Modules under an
// internal, testdata or schematest directory are left out, because nothing
// outside the repository imports them and their placeholder require reaches no
// consumer.
func TestSubmodulesRequireAPublishedCore(t *testing.T) {
	root := filepath.Join("..", "..")

	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "module "+coreModulePath+"\n") {
		t.Fatalf("%s is not the go.mod of %s", filepath.Join(root, "go.mod"), coreModulePath)
	}

	var checked int
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// Skip dot directories such as .git and .claude; the latter holds
			// other worktrees, each a full copy of the tree.
			if path != root && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() != "go.mod" {
			return nil
		}

		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		if rel == "." || excludedSubmodule(rel) {
			return nil // the core module itself, or an internal/test module
		}

		gomod, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !replacesCore(gomod) {
			return nil
		}

		checked++
		switch v := coreRequire(gomod); {
		case v == "":
			t.Errorf("%s replaces %s but requires no version of it", filepath.Join(rel, "go.mod"), coreModulePath)
		case strings.HasPrefix(v, "v0.0.0"):
			t.Errorf("%s requires %s %s, a placeholder a consumer cannot resolve; pin a published pseudo-version", filepath.Join(rel, "go.mod"), coreModulePath, v)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked == 0 {
		t.Fatalf("no publishable submodule replaces %s; the walk or the exclude rule is broken", coreModulePath)
	}
}

// excludedSubmodule reports whether the submodule at the checkout-relative
// directory rel is an internal or test module that nothing outside the
// repository imports, so its require of the core module need not be published.
func excludedSubmodule(rel string) bool {
	for _, p := range strings.Split(filepath.ToSlash(rel), "/") {
		switch p {
		case "internal", "testdata", "schematest":
			return true
		}
	}
	return false
}

// replacesCore reports whether the go.mod has a replace directive for the core
// module.
func replacesCore(gomod []byte) bool {
	for _, line := range strings.Split(string(gomod), "\n") {
		if f := strings.Fields(line); len(f) >= 3 && f[0] == "replace" && f[1] == coreModulePath && f[2] == "=>" {
			return true
		}
	}
	return false
}

// coreRequire returns the version the go.mod requires of the core module, or
// the empty string when it requires none. It skips the replace directive and
// the requires of the core module's own submodules.
func coreRequire(gomod []byte) string {
	for _, line := range strings.Split(string(gomod), "\n") {
		if strings.Contains(line, "=>") {
			continue
		}
		switch f := strings.Fields(line); {
		case len(f) >= 3 && f[0] == "require" && f[1] == coreModulePath && strings.HasPrefix(f[2], "v"):
			return f[2]
		case len(f) >= 2 && f[0] == coreModulePath && strings.HasPrefix(f[1], "v"):
			return f[1]
		}
	}
	return ""
}
