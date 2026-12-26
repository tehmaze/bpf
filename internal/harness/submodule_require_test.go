package harness

import (
	"errors"
	"go/build"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// coreModulePath is the path of the repository's core module. In the checkout a
// submodule finds the core module through go.work or a replace directive, but
// its require must still name a published version: a consumer that runs
// "go get" on the submodule resolves the require as written, because Go uses
// neither, and a require of the v0.0.0 placeholder fails with "unknown
// revision".
const coreModulePath = "github.com/tehmaze/bpf"

// TestSubmodulesRequireAPublishedCore checks every published submodule that
// uses the core module: its require must name a published version, not a v0.0.0
// placeholder.
func TestSubmodulesRequireAPublishedCore(t *testing.T) {
	var checked int
	for _, m := range publishedSubmodules(t) {
		v := coreRequire(m.gomod)
		if v == "" {
			if len(directives(m.gomod, "replace")) > 0 {
				t.Errorf("%s/go.mod has a replace directive but requires no version of %s", m.dir, coreModulePath)
			}
			continue
		}

		checked++
		if strings.HasPrefix(v, "v0.0.0") {
			t.Errorf("%s/go.mod requires %s %s, a placeholder a consumer cannot resolve; pin a published version", m.dir, coreModulePath, v)
		}
	}
	if checked == 0 {
		t.Fatalf("no published submodule requires %s; the walk or the exclude rule is broken", coreModulePath)
	}
}

// TestSubmodulesWithCommandsAreInstallable checks every published submodule
// that has a command: "go install module/cmd/name@version" refuses a module
// whose go.mod has a replace or exclude directive.
func TestSubmodulesWithCommandsAreInstallable(t *testing.T) {
	var checked int
	for _, m := range publishedSubmodules(t) {
		if len(m.commands) == 0 {
			continue
		}

		checked++
		for _, name := range []string{"replace", "exclude"} {
			for _, d := range directives(m.gomod, name) {
				t.Errorf("%s/go.mod has the directive %q, so go install refuses its commands %v; use go.work to build against the checkout", m.dir, d, m.commands)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no published submodule has a command; the walk or the exclude rule is broken")
	}
}

// TestDirectives covers the forms a go.mod directive can have.
func TestDirectives(t *testing.T) {
	const gomod = `module example.com/m // replace nothing

require example.com/a v1.0.0

replace example.com/a => ../a // local

replace (
	// a comment
	example.com/b v1.0.0 => example.com/c v1.1.0

	example.com/d => ../d
)

exclude(
	example.com/e v1.0.0
)
`
	for name, want := range map[string][]string{
		"replace": {"replace example.com/a => ../a", "replace example.com/b v1.0.0 => example.com/c v1.1.0", "replace example.com/d => ../d"},
		"exclude": {"exclude example.com/e v1.0.0"},
		"retract": nil,
	} {
		if got := directives([]byte(gomod), name); !slices.Equal(got, want) {
			t.Errorf("directives(%s) = %q, want %q", name, got, want)
		}
	}
}

// submodule is a module of the checkout that is released on its own.
type submodule struct {
	dir      string   // relative to the checkout, with slashes
	gomod    []byte   // contents of go.mod
	commands []string // directories of its main packages, relative to the checkout
}

// publishedSubmodules walks the checkout for the modules other than the core
// module. Modules under an internal, testdata or schematest directory are left
// out, because nothing outside the repository imports them.
func publishedSubmodules(t *testing.T) []*submodule {
	t.Helper()
	root := filepath.Join("..", "..")

	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "module "+coreModulePath+"\n") {
		t.Fatalf("%s is not the go.mod of %s", filepath.Join(root, "go.mod"), coreModulePath)
	}

	var mods []*submodule
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() || path == root {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		// Skip dot directories such as .git and .claude; the latter holds
		// other worktrees, each a full copy of the tree.
		if strings.HasPrefix(d.Name(), ".") || excludedSubmodule(rel) {
			return filepath.SkipDir
		}

		gomod, err := os.ReadFile(filepath.Join(path, "go.mod"))
		switch {
		case err == nil:
			mods = append(mods, &submodule{dir: rel, gomod: gomod})
		case !errors.Is(err, fs.ErrNotExist):
			return err
		}

		// WalkDir goes depth first, so the innermost module that contains the
		// directory is the last one found that does.
		for _, m := range slices.Backward(mods) {
			if rel != m.dir && !strings.HasPrefix(rel, m.dir+"/") {
				continue
			}
			if pkg, err := build.ImportDir(path, 0); err == nil && pkg.IsCommand() {
				m.commands = append(m.commands, rel)
			}
			break
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return mods
}

// excludedSubmodule reports whether the submodule at the checkout-relative
// directory rel, with slashes, is an internal or test module that nothing outside the
// repository imports, so its require of the core module need not be published.
func excludedSubmodule(rel string) bool {
	for _, p := range strings.Split(rel, "/") {
		switch p {
		case "internal", "testdata", "schematest":
			return true
		}
	}
	return false
}

// directives returns the directives of the go.mod with the given name, such as
// replace, one per line and without comments. A block is split into one
// directive for each of its lines.
func directives(gomod []byte, name string) []string {
	var found []string
	block := false
	for _, line := range strings.Split(string(gomod), "\n") {
		line, _, _ = strings.Cut(line, "//")
		line = strings.TrimSpace(line)
		rest, ok := strings.CutPrefix(line, name)
		switch {
		case block && line == ")":
			block = false
		case block && line != "":
			found = append(found, name+" "+line)
		case ok && strings.TrimSpace(rest) == "(":
			block = true
		case ok && strings.HasPrefix(rest, " "):
			found = append(found, line)
		}
	}
	return found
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
