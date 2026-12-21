package harness

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestNoTestDataInModuleDownload walks the library's module as the Go tool
// zips it for a download, and fails on every file under a testdata
// directory. The Go tool leaves out a directory with a go.mod of its own, so a
// testdata tree stays out of the download only when it has one.
func TestNoTestDataInModuleDownload(t *testing.T) {
	root := filepath.Join("..", "..")

	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatal(err)
	}

	var found []string

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if !d.IsDir() {
			if inTestdata(root, path) {
				found = append(found, path)
			}

			return nil
		}

		if path == root {
			return nil
		}

		// Not in a download: hidden directories (.git, editor and worktree
		// state), vendor, build output and node packages.
		switch name := d.Name(); {
		case name[0] == '.', name == "vendor", name == "node_modules":
			return filepath.SkipDir
		case filepath.Dir(path) == root && (name == "build" || name == "dist"):
			return filepath.SkipDir
		}

		// A nested module, this harness included, is left out of the zip.
		if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
			return filepath.SkipDir
		}

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, p := range found {
		rel, _ := filepath.Rel(root, p)
		t.Errorf("%s is test data in the module download: give its testdata tree a go.mod", rel)
	}
}

// inTestdata reports whether path, below root, lies in a directory named
// testdata.
func inTestdata(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}

	for dir := filepath.Dir(rel); dir != "."; dir = filepath.Dir(dir) {
		if filepath.Base(dir) == "testdata" {
			return true
		}
	}

	return false
}
