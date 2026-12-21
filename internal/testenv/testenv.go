package testenv

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Data returns the path of a test data file or directory, given as elements
// relative to the package directory of the calling test (the working directory
// of the test binary). The elements are joined as filepath.Join does, so a
// leading ".." reaches data kept outside the package.
//
// When the path does not exist, Data skips the test if the tests run from a
// module download, and fails it otherwise.
func Data(t testing.TB, elem ...string) string {
	t.Helper()

	path := filepath.Join(elem...)

	if _, err := os.Stat(path); err == nil {
		return path
	} else if !os.IsNotExist(err) {
		t.Fatalf("test data %s: %v", path, err)
	}

	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("test data %s is missing and the working directory is unknown: %v", path, err)
	}

	if InModuleDownload(wd) {
		t.Skipf("test data %s is not part of the module download", path)
	}

	t.Fatalf("test data %s is missing", path)

	return path
}

// Main runs the tests of a package that reads test data; call it from the
// package's TestMain. In a module download the test data was left out, so
// Main skips every test of the package and exits successfully. Anywhere else
// it runs them, and a test whose data is missing fails.
func Main(m *testing.M) {
	if wd, err := os.Getwd(); err == nil && InModuleDownload(wd) {
		fmt.Fprintln(os.Stderr, "testenv: test data is not part of the module download; skipping the tests of this package")
		os.Exit(0)
	}

	os.Exit(m.Run())
}

// InModuleDownload reports whether dir lies in a module that was downloaded
// to the module cache. The Go tool stores a downloaded module in a directory
// named path@version, so the check looks for an @ in the name of the
// directory that holds the closest go.mod file above dir.
func InModuleDownload(dir string) bool {
	root, ok := moduleRoot(dir)
	if !ok {
		return false
	}

	return strings.Contains(filepath.Base(root), "@")
}

// moduleRoot returns the closest directory at or above dir with a go.mod file.
func moduleRoot(dir string) (string, bool) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", false
	}

	for {
		if st, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil && !st.IsDir() {
			return dir, true
		}

		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}

		dir = parent
	}
}

// SkipUnderRace skips a slow, single-goroutine test when the race detector is
// on. Such a test checks thousands of results against recorded ones, which
// the race detector slows down several times without anything to find. The
// test still runs in every build without -race, as in the coverage and
// 32-bit jobs of CI.
func SkipUnderRace(t testing.TB) {
	t.Helper()
	if race {
		t.Skip("slow single-goroutine test; it runs without -race")
	}
}
