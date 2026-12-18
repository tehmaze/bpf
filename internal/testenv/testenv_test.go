package testenv

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// recorder stands in for a test: Fatalf and Skipf record the outcome and stop
// the caller as the real ones do.
type recorder struct {
	testing.TB

	failed  string
	skipped string
}

type stop struct{}

func (r *recorder) Helper() {}

func (r *recorder) Fatalf(format string, args ...any) {
	r.failed = sprint(format, args...)

	panic(stop{})
}

func (r *recorder) Skipf(format string, args ...any) {
	r.skipped = sprint(format, args...)

	panic(stop{})
}

func sprint(format string, args ...any) string {
	return strings.TrimSpace(fmt.Sprintf(format, args...))
}

// run calls Data on a recorder and returns the path and the recorder.
func run(t *testing.T, elem ...string) (string, *recorder) {
	t.Helper()

	r := &recorder{TB: t}

	var path string

	func() {
		defer func() {
			if v := recover(); v != nil {
				if _, ok := v.(stop); !ok {
					panic(v)
				}
			}
		}()

		path = Data(r, elem...)
	}()

	return path, r
}

// module makes a directory named name with a go.mod file and a package
// directory in it, and makes the package directory the working directory.
func module(t *testing.T, name string) string {
	t.Helper()

	root := filepath.Join(t.TempDir(), name)
	pkg := filepath.Join(root, "pkg", "sub")

	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module m\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Chdir(pkg)

	return pkg
}

func TestDataPresent(t *testing.T) {
	pkg := module(t, "bpf")

	if err := os.MkdirAll(filepath.Join(pkg, "testdata"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(pkg, "testdata", "a.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	for _, elem := range [][]string{{"testdata"}, {"testdata", "a.txt"}, {"testdata/a.txt"}} {
		path, r := run(t, elem...)
		if r.failed != "" || r.skipped != "" {
			t.Errorf("Data(%q): failed %q, skipped %q", elem, r.failed, r.skipped)
		}

		if want := filepath.Join(elem...); path != want {
			t.Errorf("Data(%q) = %q, want %q", elem, path, want)
		}
	}
}

func TestDataMissingInCheckout(t *testing.T) {
	for _, name := range []string{"bpf", "go-bpf", "bpf-v1"} {
		module(t, name)

		_, r := run(t, "testdata", "gone")
		if r.skipped != "" {
			t.Errorf("%s: skipped in a checkout: %s", name, r.skipped)
		}

		if !strings.Contains(r.failed, filepath.Join("testdata", "gone")) {
			t.Errorf("%s: failure %q does not name the missing path", name, r.failed)
		}
	}
}

func TestDataMissingInDownload(t *testing.T) {
	module(t, "bpf@v0.0.0-test")

	_, r := run(t, "..", "testdata", "gone")
	if r.failed != "" {
		t.Errorf("failed in a module download: %s", r.failed)
	}

	if !strings.Contains(r.skipped, "module download") || !strings.Contains(r.skipped, "gone") {
		t.Errorf("skip message %q", r.skipped)
	}
}

func TestInModuleDownload(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"bpf", false},
		{"bpf@v1.2.3", true},
		{"bpf@v0.0.0-20260102030405-abcdef123456", true},
	} {
		pkg := module(t, tc.name)

		if got := InModuleDownload(pkg); got != tc.want {
			t.Errorf("InModuleDownload in %s = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestInModuleDownloadWithoutModule(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "x@y")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	// No go.mod above: the check does not guess from the temp directory
	// path, unless an ancestor of the temp directory holds a go.mod.
	if _, ok := moduleRoot(dir); ok {
		t.Skip("an ancestor of the temp directory holds a go.mod file")
	}

	if InModuleDownload(dir) {
		t.Error("a directory without a module reports a download")
	}
}
