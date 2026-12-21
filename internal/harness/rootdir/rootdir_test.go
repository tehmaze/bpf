package rootdir

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHarness(t *testing.T) {
	if got, want := Harness("/src"), filepath.Join("/src", "internal", "harness"); got != want {
		t.Errorf("Harness(/src) = %q, want %q", got, want)
	}

	// The working directory of this test is internal/harness/rootdir: not the
	// checkout's root, so the go command runs where it is.
	if got := Harness(""); got != "" {
		t.Errorf("Harness(\"\") in rootdir = %q, want \"\"", got)
	}

	t.Chdir(filepath.Join("..", "..", ".."))

	dir := Harness("")
	if dir != filepath.Join("internal", "harness") {
		t.Fatalf("Harness(\"\") at the checkout's root = %q", dir)
	}

	if _, err := os.Stat(filepath.Join(dir, "go.mod")); err != nil {
		t.Error(err)
	}
}
