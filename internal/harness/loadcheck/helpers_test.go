package loadcheck_test

import (
	"os"
	"path/filepath"
)

// repoPath returns the path of a file of the module, given relative to the
// repository root. Tests normally run in the package directory, so the root
// is "../../..", but a test binary built with go test -c and run elsewhere (in a VM)
// finds it through LOADCHECK_ROOT.
func repoPath(rel ...string) string {
	root := os.Getenv("LOADCHECK_ROOT")
	if root == "" {
		root = filepath.Join("..", "..", "..")
	}
	return filepath.Join(append([]string{root}, rel...)...)
}
