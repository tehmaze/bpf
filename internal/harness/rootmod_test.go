package harness

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// harnessModule is this module's path, which the library's go.mod must never
// name: users of the library would then download the harness.
const harnessModule = "github.com/tehmaze/bpf/internal/harness"

// TestRootModuleDoesNotNameTheHarness checks the library's go.mod: no require,
// replace or other directive may name this module.
func TestRootModuleDoesNotNameTheHarness(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(data), "module github.com/tehmaze/bpf\n") {
		t.Fatal("../../go.mod is not the go.mod of github.com/tehmaze/bpf")
	}

	for i, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, harnessModule) {
			t.Errorf("go.mod:%d names the harness module: %s", i+1, strings.TrimSpace(line))
		}
	}
}
