package tetragonvm

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/tetragon"
	"github.com/tehmaze/bpf/tetragon/lint"
)

// TestLintUSDTOracle lints the recorded USDT cases with the helper as the binary
// of their probes. What the agent refuses because of the binary is an error of
// lint, and lint finds nothing in a policy that the agent loaded, except an
// argument that the agent read as 0.
func TestLintUSDTOracle(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the helper")
	}

	for arch, root := range map[string]string{"amd64": "oracle", "arm64": "oracle-arm64"} {
		cases, err := filepath.Glob(filepath.Join("../../../tetragon/testdata", root, "v*/usdt-*/policy.yaml"))
		if err != nil || len(cases) == 0 {
			t.Fatalf("no recorded USDT cases for %s: %v", arch, err)
		}

		b, err := BuildFor(t.Context(), arch, "..", t.TempDir())
		if err != nil {
			t.Fatal(err)
		}

		helper, err := os.Open(b.Helper)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = helper.Close() }()

		for _, file := range cases {
			dir := filepath.Dir(file)
			rel := filepath.Base(filepath.Dir(dir))

			t.Run(arch+"/"+rel+"/"+filepath.Base(dir), func(t *testing.T) {
				_, err := os.Stat(filepath.Join(dir, "refusal.txt"))
				refused := err == nil

				ps, err := tetragon.ParseFile(file, tetragon.ParseOptions{Release: tetragon.Release(rel)})
				if err != nil {
					if !refused {
						t.Errorf("the agent loaded the policy: %v", err)
					}

					return
				}

				found := false

				for _, f := range lint.Lint(ps, nil, nil, lint.LintOptions{Binaries: map[string]io.ReaderAt{"/usr/bin/tvw": helper}}) {
					found = true

					if !refused && !strings.Contains(f.Message, "as 0") {
						t.Errorf("the agent loaded the policy: %s: %s", f.Severity, f.Message)
					}
				}

				if refused && !found {
					t.Error("the agent refused the policy, and lint finds nothing")
				}
			})
		}
	}
}
