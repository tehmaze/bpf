package tracingpolicy

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzParse checks that Parse never panics, whatever the input.
func FuzzParse(f *testing.F) {
	for _, rel := range []string{"v1.8.0", "v1.7.1"} {
		files, _ := filepath.Glob(filepath.Join("testdata", "tetragon", rel, "*.y*ml"))
		more, _ := filepath.Glob(filepath.Join("testdata", "tetragon", rel, "*", "*.y*ml"))

		for _, p := range append(files, more...) {
			if data, err := os.ReadFile(p); err == nil {
				f.Add(data, rel == "v1.8.0", true)
			}
		}
	}

	bad, _ := filepath.Glob(filepath.Join("testdata", "parse", "*.yaml"))
	for _, p := range bad {
		if data, err := os.ReadFile(p); err == nil {
			f.Add(data, true, false)
		}
	}

	f.Fuzz(func(t *testing.T, data []byte, latest, allow bool) {
		rel := Release("v1.7.1")
		if latest {
			rel = "v1.8.0"
		}

		pols, err := Parse(data, ParseOptions{Release: rel, AllowUnsupported: allow})
		if err == nil && len(pols) == 0 {
			t.Fatal("no error and no policies")
		}
	})
}
