package tracingpolicy

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// exampleFiles lists the Tetragon example policies of a release.
func exampleFiles(t *testing.T, rel Release) []string {
	t.Helper()

	var files []string

	root := filepath.Join("testdata", "tetragon", string(rel))

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if !d.IsDir() && (strings.HasSuffix(path, ".yaml") || strings.HasSuffix(path, ".yml")) {
			files = append(files, path)
		}

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	if len(files) == 0 {
		t.Fatalf("no example policies under %s", root)
	}

	return files
}

func TestParseExamples(t *testing.T) {
	for _, rel := range []Release{"v1.8.0", "v1.7.1"} {
		for _, f := range exampleFiles(t, rel) {
			t.Run(string(rel)+"/"+strings.TrimPrefix(filepath.ToSlash(f), "testdata/tetragon/"+string(rel)+"/"), func(t *testing.T) {
				pols, err := ParseFile(f, ParseOptions{Release: rel, AllowUnsupported: true})
				if why, ok := agentRefuses[filepath.Base(f)]; ok {
					var ds Diagnostics
					if !errors.As(err, &ds) || ds[0].Code != CodeList {
						t.Fatalf("want a %s error, as the agent refuses it (%s); got %v", CodeList, why, err)
					}

					return
				}

				if err != nil {
					t.Fatal(err)
				}

				if len(pols) == 0 {
					t.Fatal("no policies")
				}

				// Without AllowUnsupported the only errors are CodeUnsupported.
				_, err = ParseFile(f, ParseOptions{Release: rel})
				if err == nil {
					return
				}

				var diags Diagnostics
				if !errors.As(err, &diags) {
					t.Fatalf("error is %T, want Diagnostics", err)
				}

				for _, d := range diags {
					if d.Severity == SeverityError && d.Code != CodeUnsupported {
						t.Errorf("unexpected error: %v", d)
					}
				}
			})
		}
	}
}

func TestParseExamplesUnsupportedWithoutAllow(t *testing.T) {
	for _, name := range []string{"uprobe.yaml", "usdt.yaml", "fentry.yaml", "lsm_file_open.yaml", "killer.yaml"} {
		_, err := ParseFile(filepath.Join("testdata", "tetragon", "v1.8.0", name), ParseOptions{Release: "v1.8.0"})

		var diags Diagnostics
		if !errors.As(err, &diags) || !hasDiag(diags, "error", CodeUnsupported, "") {
			t.Errorf("%s: want a CodeUnsupported error, got %v", name, err)
		}
	}
}

func hasDiag(diags Diagnostics, sev, code, path string) bool {
	for _, d := range diags {
		if d.Severity.String() == sev && d.Code == code && (path == "" || d.Path == path) {
			return true
		}
	}

	return false
}

func TestParseModel(t *testing.T) {
	pols, err := ParseFile(filepath.Join("testdata", "tetragon", "v1.8.0", "list-syscalls-generated.yaml"), ParseOptions{Release: "v1.8.0"})
	if err != nil {
		t.Fatal(err)
	}

	h := pols[0].Spec.KProbes[0]
	if len(h.Calls) != 0 || !h.Syscall {
		t.Errorf("generated list: Calls=%v Syscall=%v", h.Calls, h.Syscall)
	}

	if !hasDiag(pols[0].Diagnostics, "info", CodeList, "spec.kprobes[0].call") {
		t.Errorf("missing info diagnostic: %v", pols[0].Diagnostics)
	}
}

func TestParseUnsupportedRelease(t *testing.T) {
	_, err := Parse([]byte("a: b"), ParseOptions{Release: "v0.1.0"})

	var diags Diagnostics
	if !errors.As(err, &diags) || !hasDiag(diags, "error", CodeRelease, "") {
		t.Fatalf("got %v", err)
	}
}

func TestParseFileMissing(t *testing.T) {
	if _, err := ParseFile("testdata/does-not-exist.yaml", ParseOptions{}); err == nil {
		t.Fatal("expected an error")
	}
}

// TestParseBad runs the bad policies of testdata/parse. Each file starts with
// header comments: "# release: vX", "# allow-unsupported: true" and one
// "# want: <severity> <code> <path>" per expected diagnostic, or "# want: none".
func TestParseBad(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "parse", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no cases: %v", err)
	}

	for _, f := range files {
		t.Run(strings.TrimSuffix(filepath.Base(f), ".yaml"), func(t *testing.T) {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}

			opts := ParseOptions{File: f}

			var wants []string

			for _, line := range strings.Split(string(data), "\n") {
				rest, ok := strings.CutPrefix(line, "# ")
				if !ok {
					break
				}

				switch k, v, _ := strings.Cut(rest, ": "); k {
				case "release":
					opts.Release = Release(v)
				case "allow-unsupported":
					opts.AllowUnsupported = v == "true"
				case "want":
					if v != "none" {
						wants = append(wants, v)
					}
				}
			}

			pols, err := Parse(data, opts)

			var diags Diagnostics

			if err != nil {
				if !errors.As(err, &diags) {
					t.Fatalf("error is %T: %v", err, err)
				}
			}

			for _, p := range pols {
				diags = append(diags, p.Diagnostics...)
			}

			wantErr := false

			for _, w := range wants {
				fs := strings.SplitN(w, " ", 3)
				path := ""

				if len(fs) == 3 {
					path = fs[2]
				}

				if fs[0] == "error" {
					wantErr = true
				}

				if !hasDiag(diags, fs[0], fs[1], path) {
					t.Errorf("missing %q; got:\n%v", w, diags)
				}
			}

			if !wantErr && err != nil {
				t.Errorf("unexpected failure: %v", err)
			}

			if wantErr && err == nil {
				t.Error("expected failure")
			}

			for _, d := range diags {
				if d.Pos.Line == 0 && d.Code != CodeStructure && d.Code != CodeRelease {
					t.Errorf("diagnostic without a position: %v", d)
				}
			}
		})
	}
}

func TestParseNeverPanicsOnEmpty(t *testing.T) {
	for _, in := range []string{"", "---", "null", "[]", "a", "{}", "kind: TracingPolicy"} {
		if _, err := Parse([]byte(in), ParseOptions{}); err == nil {
			t.Errorf("%q: expected an error", in)
		}
	}
}

// agentRefuses lists Tetragon's example policies that the real agent refuses
// to load (see testdata/oracle), with why.
var agentRefuses = map[string]string{
	"list-syscalls-tracepoint.yaml": "a syscalls list read into a uint64 argument",
}

// TestParseExamplesEvaluate checks that every parsed example policy can be
// prepared for evaluation.
func TestParseExamplesEvaluate(t *testing.T) {
	for _, rel := range []Release{"v1.8.0", "v1.7.1"} {
		for _, f := range exampleFiles(t, rel) {
			pols, err := ParseFile(f, ParseOptions{Release: rel, AllowUnsupported: true})
			if why, ok := agentRefuses[filepath.Base(f)]; ok {
				if err == nil {
					t.Errorf("%s: parses, but the agent refuses it (%s)", f, why)
				}

				continue
			}

			if err != nil {
				t.Errorf("%s: %v", f, err)

				continue
			}

			for _, p := range pols {
				if _, err := NewEvaluator(p); err != nil {
					t.Errorf("%s: NewEvaluator: %v", f, err)
				}
			}
		}
	}
}
