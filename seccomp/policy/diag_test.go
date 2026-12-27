package policy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// diagCases are the files of testdata/diag with the target they are checked
// against and whether lint output is included.
var diagCases = []struct {
	file   string
	src    string // the policy, if not testdata/diag/<file>.yaml
	target Target
	lint   bool
}{
	{file: "unknown-field"},
	{file: "envelope"},
	{file: "missing"},
	{file: "selectors"},
	{file: "actions"},
	{file: "defaults"},
	{file: "groups"},
	{file: "unsupported"},
	{file: "args"},
	{file: "args-lint", lint: true},
	{file: "duplicates"},
	{file: "kernel"},
	{file: "profile", lint: true},
	{file: "profile-unknown"},
	{file: "profile-kernel"},
	{file: "syntax"},
	{file: "shape"},
	{file: "shape2"},
	{file: "lint", lint: true},
	{file: "lint-x86", src: "lint", lint: true, target: Target{Architectures: []string{"x86_64"}, Kernel: "5.4"}},
	{file: "layers"},
	{file: "layers-top", src: "../layers/top", lint: true},
	{file: "echo-server", src: "../examples/echo-server", lint: true},
}

// diagnose reads a file and returns everything it reports as text.
func diagnose(path string, target Target, lint bool) string {
	f, err := ParseFile(path, ParseOptions{})
	if err != nil {
		return "parse: " + strings.TrimSpace(err.Error()) + "\n"
	}

	diags := f.Validate(target)

	if lint && !diags.HasErrors() {
		for _, d := range f.Documents {
			diags = append(diags, d.Lint(target)...)
		}
	}

	return diags.String()
}

// TestGoldenDiagnostics checks the messages of validation and lint, with
// file:line:column and code, against testdata/diag/*.golden.
func TestGoldenDiagnostics(t *testing.T) {
	for _, tc := range diagCases {
		t.Run(tc.file, func(t *testing.T) {
			src := tc.file
			if tc.src != "" {
				src = tc.src
			}

			got := diagnose(filepath.Join("testdata", "diag", src+".yaml"), tc.target, tc.lint)
			golden := filepath.Join("testdata", "diag", tc.file+".golden")

			if *update {
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}

			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}

			if got != string(want) {
				t.Errorf("diagnostics differ from %s:\n--- got\n%s--- want\n%s", golden, got, want)
			}
		})
	}
}

// TestTetragonRejected checks that each Tetragon spelling the language does
// not use is an error that says what to write.
func TestTetragonRejected(t *testing.T) {
	got := diagnose("testdata/tetragon/rejected.yaml", Target{}, false)
	golden := "testdata/tetragon/rejected.golden"

	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}

	if got != string(want) {
		t.Errorf("diagnostics differ from %s:\n--- got\n%s--- want\n%s", golden, got, want)
	}

	// Every Tetragon-only spelling in the file is reported with the Tetragon
	// code, so none is dismissed as a plain unknown field.
	for _, word := range []string{"Override", "Sigkill", "Signal", "Post", "NoPost", "NotifyEnforcer", "selectors",
		"matchActions", "kprobes", "lists", "sys_write", "list:net", "GT", "LT", "In", "NotIn", "AnyBitSet", "DAddr", "InMap", "matchBinaries"} {
		found := false

		for line := range strings.Lines(got) {
			if strings.Contains(line, "SP1030") && strings.Contains(line, word) {
				found = true
			}
		}

		if !found {
			t.Errorf("no SP1030 diagnostic mentions %q", word)
		}
	}
}

// TestTetragonKept checks that the spellings shared with Tetragon mean the
// same: a negative errno is the errno.
func TestTetragonKept(t *testing.T) {
	f, err := ParseFile("testdata/tetragon/kept.yaml", ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if diags := f.Validate(Target{}); diags.HasErrors() {
		t.Fatal(diags)
	}

	c, err := f.Documents[0].Compile(Target{Architectures: []string{"x86_64"}})
	if err != nil {
		t.Fatal(err)
	}

	verdicts := map[string]string{}

	for _, r := range c.Policy.Rules {
		verdicts[r.Syscall] = r.Action.String()
	}

	if len(verdicts) != 3 || verdicts["mount"] != verdicts["umount2"] || verdicts["mount"] != verdicts["reboot"] {
		t.Errorf("argError -1, 1 and EPERM differ: %v", verdicts)
	}
}

func TestParseSyntaxError(t *testing.T) {
	_, err := Parse([]byte("a: [1\nb: 2\n"), ParseOptions{Filename: "x.yaml"})

	var ds Diagnostics
	if !errors.As(err, &ds) || len(ds) != 1 || ds[0].Pos.File != "x.yaml" || ds[0].Pos.Line == 0 {
		t.Fatalf("got %v, want one diagnostic with a position", err)
	}
}

func TestParseFileMissing(t *testing.T) {
	if _, err := ParseFile("testdata/no-such-file.yaml", ParseOptions{}); err == nil {
		t.Fatal("want an error")
	}
}

func TestEmptyFile(t *testing.T) {
	f, err := Parse([]byte("# nothing\n"), ParseOptions{Filename: "empty.yaml"})
	if err != nil {
		t.Fatal(err)
	}

	diags := f.Validate(Target{})
	if len(diags) != 1 || diags[0].Code != CodeRequired {
		t.Fatalf("got %v", diags)
	}
}
