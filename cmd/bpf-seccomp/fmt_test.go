package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/policy"
)

// policyFiles are the builtins, examples and fixtures of the repository that
// hold a policy.
func policyFiles(t *testing.T) []string {
	t.Helper()

	var out []string

	for _, dir := range []string{"../../seccomp/policy/builtin", "../../seccomp/policy/testdata", "../../docs/pages/examples"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(path) != ".yaml" {
				return err
			}

			data, err := os.ReadFile(path)
			if err == nil && strings.Contains(string(data), "kind: SeccompPolicy") {
				out = append(out, path)
			}

			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	if len(out) < 50 {
		t.Fatalf("only %d policy files", len(out))
	}

	return out
}

// meaning is what a file says: its diagnostics without their places, and for
// each document the compiled rules and filter.
func meaning(t *testing.T, path string, f *policy.File) (diags []string, docs []*policy.Compiled) {
	t.Helper()

	for _, d := range f.Validate(policy.Target{}) {
		diags = append(diags, fmt.Sprintf("%s %s %s", d.Code, d.Rule, d.Msg))
	}

	slices.Sort(diags)

	for _, d := range f.Documents {
		c, err := d.Compile(policy.Target{})
		if err != nil {
			c = nil
		}

		docs = append(docs, c)
	}

	return diags, docs
}

func TestFmtRepository(t *testing.T) {
	for _, path := range policyFiles(t) {
		t.Run(path, func(t *testing.T) {
			src, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			before, err := policy.Parse(src, policy.ParseOptions{Filename: path})
			if err != nil {
				if _, err := formatPolicy(src); err == nil {
					t.Fatal("formatted a file that does not parse")
				}

				return
			}

			out, err := formatPolicy(src)
			if err != nil {
				t.Fatal(err)
			}

			checkFormatted(t, src, out)

			after, err := policy.Parse(out, policy.ParseOptions{Filename: path})
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}

			wantDiags, want := meaning(t, path, before)
			gotDiags, got := meaning(t, path, after)

			// Messages may quote a place, which moves.
			if len(wantDiags) != len(gotDiags) {
				t.Fatalf("diagnostics changed:\n%q\n%q", wantDiags, gotDiags)
			}

			if len(want) != len(got) {
				t.Fatalf("%d documents, was %d", len(got), len(want))
			}

			for i := range want {
				sameCompiled(t, want[i], got[i])
			}
		})
	}
}

func sameCompiled(t *testing.T, want, got *policy.Compiled) {
	t.Helper()

	if want == nil || got == nil {
		if want != got {
			t.Fatal("only one of the documents compiles")
		}

		return
	}

	if !reflect.DeepEqual(want.Options, got.Options) {
		t.Fatalf("options changed: %+v, was %+v", got.Options, want.Options)
	}

	a, errA := want.BPF()
	b, errB := got.BPF()

	if errA != nil || errB != nil {
		if errA == nil || errB == nil || !reflect.DeepEqual(want.Policy, got.Policy) {
			t.Fatalf("compiled differently: %v, %v", errA, errB)
		}

		return
	}

	equal, witness, err := seccomp.Equivalent(a, b)
	if err != nil || !equal {
		t.Fatalf("not equivalent: %v %+v", err, witness)
	}
}

// checkFormatted checks what holds for every output of the formatter: it is
// stable and keeps every comment.
func checkFormatted(t *testing.T, src, out []byte) {
	t.Helper()

	again, err := formatPolicy(out)
	if err != nil || string(again) != string(out) {
		t.Errorf("not idempotent: %v\n%s", err, unifiedDiff("out", out, again))
	}

	comments := func(b []byte) []string {
		var c []string

		for _, l := range strings.Split(string(b), "\n") {
			if _, rest, ok := strings.Cut(l, "#"); ok {
				c = append(c, strings.TrimSpace(rest))
			}
		}

		slices.Sort(c)

		return c
	}

	if !slices.Equal(comments(src), comments(out)) {
		t.Errorf("comments changed:\n%s", unifiedDiff("src", src, out))
	}
}

const unformatted = `# yaml-language-server: $schema=x

spec:
    rules:
    -   action: Errno # trailing
        # about the calls
        syscalls:
        - read # r
        # between
        - write
        argError: EPERM
        name: >-
            folded
            text
    -
        action: Allow
        syscalls: [open]
    description: |
        line one

          deeper
        # not a comment
    defaultAction: Allow

# the kind
kind: SeccompPolicy
apiVersion: seccomp.maze.io/v1alpha1
metadata: {name: m}
---
# second
kind: SeccompPolicy
apiVersion: seccomp.maze.io/v1alpha1
metadata:
  name: n
spec: {defaultAction: Allow}
# end
`

const formatted = `# yaml-language-server: $schema=x

apiVersion: seccomp.maze.io/v1alpha1

# the kind
kind: SeccompPolicy
metadata: {name: m}
spec:
  description: |
      line one

        deeper
      # not a comment
  defaultAction: Allow
  rules:
    - name: >-
          folded
          text
      # about the calls
      syscalls:
        - read # r
        # between
        - write
      action: Errno # trailing
      argError: EPERM
    -
      syscalls: [open]
      action: Allow
---
# second
apiVersion: seccomp.maze.io/v1alpha1
kind: SeccompPolicy
metadata:
  name: n
spec: {defaultAction: Allow}
# end
`

func TestFormat(t *testing.T) {
	out, err := formatPolicy([]byte(unformatted))
	if err != nil {
		t.Fatal(err)
	}

	if string(out) != formatted {
		t.Errorf("output:\n%s", unifiedDiff("want", []byte(formatted), out))
	}

	checkFormatted(t, []byte(unformatted), out)

	// An alias has to stay after its anchor, so such a document keeps the
	// order of its keys.
	anchored := "spec:\n    defaultAction: &a Allow\n    badArchAction: *a\nkind: SeccompPolicy\n"
	out, err = formatPolicy([]byte(anchored))
	if want := "spec:\n  defaultAction: &a Allow\n  badArchAction: *a\nkind: SeccompPolicy\n"; err != nil || string(out) != want {
		t.Errorf("anchors: %v\n%s", err, out)
	}
}

func TestFmtCommand(t *testing.T) {
	ok := write(t, "ok.yaml", good)
	nok := write(t, "messy.yaml", unformatted)

	if code, out, errs := exec(t, "", "fmt", "-l", ok, nok); code != exitOK || out != nok+"\n" || errs != "" {
		t.Errorf("-l: %d %q %q", code, out, errs)
	}

	if code, out, _ := exec(t, "", "fmt", "-d", nok); code != exitOK || !strings.Contains(out, "+apiVersion: seccomp.maze.io/v1alpha1\n") || !strings.HasPrefix(out, "--- ") {
		t.Errorf("-d: %d %q", code, out)
	}

	if code, out, _ := exec(t, unformatted, "fmt", "-"); code != exitOK || out != formatted {
		t.Errorf("stdin: %d %q", code, out)
	}

	if code, out, errs := exec(t, "", "fmt", "-w", nok); code != exitOK || out != "" {
		t.Errorf("-w: %d %q %q", code, out, errs)
	}

	if data, err := os.ReadFile(nok); err != nil || string(data) != formatted {
		t.Errorf("-w wrote %v\n%s", err, data)
	}

	broken := write(t, "broken.yaml", "spec: [\n")
	if code, _, errs := exec(t, "", "fmt", "-l", broken, ok); code != exitError || !strings.Contains(errs, "broken.yaml") {
		t.Errorf("a file that does not parse: %d %q", code, errs)
	}

	for _, args := range [][]string{{"fmt"}, {"fmt", "-w", "-"}, {"fmt", "-x", ok}} {
		if code, _, _ := exec(t, "", args...); code != exitUsage {
			t.Errorf("%q: exit %d", args, code)
		}
	}
}

func TestUnifiedDiff(t *testing.T) {
	a := "1\n2\n3\n4\n5\n6\n7\n8\n9\n"
	b := "1\n2\n3\n4\nfive\n6\n7\n8\n9\n"
	want := "--- f\n+++ f (formatted)\n@@ -2,7 +2,7 @@\n 2\n 3\n 4\n-5\n+five\n 6\n 7\n 8\n"

	if got := unifiedDiff("f", []byte(a), []byte(b)); got != want {
		t.Errorf("diff:\n%s", got)
	}
}

// TestFmtMarshal keeps the output of policy.Marshal formatted.
func TestFmtMarshal(t *testing.T) {
	src, err := os.ReadFile("../../seccomp/policy/testdata/marshal/small.yaml")
	if err != nil {
		t.Fatal(err)
	}

	if out, err := formatPolicy(src); err != nil || string(out) != string(src) {
		t.Errorf("%v\n%s", err, unifiedDiff("small.yaml", src, out))
	}
}
