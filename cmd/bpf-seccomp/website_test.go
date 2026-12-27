package main

import (
	"flag"
	"io"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/transcript"
	"github.com/tehmaze/bpf/seccomp/policy"
)

// The examples of the documentation site live in docs/pages/examples, and its
// pages show them from there. These tests keep them true to the code:
//
//   - every policy (*.yaml) validates and compiles to classic BPF, except
//     the files named bad-*.yaml, which must have errors;
//   - every transcript of bpf-seccomp (*.txt that starts with "$ ") is the
//     output the commands in it give now. The other commands have such a test
//     of their own.
//
// Run with -update to rewrite the transcripts after a change that alters
// output on purpose, then review the diff.

var update = flag.Bool("update", false, "rewrite the transcripts of docs/pages/examples")

const examplesDir = "../../docs/pages/examples"

func TestWebsitePolicies(t *testing.T) {
	var n int

	walkExamples(t, ".yaml", func(path, rel string) {
		n++

		t.Run(rel, func(t *testing.T) {
			f, err := policy.ParseFile(path, policy.ParseOptions{})
			if err != nil {
				if strings.HasPrefix(filepath.Base(path), "bad-") {
					return
				}

				t.Fatalf("parse: %v", err)
			}

			var diags policy.Diagnostics

			diags = append(diags, f.Validate(policy.Target{})...)

			if strings.HasPrefix(filepath.Base(path), "bad-") {
				if !diags.HasErrors() {
					t.Fatalf("a bad- example must have errors; it validates")
				}

				return
			}

			if diags.HasErrors() {
				t.Fatalf("validate:\n%s", diags)
			}

			for _, d := range f.Documents {
				c, err := d.Compile(policy.Target{})
				if err != nil {
					t.Fatalf("compile %s: %v", d.Name(), err)
				}

				if _, err := c.BPF(); err != nil {
					t.Fatalf("compile %s to classic BPF: %v", d.Name(), err)
				}
			}
		})
	})

	if n == 0 {
		t.Fatalf("no policies in %s", examplesDir)
	}
}

func TestWebsiteTranscripts(t *testing.T) {
	// The output of check depends on the machine. The transcripts are of one
	// that is not Linux, which reads nothing.
	old := checkedHost
	checkedHost = func() *host {
		h := thisHost()
		h.os, h.machine = "darwin", "arm64"

		return h
	}

	defer func() { checkedHost = old }()

	transcript.Check(t, examplesDir, "bpf-seccomp", func(args []string, out io.Writer) int {
		return run(args, strings.NewReader(""), out, out)
	}, *update)
}

// walkExamples calls fn for every file under docs/pages/examples with the
// extension ext, with its path and its path relative to the examples.
func walkExamples(t *testing.T, ext string, fn func(path, rel string)) {
	t.Helper()

	root, err := filepath.Abs(examplesDir)
	if err != nil {
		t.Fatal(err)
	}

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ext {
			return err
		}

		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}

		fn(path, filepath.ToSlash(rel))

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
