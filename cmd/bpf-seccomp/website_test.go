package main

import (
	"bytes"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp/policy"
)

// The examples of the documentation site live in docs/pages/examples, and its
// pages show them from there. These tests keep them true to the code:
//
//   - every policy (*.yaml) validates and compiles to classic BPF, except
//     the files named bad-*.yaml, which must have errors;
//   - every transcript (*.txt that starts with "$ ") is the output the
//     commands in it give now.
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
	root, err := filepath.Abs(examplesDir)
	if err != nil {
		t.Fatal(err)
	}

	walkExamples(t, ".txt", func(path, rel string) {
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		if !bytes.HasPrefix(want, []byte("$ ")) {
			return
		}

		t.Run(rel, func(t *testing.T) {
			// The commands run in a copy of the examples, so that -o and
			// -manifest write there, and in the directory of the transcript.
			tmp := t.TempDir()
			if err := os.CopyFS(tmp, os.DirFS(root)); err != nil {
				t.Fatal(err)
			}

			t.Chdir(filepath.Join(tmp, filepath.Dir(rel)))

			got, err := replay(want)
			if err != nil {
				t.Fatal(err)
			}

			if bytes.Equal(got, want) {
				return
			}

			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}

				return
			}

			t.Errorf("the output differs (go test -run TestWebsiteTranscripts -update ./cmd/bpf-seccomp rewrites it):\n--- want\n%s\n--- got\n%s", want, got)
		})
	})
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

// replay runs the commands of a transcript and returns the transcript they
// give: each "$ " line, then what the command wrote to standard output and
// standard error, then "[exit N]" when its status is not 0.
//
// A command is bpf-seccomp with its arguments, or cat FILE. A command can end
// in "| head -n N" or "| grep -E PATTERN" to show part of the output. Quotes
// group words as in the shell; nothing else of the shell is understood.
func replay(transcript []byte) ([]byte, error) {
	var out bytes.Buffer

	for line := range strings.SplitSeq(string(transcript), "\n") {
		cmdline, ok := strings.CutPrefix(line, "$ ")
		if !ok {
			continue
		}

		res, status, err := runLine(cmdline)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", cmdline, err)
		}

		out.WriteString(line)
		out.WriteByte('\n')
		out.Write(res)

		if len(res) > 0 && res[len(res)-1] != '\n' {
			out.WriteByte('\n')
		}

		if status != 0 {
			fmt.Fprintf(&out, "[exit %d]\n", status)
		}
	}

	return out.Bytes(), nil
}

func runLine(cmdline string) ([]byte, int, error) {
	stages := strings.Split(cmdline, " | ")

	words, err := splitWords(stages[0])
	if err != nil {
		return nil, 0, err
	}

	var (
		buf    bytes.Buffer
		status int
	)

	switch {
	case len(words) == 2 && words[0] == "cat":
		data, err := os.ReadFile(words[1])
		if err != nil {
			return nil, 0, err
		}

		buf.Write(data)
	case len(words) > 0 && words[0] == "bpf-seccomp":
		status = run(words[1:], strings.NewReader(""), &buf, &buf)
	default:
		return nil, 0, fmt.Errorf("unknown command %q", stages[0])
	}

	res := buf.Bytes()

	for _, stage := range stages[1:] {
		if res, err = filter(stage, res); err != nil {
			return nil, 0, err
		}
	}

	return res, status, nil
}

func filter(stage string, in []byte) ([]byte, error) {
	words, err := splitWords(stage)
	if err != nil {
		return nil, err
	}

	lines := strings.SplitAfter(string(in), "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	switch {
	case len(words) == 3 && words[0] == "head" && words[1] == "-n":
		n, err := strconv.Atoi(words[2])
		if err != nil {
			return nil, err
		}

		lines = lines[:min(n, len(lines))]
	case len(words) == 3 && words[0] == "grep" && words[1] == "-E":
		re, err := regexp.Compile(words[2])
		if err != nil {
			return nil, err
		}

		var kept []string

		for _, l := range lines {
			if re.MatchString(l) {
				kept = append(kept, l)
			}
		}

		lines = kept
	default:
		return nil, fmt.Errorf("unknown filter %q", stage)
	}

	return []byte(strings.Join(lines, "")), nil
}

// splitWords splits a command line into words; single and double quotes
// group words and are removed.
func splitWords(s string) ([]string, error) {
	var (
		words []string
		cur   strings.Builder
		quote rune
		inArg bool
	)

	for _, r := range s {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			cur.WriteRune(r)
		case r == '\'' || r == '"':
			quote, inArg = r, true
		case r == ' ' || r == '\t':
			if inArg {
				words = append(words, cur.String())
				cur.Reset()

				inArg = false
			}
		default:
			cur.WriteRune(r)

			inArg = true
		}
	}

	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote in %q", s)
	}

	if inArg {
		words = append(words, cur.String())
	}

	return words, nil
}
