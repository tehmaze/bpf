package transcript

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// tools are the commands that a transcript can be about. Each has a test that
// calls [Check].
var tools = []string{"bpf-seccomp", "bpf-verify", "bpf-tracing"}

// Check runs the transcripts under the directory examples that are about the
// command tool, and compares the output. run is the command: it gets the
// arguments, writes to one writer what goes to standard output and standard
// error, and returns the exit status. With update, a transcript that differs is
// rewritten.
//
// A transcript is a file *.txt that starts with "$ ". It is about the first
// command in it that is not cat.
func Check(t *testing.T, examples, tool string, run func(args []string, out io.Writer) int, update bool) {
	t.Helper()

	root, err := filepath.Abs(examples)
	if err != nil {
		t.Fatal(err)
	}

	n := 0

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".txt" {
			return err
		}

		want, err := os.ReadFile(path)
		if err != nil || !bytes.HasPrefix(want, []byte("$ ")) {
			return err
		}

		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}

		about := toolOf(want)
		if about == "" {
			t.Errorf("%s: no command of %v in it", rel, tools)
		}

		if about != tool {
			return nil
		}

		n++

		t.Run(filepath.ToSlash(rel), func(t *testing.T) {
			check(t, root, rel, want, tool, run, update)
		})

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	if n == 0 {
		t.Errorf("no transcripts of %s in %s", tool, examples)
	}
}

func check(t *testing.T, root, rel string, want []byte, tool string, run func([]string, io.Writer) int, update bool) {
	t.Helper()

	// The commands run in a copy of the examples, so that they can write
	// files, and in the directory of the transcript.
	tmp := t.TempDir()
	if err := os.CopyFS(tmp, os.DirFS(root)); err != nil {
		t.Fatal(err)
	}

	t.Chdir(filepath.Join(tmp, filepath.Dir(rel)))

	got, err := replay(want, tool, run)
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Equal(got, want) {
		return
	}

	if update {
		if err := os.WriteFile(filepath.Join(root, rel), got, 0o600); err != nil {
			t.Fatal(err)
		}

		return
	}

	t.Errorf("the output differs (go test -run TestWebsite -update ./cmd/%s rewrites it):\n--- want\n%s\n--- got\n%s", tool, want, got)
}

// toolOf returns the command that the transcript is about, or "".
func toolOf(transcript []byte) string {
	for line := range strings.Lines(string(transcript)) {
		if rest, ok := strings.CutPrefix(line, "$ "); ok {
			for _, tool := range tools {
				if strings.HasPrefix(rest, tool+" ") {
					return tool
				}
			}
		}
	}

	return ""
}

// replay runs the commands of a transcript and returns the transcript they
// give: each "$ " line, then what the command wrote to standard output and
// standard error, then "[exit N]" when its status is not 0.
//
// A command is tool with its arguments, or cat FILE. A command can end
// in "| head -n N" or "| grep -E PATTERN" to show part of the output. Quotes
// group words as in the shell; nothing else of the shell is understood.
func replay(transcript []byte, tool string, run func([]string, io.Writer) int) ([]byte, error) {
	var out bytes.Buffer

	for line := range strings.SplitSeq(string(transcript), "\n") {
		cmdline, ok := strings.CutPrefix(line, "$ ")
		if !ok {
			continue
		}

		res, status, err := runLine(cmdline, tool, run)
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

func runLine(cmdline, tool string, run func([]string, io.Writer) int) ([]byte, int, error) {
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
	case len(words) > 0 && words[0] == tool:
		status = run(words[1:], &buf)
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
