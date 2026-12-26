package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// websiteDir holds the examples of the documentation site for this command.
const websiteDir = "../../../docs/pages/examples/tetragon"

// TestWebsiteTranscripts runs the "$ bpf-tracing ..." lines of the transcripts
// that the documentation site shows, and compares the output. -update rewrites
// them.
func TestWebsiteTranscripts(t *testing.T) {
	dir, err := filepath.Abs(websiteDir)
	if err != nil {
		t.Fatal(err)
	}

	files, err := filepath.Glob(filepath.Join(dir, "*.txt"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no transcripts in %s: %v", websiteDir, err)
	}

	t.Chdir(dir)

	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			want, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}

			var got bytes.Buffer

			for line := range strings.Lines(string(want)) {
				command, ok := strings.CutPrefix(strings.TrimSpace(line), "$ ")
				if !ok {
					continue
				}

				// A quoted argument is at an odd index.
				var args []string

				for i, part := range strings.Split(command, `"`) {
					if i%2 == 1 {
						args = append(args, part)
					} else {
						args = append(args, strings.Fields(part)...)
					}
				}

				if len(args) == 0 || args[0] != "bpf-tracing" {
					t.Fatalf("%q does not run bpf-tracing", command)
				}

				got.WriteString(line)

				if status := run(args[1:], strings.NewReader(""), &got, &got); status != 0 {
					fmt.Fprintf(&got, "[exit %d]\n", status)
				}
			}

			switch {
			case got.Len() == 0:
				t.Fatal("no command in it")
			case bytes.Equal(got.Bytes(), want):
			case *update:
				if err := os.WriteFile(file, got.Bytes(), 0o600); err != nil {
					t.Fatal(err)
				}
			default:
				t.Errorf("the output differs (-update rewrites it):\n--- want\n%s\n--- got\n%s", want, got.Bytes())
			}
		})
	}
}
