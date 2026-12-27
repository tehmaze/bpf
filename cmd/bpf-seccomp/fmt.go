package main

import (
	"bytes"
	"flag"
	"io"
	"os"
)

// runFmt is the command fmt: it formats policy files as gofmt formats Go.
func runFmt(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var list, write, diff bool

	fs := flag.NewFlagSet("bpf-seccomp fmt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.BoolVar(&list, "l", false, "list the files whose formatting differs")
	fs.BoolVar(&write, "w", false, "rewrite the files")
	fs.BoolVar(&diff, "d", false, "print a diff")

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	if fs.NArg() == 0 {
		say(stderr, "bpf-seccomp: no policy file given\n")

		return exitUsage
	}

	status := exitOK

	for _, name := range fs.Args() {
		if name == "-" && write {
			say(stderr, "bpf-seccomp: -w cannot rewrite standard input\n")

			return exitUsage
		}

		var (
			src []byte
			err error
		)

		label := name
		if name == "-" {
			label = "<stdin>"
			src, err = io.ReadAll(stdin)
		} else {
			src, err = os.ReadFile(name)
		}

		var out []byte

		if err == nil {
			out, err = formatPolicy(src)
		}

		if err != nil {
			say(stderr, "bpf-seccomp: %s: %v\n", label, err)

			status = exitError

			continue
		}

		changed := !bytes.Equal(src, out)

		if list && changed {
			sayln(stdout, label)
		}

		if write && changed {
			// The file exists, so its mode stays.
			if err := os.WriteFile(name, out, 0o644); err != nil {
				say(stderr, "bpf-seccomp: %v\n", err)

				status = exitError
			}
		}

		if diff {
			sayRaw(stdout, unifiedDiff(label, src, out))
		}

		if !list && !write && !diff {
			sayRaw(stdout, string(out))
		}
	}

	return status
}
