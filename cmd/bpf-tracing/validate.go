package main

import (
	"errors"
	"flag"
	"io"

	"github.com/tehmaze/bpf/support/tetragon"
)

func runValidate(args []string, stdout, stderr io.Writer) int {
	var (
		c        common
		warnings bool
	)

	fs := flag.NewFlagSet("bpf-tracing validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	c.register(fs, false)
	fs.BoolVar(&warnings, "W", false, "print warnings besides errors")

	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	if err := c.check(false); err != nil {
		say(stderr, "bpf-tracing: %v\n", err)

		return exitUsage
	}

	if fs.NArg() == 0 {
		say(stderr, "bpf-tracing: validate: no policy files\n")

		return exitUsage
	}

	status := exitOK

	for _, f := range fs.Args() {
		ps, err := tetragon.ParseFile(f, c.options(f))

		var ds tetragon.Diagnostics

		switch {
		case err == nil:
			for _, p := range ps {
				ds = append(ds, p.Diagnostics...)
			}
		case errors.As(err, &ds):
		default:
			say(stderr, "bpf-tracing: %v\n", err)

			status = exitUsage

			continue
		}

		for _, d := range ds {
			if d.Severity == tetragon.SeverityError || (warnings && d.Severity == tetragon.SeverityWarning) {
				sayln(stdout, d.String())
			}
		}

		if ds.HasErrors() && status == exitOK {
			status = exitError
		}
	}

	return status
}
