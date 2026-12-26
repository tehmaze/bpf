package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/tehmaze/bpf/ebpf/object"
)

const usage = `usage: bpf-verify [flags] FILE.o

Says for every program of a BPF object whether a kernel's verifier accepts it.
FILE.o is an object built by clang, or "-" for standard input.

flags:
  -kernel LIST    kernels to judge for, comma separated: mainline releases
                  (5.10) and distribution profiles (rhel-9.4); the newest
                  mainline release known by default
  -prog NAME      judge this program only
  -format FORMAT  text (the default) or json

exit status:
  0  every program is accepted on every kernel
  1  a program is refused
  2  usage error, or FILE.o cannot be read
  3  no program is refused, and at least one is unverified
`

const (
	exitOK         = 0
	exitRefused    = 1
	exitUsage      = 2
	exitUnverified = 3
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		say(stderr, "bpf-verify: %v\n", err)

		return exitUsage
	}

	fs := flag.NewFlagSet("bpf-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	kernels := fs.String("kernel", "", "")
	prog := fs.String("prog", "", "")
	format := fs.String("format", "text", "")

	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		say(stdout, "%s", usage)

		return exitOK
	} else if err != nil {
		return exitUsage // the flag package has printed the error
	}

	if fs.NArg() != 1 {
		say(stderr, "%s", usage)

		return exitUsage
	}

	if *format != "text" && *format != "json" {
		return fail(fmt.Errorf("-format: unknown format %q (want text or json)", *format))
	}

	targets, err := parseTargets(*kernels)
	if err != nil {
		return fail(fmt.Errorf("-kernel: %w", err))
	}

	c, err := load(fs.Arg(0), stdin)
	if err != nil {
		return fail(err)
	}

	progs := c.Programs
	if *prog != "" {
		p := c.Program(*prog)
		if p == nil {
			return fail(fmt.Errorf("-prog: %s has no program %q (it has %s)", fs.Arg(0), *prog, programList(c)))
		}

		progs = []*object.Program{p}
	}

	r := newReport(fs.Arg(0), c, progs, targets)

	write := r.writeText
	if *format == "json" {
		write = r.writeJSON
	}

	if err := write(stdout); err != nil {
		return fail(err)
	}

	return r.status()
}

// load reads the object in the file name, or on stdin when name is "-". An
// object without programs is an error: nothing would be judged, which must
// not pass for success.
func load(name string, stdin io.Reader) (*object.Collection, error) {
	read := func() ([]byte, error) { return os.ReadFile(name) }
	if name == "-" {
		read = func() ([]byte, error) { return io.ReadAll(stdin) }
	}

	data, err := read()
	if err != nil {
		return nil, err
	}

	// One CPU keeps the per-CPU maps small; the verdicts do not depend on it.
	c, err := object.Load(bytes.NewReader(data), object.WithCPUs(1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}

	if len(c.Programs) == 0 {
		return nil, fmt.Errorf("%s: the object has no programs", name)
	}

	return c, nil
}

func programList(c *object.Collection) string {
	names := make([]string, len(c.Programs))
	for i, p := range c.Programs {
		names[i] = p.Name
	}

	return strings.Join(names, ", ")
}

func say(w io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }
