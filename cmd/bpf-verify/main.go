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
  -btf FILE       BTF of the kernel: a vmlinux, or /sys/kernel/btf/vmlinux of a
                  machine that runs it; with several kernels, NAME=FILE for
                  each (repeatable)
  -set NAME=VALUE set a global variable of the object, .rodata included, to a
                  number, true, false or hex:BYTES (repeatable)
  -map NAME=ENTRIES
                  set max_entries of a map of the object, as a loader does
                  (repeatable)
  -attach PROGRAM=TARGET
                  the kernel function, LSM hook or iterator that a program
                  attaches to, instead of the one in its section (repeatable)
  -prog NAME      judge this program only
  -log            write the verifier log of one program on one kernel to
                  standard error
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
	log := fs.Bool("log", false, "")

	var btfs, sets, sizes, attach []string

	fs.Func("btf", "", func(s string) error { btfs = append(btfs, s); return nil })
	fs.Func("set", "", func(s string) error { sets = append(sets, s); return nil })
	fs.Func("map", "", func(s string) error { sizes = append(sizes, s); return nil })
	fs.Func("attach", "", func(s string) error { attach = append(attach, s); return nil })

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

	if err := addBTF(btfs, targets); err != nil {
		return fail(fmt.Errorf("-btf: %w", err))
	}

	data, err := read(fs.Arg(0), stdin)
	if err != nil {
		return fail(err)
	}

	r := &report{Object: fs.Arg(0), Targets: targets}

	// CO-RE relocations make the programs differ between kernels.
	for _, t := range targets {
		c, err := load(data, t)
		if err != nil {
			return fail(fmt.Errorf("%s: %w", fs.Arg(0), err))
		}

		if err := setVariables(c, sets); err != nil {
			return fail(fmt.Errorf("-set: %w", err))
		}

		if err := setMapSizes(c, sizes); err != nil {
			return fail(fmt.Errorf("-map: %w", err))
		}

		if err := setAttachTargets(c, attach); err != nil {
			return fail(fmt.Errorf("-attach: %w", err))
		}

		progs := c.Programs
		if *prog != "" {
			p := c.Program(*prog)
			if p == nil {
				return fail(fmt.Errorf("-prog: %s has no program %q (it has %s)", fs.Arg(0), *prog, programList(c)))
			}

			progs = []*object.Program{p}
		}

		var w io.Writer

		if *log {
			if len(targets) > 1 || len(progs) > 1 {
				return fail(errors.New("-log: choose one kernel with -kernel and one program with -prog"))
			}

			w = stderr
		}

		if t.BTFWarning != "" {
			say(stderr, "bpf-verify: warning: %s may not be the BTF of %s: %s\n", t.BTF, t.Name, t.BTFWarning)
		}

		r.add(c, progs, t, w)
	}

	write := r.writeText
	if *format == "json" {
		write = r.writeJSON
	}

	if err := write(stdout); err != nil {
		return fail(err)
	}

	return r.status()
}

// read returns the content of the file name, or of stdin when name is "-".
func read(name string, stdin io.Reader) ([]byte, error) {
	if name == "-" {
		return io.ReadAll(stdin)
	}

	return os.ReadFile(name)
}

// load reads an object for the kernel t. An object without programs is an
// error: nothing would be judged, which must not pass for success.
func load(data []byte, t *target) (*object.Collection, error) {
	// One CPU keeps the per-CPU maps small; the verdicts do not depend on it.
	opts := []object.Option{object.WithCPUs(1), object.WithSectionPrefixes()}
	if t.btf != nil {
		opts = append(opts, object.WithTargetBTF(t.btf))
	}

	c, err := object.Load(bytes.NewReader(data), opts...)
	if err != nil {
		return nil, err
	}

	if len(c.Programs) == 0 {
		return nil, errors.New("the object has no programs")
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
