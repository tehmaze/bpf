package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/seccomp/policy"
)

const usage = `usage: bpf-seccomp COMMAND [flags] [FILE...]

commands:
  validate   check policy files and print their errors
  lint       validate, then print warnings and infos
  compile    compile a policy (-to oci|docker|bpf)
  groups     list the built-in groups, or the calls of one (groups NAME)

flags (validate, lint, compile):
  -builtin NAME   use a shipped baseline instead of a file
  -arch LIST      architectures, comma separated (overrides target.architectures)
  -kernel REL     target kernel release (overrides target.kernel)
  -fallback MODE  Error or Downgrade (overrides target.actionFallback)
`

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		sayRaw(stderr, usage)

		return exitUsage
	}

	switch cmd := args[0]; cmd {
	case "validate", "lint", "compile":
		return runPolicy(cmd, args[1:], stdin, stdout, stderr)
	case "groups":
		return runGroups(args[1:], stdout, stderr)
	case "-h", "-help", "--help", "help":
		sayRaw(stdout, usage)

		return exitOK
	default:
		say(stderr, "bpf-seccomp: unknown command %q\n\n%s", cmd, usage)

		return exitUsage
	}
}

type options struct {
	builtin  string
	arch     string
	kernel   string
	fallback string
	to       string
	out      string
	name     string
}

func (o *options) target() policy.Target {
	var t policy.Target

	if o.arch != "" {
		t.Architectures = strings.Split(o.arch, ",")
	}

	t.Kernel = o.kernel
	t.ActionFallback = o.fallback

	return t
}

func runPolicy(cmd string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var o options

	fs := flag.NewFlagSet("bpf-seccomp "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.builtin, "builtin", "", "use the shipped baseline `NAME`")
	fs.StringVar(&o.arch, "arch", "", "target architectures, comma separated")
	fs.StringVar(&o.kernel, "kernel", "", "target kernel release")
	fs.StringVar(&o.fallback, "fallback", "", "Error or Downgrade")

	if cmd == "compile" {
		fs.StringVar(&o.to, "to", "", "output format: oci, docker or bpf")
		fs.StringVar(&o.out, "o", "", "write the output to `FILE` instead of standard output")
		fs.StringVar(&o.name, "name", "", "the document to compile, for a file with several")
	}

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	files, err := load(fs.Args(), o.builtin, stdin)
	if err != nil {
		say(stderr, "bpf-seccomp: %v\n", err)

		return exitUsage
	}

	t := o.target()
	status := exitOK

	var docs []*policy.Document

	for _, f := range files {
		diags := f.Validate(t)

		if cmd == "lint" && !diags.HasErrors() {
			for _, d := range f.Documents {
				diags = append(diags, d.Lint(t)...)
			}
		}

		sayRaw(stdout, diags.String())

		if diags.HasErrors() {
			status = exitError
		}

		docs = append(docs, f.Documents...)
	}

	if cmd != "compile" || status != exitOK {
		return status
	}

	return compile(docs, &o, t, stdout, stderr)
}

func compile(docs []*policy.Document, o *options, t policy.Target, stdout, stderr io.Writer) int {
	switch o.to {
	case "oci", "docker", "bpf":
	default:
		say(stderr, "bpf-seccomp: compile needs -to oci, docker or bpf (not %q)\n", o.to)

		return exitUsage
	}

	doc, err := pick(docs, o.name)
	if err != nil {
		say(stderr, "bpf-seccomp: %v\n", err)

		return exitUsage
	}

	c, err := doc.Compile(t)
	if err != nil {
		say(stderr, "%v\n", err)

		return exitError
	}

	var data []byte

	switch o.to {
	case "oci":
		data, err = c.OCI()
	case "docker":
		data, err = c.Docker()
	case "bpf":
		var prog []cbpf.RawInstruction

		if prog, err = c.BPF(); err == nil {
			data = cbpf.Encode(prog, binary.LittleEndian)
		}
	}

	if err != nil {
		say(stderr, "bpf-seccomp: %s: %v\n", doc.Name(), err)

		return exitError
	}

	for _, d := range c.Diags {
		if d.Severity == policy.SeverityWarning {
			sayln(stderr, d)
		}
	}

	if o.out != "" {
		if err := os.WriteFile(o.out, data, 0o644); err != nil {
			say(stderr, "bpf-seccomp: %v\n", err)

			return exitError
		}

		return exitOK
	}

	if _, err := stdout.Write(data); err != nil {
		say(stderr, "bpf-seccomp: %v\n", err)

		return exitError
	}

	return exitOK
}

func pick(docs []*policy.Document, name string) (*policy.Document, error) {
	if name != "" {
		for _, d := range docs {
			if d.Name() == name {
				return d, nil
			}
		}

		return nil, fmt.Errorf("no document named %q", name)
	}

	if len(docs) != 1 {
		return nil, fmt.Errorf("%d documents: choose one with -name", len(docs))
	}

	return docs[0], nil
}

// load reads the files named on the command line, "-" being standard input,
// or the shipped baseline.
func load(args []string, builtin string, stdin io.Reader) ([]*policy.File, error) {
	if builtin != "" {
		if len(args) > 0 {
			return nil, errors.New("give a file or -builtin, not both")
		}

		f, err := policy.Builtin(builtin)
		if err != nil {
			return nil, err
		}

		return []*policy.File{f}, nil
	}

	if len(args) == 0 {
		return nil, errors.New("no policy file given")
	}

	var files []*policy.File

	for _, a := range args {
		var (
			f   *policy.File
			err error
		)

		if a == "-" {
			var data []byte

			if data, err = io.ReadAll(stdin); err == nil {
				f, err = policy.Parse(data, policy.ParseOptions{Filename: "<stdin>"})
			}
		} else {
			f, err = policy.ParseFile(a, policy.ParseOptions{})
		}

		if err != nil {
			var ds policy.Diagnostics
			if errors.As(err, &ds) {
				return nil, errors.New(strings.TrimSpace(ds.String()))
			}

			return nil, err
		}

		files = append(files, f)
	}

	return files, nil
}

func runGroups(args []string, stdout, stderr io.Writer) int {
	switch len(args) {
	case 0:
		say(stdout, "groups version %d\n", policy.GroupsVersion())

		for _, g := range policy.BuiltinGroups() {
			names, _ := policy.Expand(g.Name)
			say(stdout, "@%-14s %3d  %s\n", g.Name, len(names), g.Description)
		}

		return exitOK
	case 1:
		names, err := policy.Expand(strings.TrimPrefix(args[0], "@"))
		if err != nil {
			say(stderr, "bpf-seccomp: %v\n", err)

			return exitError
		}

		for _, n := range names {
			sayln(stdout, n)
		}

		return exitOK
	default:
		sayRaw(stderr, usage)

		return exitUsage
	}
}

// say, sayln and sayRaw write to a stream whose errors nobody can act on: a
// closed pipe ends the program anyway.
func say(w io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }

func sayln(w io.Writer, args ...any) { _, _ = fmt.Fprintln(w, args...) }

func sayRaw(w io.Writer, args ...any) { _, _ = fmt.Fprint(w, args...) }
