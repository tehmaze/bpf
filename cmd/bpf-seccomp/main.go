package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"strings"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/policy"
)

const usage = `usage: bpf-seccomp COMMAND [flags] [FILE...]

commands:
  validate   check policy files and print their errors
  lint       validate, then print warnings and infos
  compile    compile a policy (-to oci|docker|spo|bpf|systemd)
  import     write the policy of an OCI, Docker or SPO profile (import
             -from oci|docker|spo [flags] FILE)
  fmt        format policy files (fmt [-l] [-w] [-d] FILE...)
  groups     list the built-in groups, or the calls of one (groups NAME)
  check      compare a policy with this machine (check [flags] [FILE])

flags (validate, lint, compile):
  -builtin NAME   use a shipped baseline instead of a file
  -arch LIST      architectures, comma separated (overrides target.architectures)
  -kernel REL     target kernel release (overrides target.kernel and
                  target.profile)
  -profile NAME   target distribution kernel profile, such as rhel-9.4
                  (overrides target.profile and target.kernel). Not with -kernel
  -fallback MODE  Error or Downgrade (overrides target.actionFallback)
  -systemd REL    systemd release of the drop-in dialect (overrides target.systemd)

flags (import):
  -from FORMAT    oci, docker or spo (required)
  -name NAME      metadata.name (default: that of an SPO profile, else from the
                  file name); picks the document of an SPO file with several
  -arch LIST      architectures, comma separated (default: those of the
                  profile; x86_64 and its sub-architectures for docker)
  -caps LIST      docker: capabilities of the container, or none (default:
                  Docker's default set)
  -kernel REL     docker: kernel release of the host (default: the newest)
  -no-groups      write every system call by name
  -o FILE         write the policy to FILE instead of standard output

flags (fmt):
  -l              list the files whose formatting differs
  -w              rewrite the files
  -d              print a diff
                  (without flags, print the formatted file)

flags (check):
  -builtin NAME   check a shipped baseline
  -name NAME      the document to check, for a file with several
  -arch LIST      architectures, comma separated (default: those of the
                  policy that this machine runs)
  -profile NAME   compile the policy for a distribution kernel profile and
                  take its libseccomp version
  -libseccomp VERSION
                  the libseccomp that loads the policy (default: that of
                  -profile, else the one installed here)
  -pid N          report whether a seccomp filter is in force for process N
  -format FORMAT  text (default) or json

FILE of check is a policy, or a compiled OCI or Docker profile; it may be left
out to check the machine alone.

flags (compile -to systemd):
  -native ARCH    architecture of the machine the unit runs on; the policy is
                  cut to the architectures of that machine's family
  -systemd-build NAME
                  use the groups of a distribution build of the release: el9
                  (systemd 252) or el10 (systemd 257)
  -systemd-groups FILE
                  use the groups that FILE lists, the saved output of
                  systemd-analyze syscall-filter on the host that will read
                  the drop-in (any distribution, any patch level); -systemd
                  still picks the release whose rules apply. FILE "host"
                  runs systemd-analyze on this machine instead; use it only
                  where the unit runs. Not with -systemd-build
  -groups         compress call lists into the groups of the release (or of
                  -systemd-build or -systemd-groups)
  -lossy strict   replace what systemd cannot express by stricter verdicts
  -no-reset       leave out the empty assignments that reset the vendor unit

flags (compile -to spo):
  -spo-name NAME       metadata.name of the SeccompProfile (default: the name
                       of the policy)
  -spo-base NAME       write spec.baseProfileName NAME and only the rules beyond
                       the shipped baseline NAME; fails when the policy is not
                       that baseline with rules added

flags (compile -to bpf):
  -no-optimize    write the program as the compiler lays it out, unoptimized

flags (compile):
  -o FILE         write the output to FILE instead of standard output
  -name NAME      the document to compile, for a file with several
  -manifest FILE  also write a JSON manifest: the compiler, the content hash
                  of every layer and the system calls by verdict, for CI to
                  diff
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
	case "import":
		return runImport(args[1:], stdin, stdout, stderr)
	case "fmt":
		return runFmt(args[1:], stdin, stdout, stderr)
	case "groups":
		return runGroups(args[1:], stdout, stderr)
	case "check":
		return runCheck(args[1:], stdin, stdout, stderr, checkedHost())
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
	profile  string
	fallback string
	systemd  string
	native   string
	sdBuild  string
	sdGroups string
	groups   bool
	lossy    string
	noReset  bool
	noOpt    bool
	spoName  string
	spoBase  string
	to       string
	out      string
	name     string
	manifest string
}

func (o *options) target() policy.Target {
	var t policy.Target

	if o.arch != "" {
		t.Architectures = strings.Split(o.arch, ",")
	}

	t.Kernel = o.kernel
	t.Profile = o.profile
	t.ActionFallback = o.fallback
	t.Systemd = o.systemd

	return t
}

func runPolicy(cmd string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var o options

	fs := flag.NewFlagSet("bpf-seccomp "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.builtin, "builtin", "", "use the shipped baseline `NAME`")
	fs.StringVar(&o.arch, "arch", "", "target architectures, comma separated")
	fs.StringVar(&o.kernel, "kernel", "", "target kernel release")
	fs.StringVar(&o.profile, "profile", "", "target distribution kernel profile")
	fs.StringVar(&o.fallback, "fallback", "", "Error or Downgrade")
	fs.StringVar(&o.systemd, "systemd", "", "systemd release of the drop-in dialect")

	if cmd == "compile" {
		fs.StringVar(&o.to, "to", "", "output format: oci, docker, spo, bpf or systemd")
		fs.StringVar(&o.native, "native", "", "architecture of the machine the unit runs on (systemd); the policy is cut to its family")
		fs.StringVar(&o.sdBuild, "systemd-build", "", "use the groups of a distribution build of the systemd release: el9 or el10 (systemd)")
		fs.StringVar(&o.sdGroups, "systemd-groups", "", "use the groups that `FILE` lists, the output of systemd-analyze syscall-filter on the host, or \"host\" to run it on this machine (systemd)")
		fs.BoolVar(&o.groups, "groups", false, "compress system call lists into @groups (systemd)")
		fs.StringVar(&o.lossy, "lossy", "", "strict: write the most restrictive verdict for what systemd cannot express")
		fs.BoolVar(&o.noReset, "no-reset", false, "leave out the empty reset assignments (systemd)")
		fs.BoolVar(&o.noOpt, "no-optimize", false, "skip the optimizer (bpf)")
		fs.StringVar(&o.spoName, "spo-name", "", "metadata.name of the SeccompProfile (spo), by default the name of the policy")
		fs.StringVar(&o.spoBase, "spo-base", "", "spo: write spec.baseProfileName `NAME` and only the rules beyond the shipped baseline NAME")
		fs.StringVar(&o.out, "o", "", "write the output to `FILE` instead of standard output")
		fs.StringVar(&o.name, "name", "", "the document to compile, for a file with several")
		fs.StringVar(&o.manifest, "manifest", "", "also write a JSON manifest of the layers and system calls to `FILE`")
	}

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	if err := o.check(cmd); err != nil {
		say(stderr, "bpf-seccomp: %v\n", err)

		return exitUsage
	}

	files, loadDiags, err := load(fs.Args(), o.builtin, stdin)
	if err != nil {
		say(stderr, "bpf-seccomp: %v\n", err)

		return exitUsage
	}

	t := o.target()
	status := exitOK

	var docs []*policy.Document

	for _, ds := range loadDiags {
		sayRaw(stdout, ds.String())

		status = exitError
	}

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

// check reports the flags that are wrong or do not fit the command, before
// any file is read.
func (o *options) check(cmd string) error {
	if o.arch != "" {
		for _, a := range strings.Split(o.arch, ",") {
			if _, err := seccomp.ParseArch(a); err != nil {
				return fmt.Errorf("-arch: unknown architecture %q (known: %s)", a, archList())
			}
		}
	}

	if _, err := policy.ParseKernel(o.kernel); err != nil {
		return fmt.Errorf("-kernel: %w", err)
	}

	if o.profile != "" {
		if o.kernel != "" {
			return errors.New("-kernel and -profile exclude each other")
		}

		if _, err := kernel.Profile(o.profile); err != nil {
			return fmt.Errorf("-profile: %w", err)
		}
	}

	if cmd != "compile" {
		return nil
	}

	if o.sdBuild != "" && o.sdGroups != "" {
		return errors.New("-systemd-build and -systemd-groups exclude each other")
	}

	if (o.sdBuild != "" || o.sdGroups != "") && o.to != "systemd" {
		return errors.New("-systemd-build and -systemd-groups apply to -to systemd only")
	}

	if o.noOpt && o.to != "bpf" {
		return errors.New("-no-optimize applies to -to bpf only")
	}

	if (o.spoName != "" || o.spoBase != "") && o.to != "spo" {
		return errors.New("-spo-name and -spo-base apply to -to spo only")
	}

	return nil
}

func archList() string {
	var names []string
	for _, a := range seccomp.Arches() {
		names = append(names, a.String())
	}

	return strings.Join(names, ", ")
}

func compile(docs []*policy.Document, o *options, t policy.Target, stdout, stderr io.Writer) int {
	switch o.to {
	case "oci", "docker", "spo", "bpf", "systemd":
	default:
		say(stderr, "bpf-seccomp: compile needs -to oci, docker, spo, bpf or systemd (not %q)\n", o.to)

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
		data = withNewline(data)
	case "docker":
		data, err = c.Docker()
		data = withNewline(data)
	case "spo":
		name := o.spoName
		if name == "" {
			name = c.Name
		}

		data, err = spo(c, name, o, t)
		data = withNewline(data)
	case "systemd":
		data, err = systemd(c, o, stderr)
	case "bpf":
		var prog []cbpf.RawInstruction

		c.Options.NoOptimize = o.noOpt

		if prog, err = c.BPF(); err == nil {
			data = cbpf.Encode(prog, binary.LittleEndian)
			c.Diags = append(c.Diags, c.BPFDiags()...)
		}
	}

	if err != nil {
		if ds := policy.DiagnosticsOf(err); ds != nil {
			sayRaw(stderr, ds.String())
		} else {
			say(stderr, "bpf-seccomp: %s: %v\n", doc.Name(), err)
		}

		return exitError
	}

	for _, d := range c.Diags {
		if d.Severity == policy.SeverityWarning {
			sayln(stderr, d)
		}
	}

	if o.manifest != "" {
		js, err := json.MarshalIndent(c.Manifest(), "", "  ")
		if err == nil {
			err = os.WriteFile(o.manifest, append(js, '\n'), 0o644)
		}

		if err != nil {
			say(stderr, "bpf-seccomp: %v\n", err)

			return exitError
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

// spo renders the SeccompProfile, on the shipped baseline -spo-base names.
func spo(c *policy.Compiled, name string, o *options, t policy.Target) ([]byte, error) {
	if o.spoBase == "" {
		return c.SPO(name)
	}

	f, err := policy.Builtin(o.spoBase)
	if err != nil {
		return nil, fmt.Errorf("-spo-base: %w", err)
	}

	// The base must be compiled for the target the policy resolved to,
	// which may come from the file rather than the flags.
	bt := t
	bt.Architectures = make([]string, len(c.Arches))
	for i, a := range c.Arches {
		bt.Architectures[i] = a.String()
	}

	switch {
	case c.Profile != nil:
		bt.Profile = c.Profile.Name()
	case !c.Kernel.IsZero():
		bt.Kernel = c.Kernel.String()
	}

	base, err := f.Documents[0].Compile(bt)
	if err != nil {
		return nil, fmt.Errorf("-spo-base: %w", err)
	}

	return c.SPOOnBase(name, o.spoBase, base)
}

// withNewline ends text output with a newline.
func withNewline(data []byte) []byte {
	if len(data) > 0 && data[len(data)-1] != '\n' {
		return append(data, '\n')
	}

	return data
}

// sdGroupsHost is the value of -systemd-groups that asks the systemd of this
// machine instead of naming a file.
const sdGroupsHost = "host"

// builtinGroupsNote is said when a drop-in is compiled with the group tables
// built into the command.
const builtinGroupsNote = "bpf-seccomp: note: built-in systemd groups in use; -systemd-groups takes those of the host\n"

// systemdAnalyze returns the group listing of the systemd of this machine.
// Tests replace it.
var systemdAnalyze = func() ([]byte, error) {
	out, err := osexec.Command("systemd-analyze", "--no-pager", "syscall-filter").Output()
	if err != nil {
		return nil, fmt.Errorf("%s needs systemd-analyze on this machine: %w", sdGroupsHost, err)
	}

	return out, nil
}

// readSystemdGroups returns the listing that -systemd-groups names: a file,
// or the systemd of this machine for "host" (a file of that name is ./host).
func readSystemdGroups(name string) ([]byte, error) {
	if name == sdGroupsHost {
		return systemdAnalyze()
	}

	return os.ReadFile(name)
}

// systemd renders the drop-in and reports the infos next to it.
func systemd(c *policy.Compiled, o *options, stderr io.Writer) ([]byte, error) {
	so := policy.SystemdOptions{Groups: o.groups, NoReset: o.noReset, Build: o.sdBuild}

	switch {
	case o.sdGroups != "":
		listing, err := readSystemdGroups(o.sdGroups)
		if err != nil {
			return nil, fmt.Errorf("-systemd-groups: %w", err)
		}

		so.GroupTable, err = seccomp.ParseSystemdGroups(listing)
		if err != nil {
			return nil, fmt.Errorf("-systemd-groups %s: %w", o.sdGroups, err)
		}
	case o.sdBuild == "":
		sayRaw(stderr, builtinGroupsNote)
	}

	switch strings.ToLower(o.lossy) {
	case "":
	case "strict":
		so.Lossy = policy.LossyStrict
	default:
		return nil, fmt.Errorf("-lossy takes strict, not %q", o.lossy)
	}

	if o.native != "" {
		a, err := seccomp.ParseArch(o.native)
		if err != nil {
			return nil, err
		}

		so.Native = a
	}

	data, infos, err := c.Systemd(so)

	sayRaw(stderr, infos.String())

	return data, err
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

// checkedHost is the machine that check reads. Tests replace it.
var checkedHost = thisHost

// load reads the files named on the command line, "-" being standard input,
// or the shipped baseline.
func load(args []string, builtin string, stdin io.Reader) ([]*policy.File, []policy.Diagnostics, error) {
	if builtin != "" {
		if len(args) > 0 {
			return nil, nil, errors.New("give a file or -builtin, not both")
		}

		f, err := policy.Builtin(builtin)
		if err != nil {
			return nil, nil, err
		}

		return []*policy.File{f}, nil, nil
	}

	if len(args) == 0 {
		return nil, nil, errors.New("no policy file given")
	}

	var (
		files []*policy.File
		diags []policy.Diagnostics
	)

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
				diags = append(diags, ds)

				continue
			}

			return nil, nil, err
		}

		files = append(files, f)
	}

	return files, diags, nil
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
