package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/tehmaze/bpf/internal/libseccomp"
	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/policy"
)

// The kinds of the findings of check. They are stable.
const (
	kindUnknownSyscall     = "kernel-syscall-unknown"
	kindSyscallsUnreadable = "kernel-syscalls-unreadable"
	kindDrops              = "libseccomp-drops"
	kindLibseccompUnknown  = "libseccomp-unknown"
	kindAction             = "action-unavailable"
	kindFlag               = "flag-unavailable"
	kindErrno              = "errno-clamped"
	kindInForce            = "filter-in-force"
	kindUnavailable        = "check-unavailable"
)

// The severities of a finding, most serious first.
const (
	sevError   = "error"
	sevWarning = "warning"
	sevInfo    = "info"
)

type finding struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Message  string `json:"message"`

	// Syscalls are the system calls the finding is about.
	Syscalls []string `json:"syscalls,omitempty"`
}

// hostReport is what check learned about the machine.
type hostReport struct {
	OS     string `json:"os"`
	Kernel string `json:"kernel,omitempty"`
	Arch   string `json:"arch,omitempty"`

	// Libseccomp is the version the rule names were judged with, and
	// LibseccompSource where it comes from: flag, profile or host.
	Libseccomp       string `json:"libseccomp,omitempty"`
	LibseccompSource string `json:"libseccompSource,omitempty"`

	// Syscalls is where the system calls of the kernel were read.
	Syscalls string `json:"syscalls,omitempty"`
}

type report struct {
	Findings []finding  `json:"findings"`
	Host     hostReport `json:"host"`

	// checked is set once any check could run.
	checked bool
}

func (r *report) add(kind, severity string, format string, args ...any) *finding {
	r.Findings = append(r.Findings, finding{Kind: kind, Severity: severity, Message: fmt.Sprintf(format, args...)})

	return &r.Findings[len(r.Findings)-1]
}

type checkOptions struct {
	options

	libseccomp string
	format     string
	pid        int
}

func runCheck(args []string, stdin io.Reader, stdout, stderr io.Writer, h *host) int {
	var o checkOptions

	fl := flag.NewFlagSet("bpf-seccomp check", flag.ContinueOnError)
	fl.SetOutput(stderr)
	fl.StringVar(&o.builtin, "builtin", "", "use the shipped baseline `NAME`")
	fl.StringVar(&o.name, "name", "", "the document to check, for a file with several")
	fl.StringVar(&o.arch, "arch", "", "architectures, comma separated")
	fl.StringVar(&o.profile, "profile", "", "target distribution kernel profile")
	fl.StringVar(&o.libseccomp, "libseccomp", "", "libseccomp `VERSION` of the machine that loads the policy")
	fl.IntVar(&o.pid, "pid", 0, "report whether a filter is in force for process `N`")
	fl.StringVar(&o.format, "format", "text", "text or json")

	if err := fl.Parse(args); err != nil {
		return exitUsage
	}

	usageError := func(err error) int {
		say(stderr, "bpf-seccomp: %v\n", err)

		return exitUsage
	}

	if err := o.check("check"); err != nil {
		return usageError(err)
	}

	if o.format != "text" && o.format != "json" {
		return usageError(fmt.Errorf("-format takes text or json, not %q", o.format))
	}

	pidSet := false

	fl.Visit(func(f *flag.Flag) { pidSet = pidSet || f.Name == "pid" })

	if pidSet && o.pid <= 0 {
		return usageError(errors.New("-pid takes a process ID above 0"))
	}

	if o.libseccomp != "" {
		if _, _, ok := libseccomp.Release(o.libseccomp); !ok {
			return usageError(fmt.Errorf("-libseccomp: %q is not a version from %s on", o.libseccomp, libseccomp.Releases()[0]))
		}
	}

	r := &report{Findings: []finding{}, Host: hostReport{OS: h.os}}

	if h.os == "linux" {
		r.Host.Kernel = h.release()

		if a, ok := h.arch(); ok {
			r.Host.Arch = a.String()
		}
	}

	in, status := loadCheckInput(fl.Args(), &o, stdin, stdout, stderr, h)
	if status != exitOK {
		return status
	}

	h.checkSyscalls(r, in)
	checkLibseccomp(r, in, &o, h)
	h.checkFeatures(r, in)

	if pidSet {
		if err := h.checkPID(r, o.pid); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				err = fmt.Errorf("-pid: no process %d", o.pid)
			}

			return usageError(err)
		}
	}

	sortFindings(r.Findings)

	var err error

	if o.format == "json" {
		err = writeJSON(stdout, r)
	} else {
		err = writeText(stdout, r)
	}

	if err != nil {
		return usageError(err)
	}

	switch {
	case !r.checked:
		say(stderr, "bpf-seccomp: nothing could be checked\n")

		return exitUsage
	case slices.ContainsFunc(r.Findings, func(f finding) bool { return f.Severity != sevInfo }):
		return exitError
	}

	return exitOK
}

func sortFindings(f []finding) {
	rank := map[string]int{sevError: 0, sevWarning: 1, sevInfo: 2}

	slices.SortStableFunc(f, func(a, b finding) int { return rank[a.Severity] - rank[b.Severity] })
}

func writeJSON(w io.Writer, r *report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)

	return enc.Encode(r)
}

func writeText(w io.Writer, r *report) error {
	var b bytes.Buffer

	n := map[string]int{}

	for _, f := range r.Findings {
		n[f.Severity]++

		fmt.Fprintf(&b, "%s %s: %s\n", f.Kind, f.Severity, f.Message)
	}

	fmt.Fprintf(&b, "check: %d %s, %d %s, %d %s", n[sevError], plural(n[sevError], "error"),
		n[sevWarning], plural(n[sevWarning], "warning"), n[sevInfo], plural(n[sevInfo], "info"))

	var about []string

	h := r.Host

	if h.Kernel != "" {
		about = append(about, strings.TrimSpace("kernel "+h.Kernel+" "+h.Arch))
	}

	if h.Syscalls != "" {
		about = append(about, "system calls read from "+h.Syscalls)
	}

	if h.Libseccomp != "" {
		source := map[string]string{"flag": "-libseccomp", "profile": "-profile", "host": "this machine"}[h.LibseccompSource]
		about = append(about, "libseccomp "+h.Libseccomp+" from "+source)
	}

	if len(about) > 0 {
		fmt.Fprintf(&b, " (%s)", strings.Join(about, "; "))
	}

	b.WriteByte('\n')

	_, err := w.Write(b.Bytes())

	return err
}

func plural(n int, word string) string {
	if n == 1 || word == "info" {
		return word
	}

	return word + "s"
}

// view is one reading of the input: a policy and the architectures it is
// checked for. A Docker profile has one for each architecture, every other
// input one.
type view struct {
	policy *seccomp.Policy
	arches []seccomp.Arch
}

// checkInput is the policy to check. It is empty when none is given.
type checkInput struct {
	views []view

	// flags are the filter flags the policy asks the runtime for.
	flags []string
}

func (in *checkInput) given() bool { return len(in.views) > 0 }

// defaultAllows reports whether a call that no rule names runs.
func defaultAllows(p *seccomp.Policy) bool {
	k := p.DefaultAction.Kind()

	return k == seccomp.ActAllow || k == seccomp.ActLog
}

// loadCheckInput reads the policy of the command line: a YAML document, a
// shipped baseline, or a compiled OCI or Docker profile, told apart by their
// content.
func loadCheckInput(args []string, o *checkOptions, stdin io.Reader, stdout, stderr io.Writer, h *host) (*checkInput, int) {
	usageError := func(format string, a ...any) (*checkInput, int) {
		say(stderr, "bpf-seccomp: "+format+"\n", a...)

		return nil, exitUsage
	}

	if len(args) == 0 && o.builtin == "" {
		return &checkInput{}, exitOK
	}

	if len(args) > 1 {
		return usageError("check takes one policy")
	}

	if o.builtin == "" {
		var (
			data []byte
			err  error
		)

		if args[0] == "-" {
			data, err = io.ReadAll(stdin)
			stdin = bytes.NewReader(data)
		} else {
			data, err = os.ReadFile(args[0])
		}

		if err != nil {
			return usageError("%v", err)
		}

		if kind := jsonProfile(data); kind != "" {
			if o.name != "" {
				return usageError("-name applies to policy files, not to a %s profile", kind)
			}

			in, err := profileInput(data, kind, o, h)
			if err != nil {
				return usageError("%s: %v", args[0], err)
			}

			return in, exitOK
		}
	}

	files, diags, err := load(args, o.builtin, stdin)
	if err != nil {
		return usageError("%v", err)
	}

	t := o.target()

	var docs []*policy.Document

	status := exitOK

	for _, ds := range diags {
		sayRaw(stderr, ds.String())

		status = exitError
	}

	for _, f := range files {
		ds := f.Validate(t)
		if ds.HasErrors() {
			sayRaw(stderr, ds.String())

			status = exitError
		}

		docs = append(docs, f.Documents...)
	}

	if status != exitOK {
		return nil, status
	}

	doc, err := pick(docs, o.name)
	if err != nil {
		return usageError("%v", err)
	}

	c, err := doc.Compile(t)
	if err != nil {
		say(stderr, "%v\n", err)

		return nil, exitError
	}

	arches := c.Arches

	// Without -arch, a check of this machine is about the calls it runs.
	if o.arch == "" {
		if run := h.runs(); len(run) > 0 {
			both := slices.DeleteFunc(slices.Clone(arches), func(a seccomp.Arch) bool { return !slices.Contains(run, a) })
			if len(both) > 0 {
				arches = both
			}
		}
	}

	return &checkInput{views: []view{{c.Policy, arches}}, flags: c.Runtime.Flags}, exitOK
}

// jsonProfile returns "OCI" or "Docker" when data is a compiled JSON profile,
// and "" for anything else.
func jsonProfile(data []byte) string {
	var p struct {
		DefaultAction *string          `json:"defaultAction"`
		DefaultErrno  *string          `json:"defaultErrno"`
		ArchMap       []any            `json:"archMap"`
		Syscalls      []map[string]any `json:"syscalls"`
	}

	if json.Unmarshal(data, &p) != nil || p.DefaultAction == nil {
		return ""
	}

	if p.ArchMap != nil || p.DefaultErrno != nil {
		return "Docker"
	}

	for _, s := range p.Syscalls {
		for _, k := range []string{"name", "includes", "excludes", "errno", "comment"} {
			if _, ok := s[k]; ok {
				return "Docker"
			}
		}
	}

	return "OCI"
}

func profileInput(data []byte, kind string, o *checkOptions, h *host) (*checkInput, error) {
	var runtime struct {
		Flags []string `json:"flags"`
	}

	if err := json.Unmarshal(data, &runtime); err != nil {
		return nil, err
	}

	in := &checkInput{flags: runtime.Flags}

	var arches []seccomp.Arch

	if o.arch != "" {
		for _, s := range strings.Split(o.arch, ",") {
			a, err := seccomp.ParseArch(s)
			if err != nil {
				return nil, err
			}

			arches = append(arches, a)
		}
	}

	native, known := h.arch()

	if kind == "OCI" {
		p, err := seccomp.ParseOCI(data)
		if err != nil {
			return nil, err
		}

		if arches == nil {
			arches = p.Arches
		}

		if len(arches) == 0 && known {
			arches = []seccomp.Arch{native}
		}

		in.views = []view{{p, arches}}

		return in, nil
	}

	release := ""

	switch {
	case o.profile != "":
		set, err := kernel.Profile(o.profile)
		if err != nil {
			return nil, err
		}

		release = set.Release()
	case h.os == "linux":
		release = h.release()
	}

	if arches == nil {
		if !known {
			return nil, errors.New("give -arch: the architecture of this machine is not one a Docker profile can name")
		}

		arches = []seccomp.Arch{native}
	}

	for _, a := range arches {
		p, err := seccomp.ParseDocker(data, seccomp.DockerOptions{
			Arch:          a,
			Caps:          seccomp.DockerDefaultCapabilities(),
			KernelVersion: release,
		})
		if err != nil {
			return nil, err
		}

		of := []seccomp.Arch{a}
		if o.arch == "" {
			of = p.Arches
		}

		in.views = append(in.views, view{p, of})
	}

	return in, nil
}
