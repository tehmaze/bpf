package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/policy"
	"github.com/tehmaze/bpf/seccomp/yamlprofile"
)

// importOptions are the flags of import.
type importOptions struct {
	from     string
	name     string
	arch     string
	caps     string
	kernel   string
	noGroups bool
	out      string
}

// imported is a profile read for one choice of its conditions.
type imported struct {
	policy *seccomp.Policy

	// name is what the profile calls itself, if it does.
	name string

	// description says which choice the policy is for, for a profile with
	// conditions.
	description string

	notes []string
}

// flagError is an error of the flags that shows only once the profile is read.
type flagError struct{ msg string }

func (e *flagError) Error() string { return e.msg }

// runImport is the command import: it writes a policy that decides as a
// profile of another format does.
func runImport(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var o importOptions

	fs := flag.NewFlagSet("bpf-seccomp import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.from, "from", "", "input format: oci, docker or spo")
	fs.StringVar(&o.name, "name", "", "metadata.name of the policy; picks the document of an spo file with several")
	fs.StringVar(&o.arch, "arch", "", "architectures of the policy, comma separated")
	fs.StringVar(&o.caps, "caps", "", "docker: capabilities of the container, comma separated, or none")
	fs.StringVar(&o.kernel, "kernel", "", "docker: kernel release of the host")
	fs.BoolVar(&o.noGroups, "no-groups", false, "write every system call by name")
	fs.StringVar(&o.out, "o", "", "write the policy to `FILE` instead of standard output")

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	arches, caps, err := o.check(fs.Args())
	if err != nil {
		say(stderr, "bpf-seccomp: %v\n", err)

		return exitUsage
	}

	file := fs.Arg(0)

	var data []byte

	if file == "-" {
		data, err = io.ReadAll(stdin)
		file = "<stdin>"
	} else {
		data, err = os.ReadFile(file)
	}

	if err != nil {
		say(stderr, "bpf-seccomp: %v\n", err)

		return exitUsage
	}

	var in *imported

	switch o.from {
	case "oci":
		in, err = importOCI(data, arches)
	case "docker":
		in, err = importDocker(data, arches, caps, o.kernel)
	case "spo":
		in, err = importSPO(data, arches, o.name)
	}

	if err != nil {
		say(stderr, "bpf-seccomp: %s: %v\n", file, err)

		var fe *flagError
		if errors.As(err, &fe) {
			return exitUsage
		}

		return exitError
	}

	name := o.name
	if o.from == "spo" {
		// -name of a file with several documents is the name of one.
		name = dnsLabel(o.name)
	}

	for _, s := range []string{in.name, fileStem(file), "imported"} {
		if name == "" && s != "<stdin>" {
			name = dnsLabel(s)
		}
	}

	opts := policy.MarshalOptions{Name: name, Description: in.description, NoGroups: o.noGroups}

	out, err := policy.Marshal(in.policy, opts)
	if err != nil {
		say(stderr, "bpf-seccomp: %s: %v\n", file, err)

		if rest := withoutI386(in.policy, opts, err); rest != "" {
			say(stderr, "bpf-seccomp: it can be said without i386: import with -arch %s\n", rest)
		}

		return exitError
	}

	for _, n := range in.notes {
		say(stderr, "bpf-seccomp: note: %s\n", n)
	}

	if o.out != "" {
		err = os.WriteFile(o.out, out, 0o644)
	} else {
		_, err = stdout.Write(out)
	}

	if err != nil {
		say(stderr, "bpf-seccomp: %v\n", err)

		return exitError
	}

	return exitOK
}

// check reports the flags that are wrong or do not fit the format, and
// returns the architectures and capabilities they name. A nil caps is the
// default set of Docker.
func (o *importOptions) check(files []string) (arches []seccomp.Arch, caps []string, err error) {
	switch o.from {
	case "oci", "docker", "spo":
	default:
		return nil, nil, fmt.Errorf("import needs -from oci, docker or spo (not %q)", o.from)
	}

	if len(files) != 1 {
		return nil, nil, errors.New("import takes one profile, or - for standard input, after the flags")
	}

	if o.from != "docker" && (o.caps != "" || o.kernel != "") {
		return nil, nil, errors.New("-caps and -kernel apply to -from docker only")
	}

	if o.name != "" && o.from != "spo" && dnsLabel(o.name) != o.name {
		return nil, nil, fmt.Errorf("-name %q is not a DNS label", o.name)
	}

	if o.arch != "" {
		for _, s := range strings.Split(o.arch, ",") {
			a, err := seccomp.ParseArch(s)
			if err != nil {
				return nil, nil, fmt.Errorf("-arch: unknown architecture %q (known: %s)", s, archList())
			}

			if !slices.Contains(arches, a) {
				arches = append(arches, a)
			}
		}
	}

	if _, err := bpf.ParseKernelVersion(o.kernel); err != nil {
		return nil, nil, fmt.Errorf("-kernel: %w", err)
	}

	switch o.caps {
	case "":
	case "none":
		caps = []string{}
	default:
		for _, s := range strings.Split(o.caps, ",") {
			c := "CAP_" + strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(s)), "CAP_")
			if !slices.Contains(capabilities, c) {
				return nil, nil, fmt.Errorf("-caps: unknown capability %q", s)
			}

			caps = append(caps, c)
		}
	}

	return arches, caps, nil
}

// capabilities are the capabilities of Linux, as <linux/capability.h> names
// them.
var capabilities = strings.Fields(`
	CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_FSETID CAP_KILL CAP_SETGID CAP_SETUID
	CAP_SETPCAP CAP_LINUX_IMMUTABLE CAP_NET_BIND_SERVICE CAP_NET_BROADCAST CAP_NET_ADMIN CAP_NET_RAW
	CAP_IPC_LOCK CAP_IPC_OWNER CAP_SYS_MODULE CAP_SYS_RAWIO CAP_SYS_CHROOT CAP_SYS_PTRACE CAP_SYS_PACCT
	CAP_SYS_ADMIN CAP_SYS_BOOT CAP_SYS_NICE CAP_SYS_RESOURCE CAP_SYS_TIME CAP_SYS_TTY_CONFIG CAP_MKNOD
	CAP_LEASE CAP_AUDIT_WRITE CAP_AUDIT_CONTROL CAP_SETFCAP CAP_MAC_OVERRIDE CAP_MAC_ADMIN CAP_SYSLOG
	CAP_WAKE_ALARM CAP_BLOCK_SUSPEND CAP_AUDIT_READ CAP_PERFMON CAP_BPF CAP_CHECKPOINT_RESTORE`)

// importOCI reads an OCI seccomp object.
func importOCI(data []byte, arches []seccomp.Arch) (*imported, error) {
	// The OCI reader ignores the fields it does not know, so a Docker
	// profile would lose its conditions without a word.
	var probe struct {
		ArchMap  []json.RawMessage `json:"archMap"`
		Syscalls []struct {
			Includes json.RawMessage `json:"includes"`
			Excludes json.RawMessage `json:"excludes"`
		} `json:"syscalls"`
		Flags        []string `json:"flags"`
		ListenerPath string   `json:"listenerPath"`
	}

	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, err
	}

	docker := len(probe.ArchMap) > 0
	for _, s := range probe.Syscalls {
		docker = docker || len(s.Includes) > 0 && string(s.Includes) != "{}" || len(s.Excludes) > 0 && string(s.Excludes) != "{}"
	}

	if docker {
		return nil, errors.New("this is a Docker profile with conditions: use -from docker")
	}

	p, err := seccomp.ParseOCI(data)
	if err != nil {
		return nil, err
	}

	in := &imported{policy: p, notes: runtimeNotes(probe.Flags, probe.ListenerPath)}

	return in, in.setArches(arches)
}

// setArches cuts the architectures of the profile to those asked for, or
// gives a profile without any its architectures.
func (in *imported) setArches(arches []seccomp.Arch) error {
	p := in.policy

	if len(p.Arches) == 0 {
		p.Arches = arches

		if len(arches) == 0 {
			p.Arches = []seccomp.Arch{seccomp.ArchX86_64}
			in.notes = append(in.notes, "the profile names no architecture: the policy is for x86_64 (-arch sets others)")
		}

		return nil
	}

	return in.cutArches(arches)
}

func (in *imported) cutArches(arches []seccomp.Arch) error {
	if len(arches) == 0 {
		return nil
	}

	for _, a := range arches {
		if !slices.Contains(in.policy.Arches, a) {
			return &flagError{fmt.Sprintf("-arch: the profile is not for %v, only for %s", a, joinArches(in.policy.Arches, ", "))}
		}
	}

	in.policy.Arches = arches

	return nil
}

// importDocker resolves the conditions of a Docker profile for a container
// on the first of arches, x86_64 by default.
func importDocker(data []byte, arches []seccomp.Arch, caps []string, kernel string) (*imported, error) {
	native := seccomp.ArchX86_64
	if len(arches) > 0 {
		native = arches[0]

		// x32 and i386 programs run in the containers of x86_64.
		if (native == seccomp.ArchX32 || native == seccomp.ArchI386) && slices.Contains(arches, seccomp.ArchX86_64) {
			native = seccomp.ArchX86_64
		}
	}

	defaults := caps == nil
	if defaults {
		caps = seccomp.DockerDefaultCapabilities()
	}

	p, err := seccomp.ParseDocker(data, seccomp.DockerOptions{Arch: native, Caps: caps, KernelVersion: kernel})
	if err != nil {
		return nil, err
	}

	var extra struct {
		Flags        []string `json:"flags"`
		ListenerPath string   `json:"listenerPath"`
	}

	if err := json.Unmarshal(data, &extra); err != nil {
		return nil, err
	}

	in := &imported{policy: p, notes: runtimeNotes(extra.Flags, extra.ListenerPath)}

	if err := in.cutArches(arches); err != nil {
		return nil, err
	}

	with := "the capabilities " + strings.Join(caps, ", ")

	switch {
	case defaults:
		with = "Docker's default capabilities"
	case len(caps) == 0:
		with = "no capabilities"
	}

	on := "a kernel that meets every minKernel"
	if kernel != "" && kernel != "latest" {
		on = "kernel " + kernel
	}

	choice := fmt.Sprintf("%s, %s and %s", joinArches(p.Arches, ", "), with, on)
	in.description = "Imported from a Docker profile for " + choice + "."
	in.notes = append(in.notes, "the Docker profile is resolved for "+choice)

	return in, nil
}

// importSPO reads a SeccompProfile. Base profiles are the other documents of
// the file.
func importSPO(data []byte, arches []seccomp.Arch, name string) (*imported, error) {
	docs, names, err := spoDocuments(data)
	if err != nil {
		return nil, err
	}

	pick := 0

	switch {
	case len(docs) == 0:
		return nil, errors.New("no SeccompProfile in the file")
	case len(docs) > 1:
		pick = slices.Index(names, name)
		if pick < 0 {
			return nil, &flagError{fmt.Sprintf("%d documents: choose one with -name (%s)", len(docs), strings.Join(names, ", "))}
		}
	}

	prof, err := yamlprofile.ParseSPO(docs[pick], yamlprofile.SPOOptions{
		Resolve: func(base string) ([]byte, error) {
			if i := slices.Index(names, base); i >= 0 {
				return docs[i], nil
			}

			return nil, errors.New("not in the file: append its document, separated by ---")
		},
	})
	if err != nil {
		return nil, err
	}

	in := &imported{policy: prof.Policy, name: prof.Name, notes: runtimeNotes(prof.Flags, prof.ListenerPath)}

	return in, in.setArches(arches)
}

var documentStart = regexp.MustCompile(`(?m)^---([ \t].*)?$`)

// spoDocuments splits a stream of YAML documents and returns their names.
// Each document keeps the line numbers it has in the file.
func spoDocuments(data []byte) (docs [][]byte, names []string, err error) {
	text := string(data)
	starts := []int{0}

	for _, m := range documentStart.FindAllStringIndex(text, -1) {
		starts = append(starts, m[0])
	}

	for i, from := range starts {
		to := len(text)
		if i+1 < len(starts) {
			to = starts[i+1]
		}

		doc := []byte(strings.Repeat("\n", strings.Count(text[:from], "\n")) + text[from:to])

		var head struct {
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
		}

		var node yaml.Node
		if err := yaml.Unmarshal(doc, &node); err != nil {
			return nil, nil, err
		}

		// A segment without content, such as the comment above the first ---.
		if len(node.Content) == 0 || node.Content[0].Tag == "!!null" {
			continue
		}

		if err := node.Decode(&head); err != nil {
			return nil, nil, err
		}

		docs = append(docs, doc)
		names = append(names, head.Metadata.Name)
	}

	return docs, names, nil
}

// runtimeNotes says which fields about the installation of the filter the
// policy does not take over.
func runtimeNotes(flags []string, listenerPath string) []string {
	var notes []string

	if len(flags) > 0 {
		notes = append(notes, "not imported: the flags "+strings.Join(flags, ", ")+" (see spec.runtime)")
	}

	if listenerPath != "" {
		notes = append(notes, "not imported: listenerPath and listenerMetadata (see spec.runtime)")
	}

	return notes
}

// withoutI386 returns the architectures to import for when only i386 keeps
// the policy from being written, else "".
func withoutI386(p *seccomp.Policy, opts policy.MarshalOptions, err error) string {
	if !errors.Is(err, seccomp.ErrNotRepresentable) || len(p.Arches) < 2 || !slices.Contains(p.Arches, seccomp.ArchI386) {
		return ""
	}

	q := *p
	q.Arches = slices.DeleteFunc(slices.Clone(p.Arches), func(a seccomp.Arch) bool { return a == seccomp.ArchI386 })

	if _, err := policy.Marshal(&q, opts); err != nil {
		return ""
	}

	return joinArches(q.Arches, ",")
}

func joinArches(arches []seccomp.Arch, sep string) string {
	s := make([]string, len(arches))
	for i, a := range arches {
		s[i] = a.String()
	}

	return strings.Join(s, sep)
}

// fileStem is the base name of a profile without its extensions, such as
// "web" for web.oci.json.
func fileStem(path string) string {
	name := filepath.Base(path)

	for _, ext := range []string{".json", ".yaml", ".yml", ".oci", ".docker", ".spo"} {
		name = strings.TrimSuffix(name, ext)
	}

	return name
}

var notLabel = regexp.MustCompile(`[^a-z0-9]+`)

// dnsLabel makes a DNS label of s, or "" if s has no letter or digit.
func dnsLabel(s string) string {
	s = strings.Trim(notLabel.ReplaceAllString(strings.ToLower(s), "-"), "-")

	return strings.TrimRight(s[:min(len(s), 63)], "-")
}
