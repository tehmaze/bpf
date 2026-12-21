package tetragondiff

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/harness/tetragonvm/bpfpolicy"
	"github.com/tehmaze/bpf/internal/tetragon/scenario"
	"github.com/tehmaze/bpf/tetragon"
)

// Environment variables of the test.
const (
	// EnvOptIn enables the kernel test when set to "1".
	EnvOptIn = "TETRAGON_DIFF"

	// EnvDir names the directory with the extracted bpf_*.o objects.
	EnvDir = "TETRAGON_DIFF_DIR"

	// EnvCorpus names the corpus of recorded cases, the directory that holds
	// one directory for each case.
	EnvCorpus = "TETRAGON_DIFF_CORPUS"
)

// corpusRelative is the corpus of the repository, relative to this package.
const corpusRelative = "../../../tetragon/testdata/oracle/v1.8.0"

// CorpusDir returns the corpus of recorded cases: EnvCorpus, else the corpus
// in the repository.
func CorpusDir() string {
	if d := os.Getenv(EnvCorpus); d != "" {
		return d
	}
	return corpusRelative
}

// atFDCWD is AT_FDCWD as a register value.
const atFDCWD = -100

// argKind says what a raw argument of a system call is.
type argKind int

const (
	// argNum is a register value.
	argNum argKind = iota

	// argStr is a user space string.
	argStr
)

// Arg is one argument of the hooked function before the type of a hook
// turns it into a value.
type Arg struct {
	Kind argKind
	Num  int64
	Str  string
}

// Step is one run of the workload helper and the call to the hooked function
// it makes.
type Step struct {
	// Name is the name of the step in the scenario.
	Name string

	// Bin is the path of the helper the agent saw, which the programs find
	// in the execve map as the binary of the process.
	Bin string

	// Args is the command line of the helper after its name.
	Args []string

	// Function is the hooked function without the architecture prefix of a
	// system call, such as "sys_openat".
	Function string

	// Raw are the arguments of the call, by index.
	Raw []Arg
}

// Plan is a corpus case: the policy and the steps of its scenario.
type Plan struct {
	// Name is the name of the case, its directory in the corpus.
	Name string

	// Dir is the directory of the case.
	Dir string

	// Policy is the parsed policy and Hooks its hooks. Each hook gets
	// program set of its own, as the agent loads them with kprobe multi
	// disabled.
	Policy *tetragon.Policy
	Hooks  []*tetragon.Hook

	// Steps are the steps of the scenario, in order. A step that the plan
	// cannot turn into a call has no Function and is Skipped.
	Steps []Step

	// Skipped says why a step is outside what the plan covers, by step
	// name.
	Skipped map[string]string

	// Recorded is, by step name, whether the agent posted an event for the
	// step in the recorded run, and RecordedKnown whether the case has an
	// export to tell.
	Recorded      map[string]bool
	RecordedKnown bool
}

// LoadPlan reads the case called name from the corpus in dir.
func LoadPlan(dir, name string) (*Plan, error) {
	cdir := filepath.Join(dir, name)
	pols, err := tetragon.ParseFile(filepath.Join(cdir, "policy.yaml"), tetragon.ParseOptions{Release: tetragon.ReleaseLatest})
	if err != nil {
		return nil, fmt.Errorf("case %s: %w", name, err)
	}
	if len(pols) != 1 {
		return nil, fmt.Errorf("case %s: the policy file has %d policies", name, len(pols))
	}
	b, err := os.ReadFile(filepath.Join(cdir, "scenario.yaml"))
	if err != nil {
		return nil, err
	}
	sc, err := scenario.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("case %s: %w", name, err)
	}
	p := &Plan{Name: name, Dir: cdir, Policy: pols[0], Hooks: pols[0].Hooks(), Skipped: map[string]string{}}
	for _, s := range sc.Steps {
		st := Step{Name: s.Name, Bin: s.Bin, Args: slices.Clone(s.Args)}
		fn, raw, err := stepCall(s.Args)
		if err != nil {
			p.Skipped[s.Name] = err.Error()
		} else {
			st.Function, st.Raw = fn, raw
		}
		p.Steps = append(p.Steps, st)
	}
	if err := p.readRecorded(); err != nil {
		return nil, err
	}
	return p, nil
}

// readRecorded notes which steps the agent posted an event for: the process of
// the step (its pid in outcomes.json) has a kprobe event in the export.
func (p *Plan) readRecorded() error {
	ob, err := os.ReadFile(filepath.Join(p.Dir, "outcomes.json"))
	if err != nil {
		return err
	}
	out, err := scenario.ReadOutcomes(ob)
	if err != nil {
		return fmt.Errorf("case %s: %w", p.Name, err)
	}
	f, err := os.Open(filepath.Join(p.Dir, "export.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	set, err := tetragon.ReadExport(f, "export.json")
	if err != nil {
		return fmt.Errorf("case %s: %w", p.Name, err)
	}
	posted := map[uint32]bool{}
	for _, e := range set.Events {
		if e.Kind == tetragon.EventKprobe && e.Observed != nil && e.Observed.PolicyName == p.Policy.Name {
			posted[e.Process.PID] = true
		}
	}
	p.Recorded, p.RecordedKnown = map[string]bool{}, true
	for _, s := range out.Steps {
		p.Recorded[s.Name] = posted[uint32(s.PID)] //nolint:gosec // a pid.
	}
	return nil
}

// normFn drops the architecture prefix of a system call symbol.
func normFn(s string) string {
	for _, pre := range []string{"__x64_", "__arm64_"} {
		s = strings.TrimPrefix(s, pre)
	}
	return s
}

// stepCall returns the hooked function and arguments of the system call that
// the helper makes for the command line args. Only the operations of the cases
// the differential covers are known.
func stepCall(args []string) (fn string, raw []Arg, err error) {
	if len(args) == 0 {
		return "", nil, errors.New("the step has no command")
	}
	op, a := args[0], args[1:]
	switch op {
	case "unlink":
		if len(a) != 1 {
			return "", nil, errors.New("unlink takes one path")
		}
		return "sys_unlink", []Arg{{Kind: argStr, Str: a[0]}}, nil
	case "openat":
		if len(a) < 3 {
			return "", nil, errors.New("openat takes a directory, a path and flags")
		}
		dirfd := int64(atFDCWD)
		if a[0] != "cwd" {
			n, err := strconv.ParseInt(a[0], 10, 64)
			if err != nil {
				return "", nil, fmt.Errorf("openat directory: %w", err)
			}
			dirfd = n
		}
		flags, err := openFlags(a[2])
		if err != nil {
			return "", nil, err
		}
		mode := int64(0o644)
		if len(a) > 3 {
			m, err := strconv.ParseInt(a[3], 0, 64)
			if err != nil {
				return "", nil, fmt.Errorf("openat mode: %w", err)
			}
			mode = m
		}
		return "sys_openat", []Arg{{Num: dirfd}, {Kind: argStr, Str: a[1]}, {Num: flags}, {Num: mode}}, nil
	}
	return "", nil, fmt.Errorf("the operation %q is outside this differential", op)
}

// openFlags are the flags of the helper's open operations: names joined by "|"
// or a number. The values are those of the Linux uapi on x86_64 and arm64.
func openFlags(s string) (int64, error) {
	if n, err := strconv.ParseInt(s, 0, 64); err == nil {
		return n, nil
	}
	bits := map[string]int64{
		"rdonly": 0, "wronly": 0o1, "rdwr": 0o2, "creat": 0o100, "excl": 0o200,
		"trunc": 0o1000, "append": 0o2000, "nonblock": 0o4000, "cloexec": 0o2000000,
	}
	var f int64
	for _, name := range strings.Split(s, "|") {
		v, ok := bits[strings.ToLower(strings.TrimSpace(name))]
		if !ok {
			return 0, fmt.Errorf("unknown open flag %q", name)
		}
		f |= v
	}
	return f, nil
}

// HooksFor returns the hooks that the step reaches, by index into Plan.Hooks.
func (p *Plan) HooksFor(st Step) []int {
	var out []int
	for i, h := range p.Hooks {
		if st.Function != "" && normFn(h.Call) == st.Function {
			out = append(out, i)
		}
	}
	return out
}

// Call builds the call of the step as the machine of hook h runs it, for the
// process with the given pid. result is the value the function returns, as a
// register image; it matters for a hook with a return probe.
func (st Step) Call(h *tetragon.Hook, pid, uid uint32, result uint64) bpfpolicy.Call {
	c := bpfpolicy.Call{
		Process: bpfpolicy.Process{PID: pid, TGID: pid, UID: uid, Binary: st.Bin, Comm: commOf(st.Bin)},
		Syscall: h.Syscall,
		Return:  h.Return,
		Result:  result,
	}
	for _, r := range st.Raw {
		switch r.Kind {
		case argStr:
			c.Args = append(c.Args, bpfpolicy.Arg{Str: r.Str, Text: true})
		case argNum:
			c.Args = append(c.Args, bpfpolicy.Arg{Int: uint64(r.Num)}) //nolint:gosec // register image.
		}
	}
	return c
}

// commOf is the command name the kernel keeps for a binary.
func commOf(binary string) string {
	c := path.Base(binary)
	return c[:min(len(c), 15)]
}

// ReturnRegister is the value of the return register after a system call
// that returned ret with errno: the negated errno for a failed call.
func ReturnRegister(ret int64, errno int) uint64 {
	if errno != 0 {
		return uint64(-int64(errno)) //nolint:gosec // register image.
	}
	return uint64(ret) //nolint:gosec // register image.
}

// ObjectNames are the files of the objects the differential loads for the
// kernel version k: the entry object of the hook and the object of its return
// probe. The agent picks the object by the version of the kernel it runs on
// (the suffixes of the files in the image): 6.1 and later, 5.11, 5.3, and the
// plain object below that.
func ObjectNames(k bpf.KernelVersion) (entry, ret string) {
	suffix := ""
	switch {
	case k.Compare(bpf.KernelVersion{Major: 6, Minor: 1}) >= 0:
		suffix = "_v61"
	case k.Compare(bpf.KernelVersion{Major: 5, Minor: 11}) >= 0:
		suffix = "_v511"
	case k.Compare(bpf.KernelVersion{Major: 5, Minor: 3}) >= 0:
		suffix = "_v53"
	}
	return "bpf_generic_kprobe" + suffix + ".o", "bpf_generic_retkprobe" + suffix + ".o"
}
