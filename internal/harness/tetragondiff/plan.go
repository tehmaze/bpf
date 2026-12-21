package tetragondiff

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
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

	// argFile is the struct file of an open, named by its path.
	argFile

	// argSock is the struct sock of a connecting TCP socket, named by the
	// "host:port" it connects to.
	argSock

	// argSockClosed is the same socket when the process closes it: in state
	// TCP_CLOSE, which a refused or failed connect leaves it in.
	argSockClosed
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

	// Bin is the path of the helper the agent saw when the call is made,
	// which the programs find in the execve map as the binary of the
	// process. A step that execs other binaries before the call has the last
	// of them here and the earlier ones in Execs.
	Bin string

	// Execs are the binaries the helper ran before Bin, oldest first: the
	// first is the one the step started with. The helper execs itself for
	// each (see [RunChild]), so the process keeps its pid, and the entry the
	// programs find describes it as it is when it makes the call.
	Execs []string

	// Args is the command line of the helper after its name.
	Args []string

	// Function is the hooked function without the architecture prefix of a
	// system call, such as "sys_openat".
	Function string

	// Raw are the arguments of the call, by index.
	Raw []Arg

	// Parent is the binary of the direct parent of the helper, and
	// Backfilled says that its entry already has the current generation of
	// the binary sets (see [bpfpolicy.Process]). Both are what the plan tells
	// the entry; the helper itself keeps the parent it has. A step with a
	// Parent has a PPID in the entry, [FakeParentPID].
	Parent     string
	Backfilled bool

	// Own marks a step that is not in the scenario of the corpus: the plan
	// adds it, and there is no recorded run for it.
	Own bool

	// Also are the other functions the helper's call passes through, which
	// a hook may be on: the open operation calls sys_open as well as the
	// file_open of the kernel.
	Also []Alt
}

// FakeParentPID is the PPID the entry of a step with a Parent gets. The
// filter reads the entry that the differential writes, not the parent the
// kernel knows, so the pid names no process.
const FakeParentPID = 1 << 30

// checksEntry says that the step is made to look at the entry of the process
// after the call, for the binary sets in it.
func (st Step) checksEntry() bool { return st.Parent != "" || st.Backfilled }

// Alt is a hooked function that a step passes through besides its first one.
type Alt struct {
	// Function is the function, named as [Step.Function] is.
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

	// RecordedHooks is, by step name, the hooks of the policy (by index
	// into Hooks) that posted an event for the step in the recorded run,
	// told apart by the function of the event. Two hooks on one function
	// cannot be told apart, and both are listed.
	RecordedHooks map[string][]int

	// Returns is, by step name, the value the call of the step returned in
	// the recorded run, as a register image; zero for a step without one.
	Returns map[string]uint64

	// AgentArgs are the extra flags the recorded run gave the agent.
	AgentArgs []string
}

// LoadPlan reads the case called name from the corpus in dir.
func LoadPlan(dir, name string) (*Plan, error) {
	if o, ok := ownPlans[name]; ok {
		return loadOwn(name, o)
	}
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
	p := &Plan{Name: name, Dir: cdir, Policy: pols[0], Hooks: pols[0].Hooks(), Skipped: map[string]string{}, AgentArgs: slices.Clone(sc.AgentArgs)}
	for _, s := range sc.Steps {
		execs, bin, rest := unexec(s.Bin, s.Args)
		st := Step{Name: s.Name, Bin: bin, Execs: execs, Args: slices.Clone(s.Args)}
		fn, raw, err := stepCall(rest)
		if err != nil {
			p.Skipped[s.Name] = err.Error()
		} else {
			st.Function, st.Raw, st.Also = fn, raw, alsoCalls(rest)
		}
		p.Steps = append(p.Steps, st)
	}
	if err := p.readRecorded(); err != nil {
		return nil, err
	}
	for _, args := range ownSteps[name] {
		st, err := ownStep(name, scenario.HelperPaths[0], args)
		if err != nil {
			return nil, err
		}
		p.Steps = append(p.Steps, st)
	}
	return p, nil
}

// ownStep makes the step of a plan that the corpus does not have, from its
// name and command line, as the helper path bin runs it.
func ownStep(plan, bin string, args []string) (Step, error) {
	return ownStepOf(plan, bin, "", false, args)
}

// ownStepOf is [ownStep] for a step whose entry also has a parent binary and
// says whether it is backfilled.
func ownStepOf(plan, bin, parent string, backfilled bool, args []string) (Step, error) {
	execs, last, rest := unexec(bin, args[1:])
	st := Step{Name: args[0], Bin: last, Execs: execs, Args: slices.Clone(args[1:]), Own: true, Parent: parent, Backfilled: backfilled}
	fn, raw, err := stepCall(rest)
	if err != nil {
		return st, fmt.Errorf("case %s: own step %s: %w", plan, st.Name, err)
	}
	st.Function, st.Raw, st.Also = fn, raw, alsoCalls(rest)
	return st, nil
}

// unexec follows the exec operations at the start of the command line args of
// a helper that starts as bin: it returns the binaries the helper ran before
// the one that makes the call, oldest first, that binary, and the command
// line it runs. A command line without exec is returned as it is.
func unexec(bin string, args []string) (execs []string, last string, rest []string) {
	last, rest = bin, args
	for len(rest) >= 3 && rest[0] == "exec" {
		execs = append(execs, last)
		last, rest = rest[1], rest[2:]
	}
	return execs, last, rest
}

// ownSteps are the steps the plan adds to the cases of the corpus, each as its
// name and then its command line. The recorded run has none of them, so the
// expectations come from the policy.
var ownSteps = map[string][][]string{
	// The second hook of both filename policies is on security_mmap_file,
	// which no step of the corpus reaches.
	"filename_monitoring-adapted": {
		{"mmap-etc-passwd-r", "mmap", "/etc/passwd", "read"},
		{"mmap-etc-passwd-rw", "mmap", "/etc/passwd", "read|write"},
		{"mmap-outside-etc-r", "mmap", "/tmp/not-etc", "read"},
	},
	"filename_monitoring_filtered-adapted": {
		{"mmap-etc-passwd-r", "mmap", "/etc/passwd", "read"},
		{"mmap-etc-passwd-rw", "mmap", "/etc/passwd", "read|write"},
		{"mmap-outside-etc-rw", "mmap", "/etc/other", "read|write"},
	},
}

// readRecorded notes which steps the agent posted an event for: the process of
// the step (its pid in outcomes.json) has an event of the policy in the export.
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
	type post struct{ fn, message string }
	functions := map[uint32][]post{}
	for _, e := range set.Events {
		if (e.Kind == tetragon.EventKprobe || e.Kind == tetragon.EventLSM || e.Kind == tetragon.EventUprobe) && e.Observed != nil && e.Observed.PolicyName == p.Policy.Name {
			posted[e.Process.PID] = true
			functions[e.Process.PID] = append(functions[e.Process.PID], post{normFn(e.Function), e.Observed.Message})
		}
	}
	p.Recorded, p.RecordedKnown, p.RecordedHooks = map[string]bool{}, true, map[string][]int{}
	p.Returns = map[string]uint64{}
	for _, s := range out.Steps {
		pid := uint32(s.PID) //nolint:gosec // a pid.
		p.Recorded[s.Name] = posted[pid]
		if s.Result != nil {
			p.Returns[s.Name] = ReturnRegister(s.Result.Ret, s.Result.Errno)
		}
		for i, h := range p.Hooks {
			if h.Kind != tetragon.HookKprobe {
				continue
			}
			// An event names its function and the message of its hook; hooks
			// that share both cannot be told apart.
			for _, f := range functions[pid] {
				if f.fn == normFn(h.Call) && f.message == h.Message {
					p.RecordedHooks[s.Name] = append(p.RecordedHooks[s.Name], i)
					break
				}
			}
		}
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
	case "open":
		if len(a) < 1 {
			return "", nil, errors.New("open takes a path")
		}
		return "file_open", []Arg{{Kind: argFile, Str: a[0]}}, nil
	case "link":
		if len(a) != 2 {
			return "", nil, errors.New("link takes the old and the new path")
		}
		return "sys_linkat", []Arg{{Num: atFDCWD}, {Kind: argStr, Str: a[0]}, {Num: atFDCWD}, {Kind: argStr, Str: a[1]}, {}}, nil
	case "symlink":
		if len(a) != 2 {
			return "", nil, errors.New("symlink takes the target and the new path")
		}
		return "sys_symlinkat", []Arg{{Kind: argStr, Str: a[0]}, {Num: atFDCWD}, {Kind: argStr, Str: a[1]}}, nil
	case "write", "read":
		// The access of the file by the helper: the open does not reach
		// security_file_permission, and the call that follows does once, with
		// MAY_WRITE (2) or MAY_READ (4).
		if len(a) < 1 {
			return "", nil, fmt.Errorf("%s takes a path", op)
		}
		mask := int64(0x4)
		if op == "write" {
			mask = 0x2
		}
		return "security_file_permission", []Arg{{Kind: argFile, Str: a[0]}, {Num: mask}}, nil
	case "mmap":
		// The helper maps the file privately: security_mmap_file(file, prot,
		// flags) with MAP_PRIVATE (2).
		if len(a) != 2 {
			return "", nil, errors.New("mmap takes a path and the protection")
		}
		prot, err := ProtFlags(a[1])
		if err != nil {
			return "", nil, err
		}
		return "security_mmap_file", []Arg{{Kind: argFile, Str: a[0]}, {Num: prot}, {Num: 2}}, nil
	case "uprobe":
		return uprobeFunction, nil, nil
	case "connect":
		if len(a) != 2 {
			return "", nil, errors.New("connect takes a protocol and an address")
		}
		if a[0] != "tcp" {
			return "", nil, fmt.Errorf("a %s connect never reaches tcp_connect", a[0])
		}
		if _, err := netip.ParseAddrPort(a[1]); err != nil {
			return "", nil, fmt.Errorf("connect address: %w", err)
		}
		return "tcp_connect", []Arg{{Kind: argSock, Str: a[1]}}, nil
	}
	return "", nil, fmt.Errorf("the operation %q is outside this differential", op)
}

// alsoCalls are the other hooked functions a call passes through: open is
// the system call sys_open too, which a syscall kprobe hooks, with the path
// the flags and the mode as arguments.
func alsoCalls(args []string) []Alt {
	if len(args) == 3 && args[0] == "connect" && args[1] == "tcp" {
		// The helper closes the socket after the connect, which calls tcp_close
		// once, whether the connect got to tcp_connect or not.
		return []Alt{{Function: "tcp_close", Raw: []Arg{{Kind: argSockClosed, Str: args[2]}}}}
	}
	if len(args) < 2 || args[0] != "open" {
		return nil
	}
	var flags int64
	if len(args) > 2 {
		f, err := openFlags(args[2])
		if err != nil {
			return nil
		}
		flags = f
	}
	return []Alt{{Function: "sys_open", Raw: []Arg{{Kind: argStr, Str: args[1]}, {Num: flags}, {}}}}
}

// uprobeFunction is the function of the step that calls the target of a
// uprobe; the hooks of kind uprobe, whatever their symbol, are reached by it.
const uprobeFunction = "uprobe"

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
		if st.Function == "" {
			continue
		}
		switch h.Kind {
		case tetragon.HookKprobe:
			if _, ok := st.rawFor(h); ok {
				out = append(out, i)
			}
		case tetragon.HookLSM:
			if h.Call == st.Function {
				out = append(out, i)
			}
		case tetragon.HookUprobe:
			if st.Function == uprobeFunction {
				out = append(out, i)
			}
		}
	}
	return out
}

// rawFor are the arguments of the call of the step as the function of the
// kprobe hook h sees it, and false when the step does not pass through it.
func (st Step) rawFor(h *tetragon.Hook) ([]Arg, bool) {
	if h.Kind != tetragon.HookKprobe {
		return st.Raw, true
	}
	fn := normFn(h.Call)
	if st.Function == fn {
		return st.Raw, true
	}
	for _, a := range st.Also {
		if a.Function == fn {
			return a.Raw, true
		}
	}
	return nil, false
}

// Call builds the call of the step as the machine of hook h runs it, for the
// process with the given pid. result is the value the function returns, as a
// register image; it matters for a hook with a return probe.
func (st Step) Call(h *tetragon.Hook, pid, uid uint32, result uint64) bpfpolicy.Call {
	c := bpfpolicy.Call{
		Process: bpfpolicy.Process{PID: pid, TGID: pid, UID: uid, Binary: st.Bin, Comm: commOf(st.Bin), Execs: slices.Clone(st.Execs), Parent: st.Parent, Backfilled: st.Backfilled},
		Syscall: h.Syscall,
		Return:  h.Return,
		Result:  result,
	}
	if st.Parent != "" {
		c.Process.PPID = FakeParentPID
	}
	raw, _ := st.rawFor(h)
	for _, r := range raw {
		switch r.Kind {
		case argStr:
			c.Args = append(c.Args, bpfpolicy.Arg{Str: r.Str, Text: true})
		case argNum:
			c.Args = append(c.Args, bpfpolicy.Arg{Int: uint64(r.Num)}) //nolint:gosec // register image.
		case argFile:
			c.Args = append(c.Args, bpfpolicy.Arg{File: &bpfpolicy.File{Path: r.Str, Mode: 0o100644}})
		case argSock, argSockClosed:
			sk, err := ConnectingSock(r.Str)
			if err != nil {
				// stepCall checked the address.
				panic(err)
			}
			if r.Kind == argSockClosed {
				sk = closedSock(sk)
			}
			c.Args = append(c.Args, bpfpolicy.Arg{Sock: &sk})
		}
	}
	return c
}

// tcpClose is TCP_CLOSE, the state of a socket that is closed.
const tcpClose = 7

// closedSock is the socket of a connect to sk's address that the kernel refused
// when tcp_close sees it, as the recorded run of sock-multi-shared-maps shows:
// in state TCP_CLOSE, with the remote address it had and no remote port, and
// no local address or port. Nothing of it comes from the kernel's event.
func closedSock(sk bpfpolicy.Sock) bpfpolicy.Sock {
	sk.State = tcpClose
	sk.Saddr, sk.Sport, sk.Dport = netip.AddrFrom4([4]byte{}), 0, 0
	return sk
}

// ConnectingSock is the struct sock that tcp_connect sees for a connect to
// the "host:port" addr: an IPv4 TCP socket in state SYN_SENT, which the
// kernel has set before it calls tcp_connect. The source address is the
// loopback address for a loopback destination. The source port is the
// ephemeral port the kernel picks, which the plan cannot know: it is 0 here
// and [SockFromArgs] reads it from what the kernel sent.
func ConnectingSock(addr string) (bpfpolicy.Sock, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return bpfpolicy.Sock{}, err
	}
	sk := bpfpolicy.Sock{
		Family: 2, Type: 1, Protocol: 6, State: 2,
		Daddr: ap.Addr().Unmap(), Dport: ap.Port(),
	}
	if sk.Daddr.IsLoopback() {
		sk.Saddr = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	return sk, nil
}

// sockStatus and sockSize describe the sock argument of an event: a status
// word, then the tuple the program writes (source and destination address of
// 16 bytes each, source and destination port, protocol and family), the
// address of the struct sock, the mark and the priority, the type and the
// state. The layout is that of the event of the sensor.
const (
	sockStatus = 4
	sockSize   = 64

	// sockAddrOff is where the address of the struct sock is in the tuple,
	// after the 16-byte addresses, the ports, the protocol and the family.
	sockAddrOff = 40
)

// ArgMask are the fields of the arguments of an event that differ between the
// machine and the kernel by nature, and the reason for each. The compare of a
// hook with a sock argument leaves them out and compares every other byte.
var ArgMask = []struct{ Path, Why string }{
	{"sock.address", "a kernel pointer: the machine's socket lives in its own model of kernel memory"},
}

// MaskSockAddr returns a copy of the arguments of a hook whose first argument
// is a sock, with the address of the struct sock zeroed ([ArgMask]). Arguments
// too short to hold the record are returned as they are.
func MaskSockAddr(args []byte) []byte {
	if len(args) < sockStatus+sockSize {
		return args
	}
	out := slices.Clone(args)
	clear(out[sockStatus+sockAddrOff : sockStatus+sockAddrOff+8])
	return out
}

// SockFromArgs reads the source address and port of the socket in the first
// argument of an event of a hook whose first argument is a sock, and puts
// them in sk. It reports false when the arguments are too short.
func SockFromArgs(args []byte, sk bpfpolicy.Sock) (bpfpolicy.Sock, bool) {
	if len(args) < sockStatus+sockSize || binary.LittleEndian.Uint32(args) != 0 {
		return sk, false
	}
	b := args[sockStatus:]
	if sk.Family == 2 {
		sk.Saddr = netip.AddrFrom4([4]byte(b[0:4]))
	} else {
		sk.Saddr = netip.AddrFrom16([16]byte(b[0:16]))
	}
	sk.Sport = binary.LittleEndian.Uint16(b[32:])
	return sk, true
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
// probe. The agent of release 1.8.0 picks the v61 object from kernel 6.1 and
// the v511 object from 5.11, both by the version alone. Below 5.11 it picks
// the v53 object when the kernel loads large programs and has the signal
// helper (Linux 5.3 and later have both), else the plain object. So 5.4 and
// 5.10 get v53, and 5.15 gets v511.
func ObjectNames(k bpf.KernelVersion) (entry, ret string) {
	suffix := objectSuffix(k)
	return "bpf_generic_kprobe" + suffix + ".o", "bpf_generic_retkprobe" + suffix + ".o"
}

// UprobeObject is the object of the generic uprobe sensor for kernel k, by the
// rules of the agent of release 1.8.0 that [ObjectNames] gives for the kprobe
// objects: v61 from 6.1, v511 from 5.11, v53 below that for kernels that load
// large programs (5.3 and later), else the plain object.
func UprobeObject(k bpf.KernelVersion) string {
	return "bpf_generic_uprobe" + objectSuffix(k) + ".o"
}

// LSMObjects are the core and the output object of the generic LSM sensor for
// kernel k. The agent has v61 from 6.1 and v511 from 5.11, and the plain
// objects below that (pkg/config, GenericLsmObjs). It loads the sensor only
// where BPF LSM programs load and attach and large programs are available
// (HasLSMPrograms and EnableLargeProgs, from Linux 5.3), so the plain objects
// run on 5.7 to 5.10, where BPF LSM begins. ok is false for an older kernel,
// with the reason in why.
func LSMObjects(k bpf.KernelVersion) (core, output string, ok bool, why string) {
	if k.Compare(bpf.KernelVersion{Major: 5, Minor: 7}) < 0 {
		return "", "", false, fmt.Sprintf("BPF LSM programs begin with Linux 5.7; this is %d.%d", k.Major, k.Minor)
	}
	s := objectSuffix(k)
	if s == "_v53" {
		// The v53 family is for kprobes and uprobes: the LSM objects have
		// no such family and the plain ones are used.
		s = ""
	}
	return "bpf_generic_lsm_core" + s + ".o", "bpf_generic_lsm_output" + s + ".o", true, ""
}

// objectSuffix is the suffix of the objects of kernel k: "_v61", "_v511",
// "_v53" or none.
func objectSuffix(k bpf.KernelVersion) string {
	switch {
	case k.Compare(bpf.KernelVersion{Major: 6, Minor: 1}) >= 0:
		return "_v61"
	case k.Compare(bpf.KernelVersion{Major: 5, Minor: 11}) >= 0:
		return "_v511"
	case k.Compare(bpf.KernelVersion{Major: 5, Minor: 3}) >= 0:
		return "_v53"
	}
	return ""
}

// ProtFlags are the protection of an mmap operation: names joined by "|"
// (read, write, exec) or a number, with the values of the Linux uapi.
func ProtFlags(s string) (int64, error) {
	if n, err := strconv.ParseInt(s, 0, 64); err == nil {
		return n, nil
	}
	var f int64
	for _, name := range strings.Split(s, "|") {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "read":
			f |= 1
		case "write":
			f |= 2
		case "exec":
			f |= 4
		default:
			return 0, fmt.Errorf("unknown protection %q", name)
		}
	}
	return f, nil
}
