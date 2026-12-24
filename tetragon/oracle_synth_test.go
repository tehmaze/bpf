package tetragon

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/internal/tetragon/scenario"
	"github.com/tehmaze/bpf/seccomp"
)

// This file synthesizes the kernel-side events of the oracle workload. The
// export of a recorded case holds only what the agent posted; to check that
// the evaluator stays silent where the agent stayed silent, the test needs an
// event for every call the helper made, posted or not. The tables below say
// which kernel functions a helper subcommand reaches and which values they
// see (see internal/harness/tetragonvm/workload for the syscalls each subcommand
// makes).

// rawKind says what a raw argument is, before a hook's declared type turns it
// into an exported value.
type rawKind int

const (
	// rawNone is a value the table does not know (a pointer to a buffer the
	// helper does not report, a timespec).
	rawNone rawKind = iota

	// rawNum is a register value.
	rawNum

	// rawStr is a readable user string.
	rawStr

	// rawBad is a user string the agent cannot read (the page is not mapped
	// yet), which it exports as an error argument.
	rawBad

	// rawBuf is a user buffer.
	rawBuf

	// rawFile is a struct file *.
	rawFile

	// rawSock is a struct sock *.
	rawSock

	// rawAddr is a user sockaddr.
	rawAddr

	// rawSyscall is the id of a raw_syscalls tracepoint.
	rawSyscall
)

// rawArg is one argument of a kernel function.
type rawArg struct {
	kind rawKind
	u    uint64
	s    string
	perm string
	b    []byte
	sock *Sock
	port uint32

	// abi is the ABI of a rawSyscall, "x64" when empty.
	abi string
}

func rawNumber(v int64) rawArg  { return rawArg{kind: rawNum, u: uint64(v)} } //nolint:gosec // register image.
func rawString(s string) rawArg { return rawArg{kind: rawStr, s: s} }

// atFDCWD is AT_FDCWD as a register value.
const atFDCWD = int64(-100)

// synthFn is one function the workload reaches: a syscall, a kernel function
// inside it, or a raw_syscalls tracepoint.
type synthFn struct {
	// fn is the function without arch prefix ("sys_openat",
	// "security_file_open"), or "raw_syscalls/sys_enter".
	fn string

	// syscall marks a system call entry point; tp a tracepoint.
	syscall, tp bool

	// uprobe marks a uprobe; path is then the binary and fn the symbol.
	uprobe bool
	path   string

	// usdt marks a USDT probe; path is then the binary and fn the name of the
	// probe.
	usdt bool

	// arm64 says that a syscall is that of an arm64 kernel.
	arm64 bool

	// args are the arguments by index.
	args map[int]rawArg

	// ret is the return value; nil when unknown.
	ret *int64
}

// synthCall is one call the helper made, with the functions it reaches in order.
type synthCall struct {
	// name is the call as the helper reports it; noise marks the Go
	// runtime's own calls.
	name  string
	noise bool

	// errno is the helper's errno for the call, known says that a report
	// had it.
	errno int
	known bool

	// ns replaces entries of the process's namespaces from this call on.
	ns map[string]Namespace

	evs []*synthFn
}

// synthPhase is one stretch of a step's pid with one process (binary): the
// driver between fork and exec, then each program the pid ran.
type synthPhase struct {
	proc      Process
	parent    *Process
	ancestors []string
	calls     []*synthCall
}

// synthStep is a step with the calls its pid made.
type synthStep struct {
	name   string
	pid    uint32
	bin    string
	uid    *uint32
	signal string
	phases []*synthPhase

	// notes are things the table could not model.
	notes []string

	// note is the helper's own note of its report.
	note string

	// el9 says that the guest runs the EL9 kernel, which has transparent
	// hugepages and one more common tracepoint field; the 6.12 test kernel
	// of x86_64 has neither.
	el9 bool

	// arm64 says that the guest is an arm64 one, whose 6.12 test kernel has
	// transparent hugepages.
	arm64 bool
}

// syscall ids of x86_64.
var syscallIDs = map[string]int{
	"read": 0, "write": 1, "open": 2, "close": 3, "nanosleep": 35, "dup": 32, "dup2": 33,
	"socket": 41, "connect": 42, "setsockopt": 54, "execve": 59, "wait4": 61, "ptrace": 101,
	"setuid": 105, "mount": 165, "clock_settime": 227, "exit_group": 231, "openat": 257,
	"unlink": 87, "linkat": 265, "symlinkat": 266, "unshare": 272,
}

var openFlagBits = map[string]uint64{
	"rdonly": 0, "wronly": 1, "rdwr": 2, "creat": 0x40, "excl": 0x80, "trunc": 0x200,
	"append": 0x400, "nonblock": 0x800, "directory": 0x10000, "nofollow": 0x20000, "cloexec": 0x80000,
}

var mountFlagBits = map[string]uint64{
	"ro": 1, "nosuid": 2, "nodev": 4, "noexec": 8, "remount": 32, "bind": 4096,
}

var unshareBits = map[string]uint64{
	"uts": 0x04000000, "ipc": 0x08000000, "mnt": 0x00020000, "net": 0x40000000, "cgroup": 0x02000000,
}

// flagBits reads "a|b" or a number the way the helper does.
func flagBits(s string, names map[string]uint64) uint64 {
	if s == "" {
		return 0
	}

	if n, err := strconv.ParseUint(s, 0, 64); err == nil {
		return n
	}

	var out uint64

	for _, name := range strings.Split(s, "|") {
		out |= names[strings.ToLower(strings.TrimSpace(name))]
	}

	return out
}

// reportCursor hands out the helper's recorded calls in order.
type reportCursor struct {
	calls []scenario.Call
	i     int
	have  bool
}

// next returns the report of the next call, which must be called name. It
// reports false when the helper made no such call (it stopped before). A step
// without a report (killed) gets the default result def.
func (c *reportCursor) next(name string, def int64) (scenario.Call, bool, bool) {
	if !c.have {
		return scenario.Call{Name: name, Ret: def}, true, false
	}

	if c.i >= len(c.calls) || c.calls[c.i].Name != name {
		return scenario.Call{}, false, false
	}

	cl := c.calls[c.i]
	c.i++

	return cl, true, true
}

func callRet(c scenario.Call) int64 {
	if c.Errno != 0 {
		return -int64(c.Errno)
	}

	return c.Ret
}

// phaseBuilder adds the calls of one program to a phase.
type phaseBuilder struct {
	st  *synthStep
	ph  *synthPhase
	rep *reportCursor
	ns  map[string]Namespace
}

func (b *phaseBuilder) add(c *synthCall) {
	if len(b.ns) > 0 {
		c.ns = map[string]Namespace{}
		for k, v := range b.ns {
			c.ns[k] = v
		}
	}

	b.ph.calls = append(b.ph.calls, c)
}

func tpEvent(name string) *synthFn {
	return &synthFn{fn: "raw_syscalls/sys_enter", tp: true, args: map[int]rawArg{4: {kind: rawSyscall, u: uint64(syscallIDs[name]), s: name}}} //nolint:gosec // small ids.
}

// tpEventABI is the raw tracepoint of a call of the 32-bit ABI, whose
// export shows the number of the i386 table and no bit 31.
func tpEventABI(id uint64, abi string) *synthFn {
	return &synthFn{fn: "raw_syscalls/sys_enter", tp: true, args: map[int]rawArg{4: {kind: rawSyscall, u: id, abi: abi}}}
}

// syscallCall builds a call that reaches the raw tracepoint and the syscall
// entry point; internal functions are appended by the caller.
func syscallCall(name string, cl scenario.Call, known bool, args map[int]rawArg) *synthCall {
	ret := callRet(cl)

	return &synthCall{
		name: name, errno: cl.Errno, known: known,
		evs: []*synthFn{tpEvent(name), {fn: "sys_" + name, syscall: true, args: args, ret: &ret}},
	}
}

func internalEvent(fn string, args map[int]rawArg) *synthFn {
	zero := int64(0)

	return &synthFn{fn: fn, args: args, ret: &zero}
}

// uprobeTargetSym is the symbol of the helper's uprobe subcommand target
// (internal/harness/tetragonvm/workload.uprobeTarget).
const uprobeTargetSym = "github.com/tehmaze/bpf/internal/harness/tetragonvm/workload.uprobeTarget"

// uprobeEvent is one firing of a uprobe on binary at symbol.
func uprobeEvent(binary, symbol string) *synthFn {
	zero := int64(0)

	return &synthFn{uprobe: true, path: binary, fn: symbol, ret: &zero}
}

// usdtProvider is the provider of the helper's USDT probes.
const usdtProvider = "tvw"

// usdtProbes are the USDT probes at the sites of a usdt subcommand, one entry per
// site, with the position of their arguments in the list out, n, m, s of the
// site. -1 is an argument that Tetragon reads as 0 (see Probes in
// internal/harness/tetragonvm/workload).
var usdtProbes = map[string][]struct {
	name string
	args []int
}{
	"main":  {{"main", []int{0, 1, 2, 3}}, {"unknown_form", []int{1, -1, 2}}, {"unknown_register", []int{1}}, {"no_args", nil}},
	"other": {{"other", []int{0, 1, 2, 3}}},
	"twice": {{"twice", []int{0, 1, 2, 3}}, {"twice", []int{0, 1, 2, 3}}},
}

// usdtFuncs are the symbols of the functions with the probes, which the uprobe
// cases with two hooks attach to.
var usdtFuncs = map[string]string{
	"main":  "github.com/tehmaze/bpf/internal/harness/tetragonvm/workload.usdtMain.abi0",
	"other": "github.com/tehmaze/bpf/internal/harness/tetragonvm/workload.usdtOther.abi0",
}

// doUSDT adds the USDT probes that the subcommand passes.
func (b *phaseBuilder) doUSDT(a []string) {
	cl, ok, known := b.rep.next("usdt", 0)
	if !ok || len(a) != 4 {
		return
	}

	n, _ := strconv.ParseInt(a[1], 10, 32)
	m, _ := strconv.ParseInt(a[2], 10, 64)
	site := []rawArg{rawNumber(0), rawNumber(n), rawNumber(m), rawString(a[3])}

	c := &synthCall{name: "usdt", errno: cl.Errno, known: known}

	if fn, ok := usdtFuncs[a[0]]; ok {
		c.evs = append(c.evs, uprobeEvent("/usr/bin/tvw", fn))
	}

	for _, p := range usdtProbes[a[0]] {
		args := map[int]rawArg{}

		for i, from := range p.args {
			args[i] = rawNumber(0)
			if from >= 0 {
				args[i] = site[from]
			}
		}

		c.evs = append(c.evs, &synthFn{usdt: true, path: "/usr/bin/tvw", fn: p.name, args: args})
	}

	b.add(c)
}

// openReached says whether an open reached security_file_open: lookups that
// fail (ENOENT, EBADF) never get there; a refusal by the hook itself, which is
// how the override cases fail, does. Of the errnos a plain permission check
// can also give, only those that an Override of the oracle corpus returns are
// taken as reaching the hook.
func openReached(cl scenario.Call) bool {
	switch cl.Errno {
	case 0, 1, 13, 28: // success, EPERM, EACCES, ENOSPC
		return true
	}

	return false
}

func filePerm(path string) string {
	if strings.HasPrefix(path, "/proc/") || strings.HasPrefix(path, "/sys/") {
		return "-r--r--r--"
	}

	return "-rw-r--r--"
}

func fileArg(path string) rawArg { return rawArg{kind: rawFile, s: path, perm: filePerm(path)} }

// open appends open(2) or openat(2); it returns the call result.
func (b *phaseBuilder) open(name string, dirfd int64, path string, flags, mode uint64) (scenario.Call, bool) {
	if name == "open" && b.st.arm64 {
		name, dirfd = "openat", atFDCWD // arm64 has no open.
	}

	cl, ok, known := b.rep.next(name, 3)
	if !ok {
		return cl, false
	}

	var args map[int]rawArg
	if name == "open" {
		args = map[int]rawArg{0: rawString(path), 1: {kind: rawNum, u: flags}, 2: {kind: rawNum, u: mode}}
	} else {
		args = map[int]rawArg{0: rawNumber(dirfd), 1: rawString(path), 2: {kind: rawNum, u: flags}, 3: {kind: rawNum, u: mode}}
	}

	c := syscallCall(name, cl, known, args)

	switch {
	case !openReached(cl):
	case !strings.HasPrefix(path, "/"):
		b.st.notes = append(b.st.notes, fmt.Sprintf("%s %q is relative: no security_file_open synthesized", name, path))
	default:
		c.evs = append(c.evs, internalEvent("security_file_open", map[int]rawArg{0: fileArg(path)}))
	}

	b.add(c)

	return cl, true
}

func (b *phaseBuilder) closeFD() {
	b.add(&synthCall{name: "close", evs: []*synthFn{tpEvent("close")}})
}

// run adds the calls of the helper subcommand op.
func (b *phaseBuilder) run(op string, a []string) {
	switch op {
	case "noop":
	case "sleep":
		b.add(&synthCall{name: "nanosleep", evs: []*synthFn{tpEvent("nanosleep")}})
	case "open", "openat":
		b.doOpen(op, a)
	case "write":
		b.doWrite(a)
	case "read":
		b.doRead(a)
	case "unlink":
		if len(a) != 1 {
			return
		}

		name, args := "unlink", map[int]rawArg{0: rawString(a[0])}
		if b.st.arm64 {
			name, args = "unlinkat", map[int]rawArg{0: rawNumber(atFDCWD), 1: rawString(a[0]), 2: rawNumber(0)}
		}

		if cl, ok, known := b.rep.next(name, 0); ok {
			b.add(syscallCall(name, cl, known, args))
		}
	case "setuid":
		if cl, ok, known := b.rep.next("setuid", 0); ok && len(a) == 1 {
			uid, _ := strconv.ParseUint(a[0], 10, 32)
			b.add(syscallCall("setuid", cl, known, map[int]rawArg{0: {kind: rawNum, u: uid}}))
		}
	case "link":
		if cl, ok, known := b.rep.next("linkat", 0); ok && len(a) == 2 {
			b.add(syscallCall("linkat", cl, known, map[int]rawArg{
				0: rawNumber(atFDCWD), 1: rawString(a[0]), 2: rawNumber(atFDCWD), 3: rawString(a[1]), 4: rawNumber(0),
			}))
		}
	case "symlink":
		if cl, ok, known := b.rep.next("symlinkat", 0); ok && len(a) == 2 {
			b.add(syscallCall("symlinkat", cl, known, map[int]rawArg{
				0: rawString(a[0]), 1: rawNumber(atFDCWD), 2: rawString(a[1]),
			}))
		}
	case "mount":
		b.doMount(a)
	case "ptrace-attach":
		b.doPtrace(a)
	case "clock-settime":
		if cl, ok, known := b.rep.next("clock_settime", 0); ok {
			clock := uint64(0)
			if len(a) == 1 {
				clock, _ = strconv.ParseUint(a[0], 10, 32)
			}

			b.add(syscallCall("clock_settime", cl, known, map[int]rawArg{0: {kind: rawNum, u: clock}, 1: {kind: rawNone}}))
		}
	case "dup":
		if cl, ok, known := b.rep.next("dup", 4); ok && len(a) == 1 {
			fd, _ := strconv.ParseUint(a[0], 10, 31)
			b.add(syscallCall("dup", cl, known, map[int]rawArg{0: {kind: rawNum, u: fd}}))
			b.closeFD()
		}
	case "dup2":
		name := "dup2"
		if b.st.arm64 {
			name = "dup3"
		}

		if cl, ok, known := b.rep.next(name, 0); ok && len(a) == 2 {
			old, _ := strconv.ParseUint(a[0], 10, 31)
			nw, _ := strconv.ParseUint(a[1], 10, 31)

			args := map[int]rawArg{0: {kind: rawNum, u: old}, 1: {kind: rawNum, u: nw}}
			if b.st.arm64 {
				args[2] = rawNumber(0)
			}

			b.add(syscallCall(name, cl, known, args))
			b.closeFD()
		}
	case "dup-i386":
		// A call of the 32-bit ABI reaches the raw tracepoint with the i386
		// number, and no x64 entry point.
		if cl, ok, known := b.rep.next("dup", 4); ok && len(a) == 1 {
			b.add(&synthCall{name: "dup", errno: cl.Errno, known: known, evs: []*synthFn{tpEventABI(41, "i386")}})
			b.closeFD()
		}
	case "dup2-i386":
		if cl, ok, known := b.rep.next("dup2", 0); ok && len(a) == 2 {
			b.add(&synthCall{name: "dup2", errno: cl.Errno, known: known, evs: []*synthFn{tpEventABI(63, "i386")}})
			b.closeFD()
		}
	case "connect":
		b.doConnect(a)
	case "unshare":
		b.doUnshare(a)
	case "uprobe":
		count := uint64(1)
		if len(a) >= 1 && a[0] != "" {
			count, _ = strconv.ParseUint(a[0], 10, 64)
		}

		// The uprobe fires once per uprobeTarget call, before the helper
		// reports; a killed step reports nothing but still fired.
		cl, ok, known := b.rep.next("uprobe", 0)
		if !ok {
			return
		}

		evs := make([]*synthFn, 0, count)
		for i := uint64(0); i < count; i++ {
			evs = append(evs, uprobeEvent("/usr/bin/tvw", uprobeTargetSym))
		}

		b.add(&synthCall{name: "uprobe", errno: cl.Errno, known: known, evs: evs})
	case "uprobe-c":
		cl, ok, known := b.rep.next("uprobe-c", 0)
		if !ok {
			return
		}

		b.add(&synthCall{name: "uprobe-c", errno: cl.Errno, known: known, evs: []*synthFn{uprobeEvent("/usr/bin/tvw", "uprobeC")}})
	case "usdt":
		b.doUSDT(a)
	case "seq":
		if !slices.Contains(a, "usdt") {
			// The changes a sequence makes need a session:
			// TestOracleChangesReset.
			b.st.notes = append(b.st.notes, "a sequence of other subcommands is not in the table")

			return
		}

		for len(a) > 0 {
			end := slices.Index(a, "--")
			if end < 0 {
				end = len(a)
			}

			if end > 0 {
				b.run(a[0], a[1:end])
			}

			a = a[min(end+1, len(a)):]
		}
	default:
		b.st.notes = append(b.st.notes, fmt.Sprintf("subcommand %q is not in the table", op))
	}
}

func (b *phaseBuilder) doOpen(op string, a []string) {
	dirfd := atFDCWD

	if op == "openat" {
		if len(a) < 2 {
			return
		}

		if a[0] != "cwd" {
			n, _ := strconv.ParseInt(a[0], 10, 64)
			dirfd = n
		}

		a = a[1:]
	}

	var fl, mode string
	if len(a) > 1 {
		fl = a[1]
	}

	if len(a) > 2 {
		mode = a[2]
	}

	m := uint64(0o644)
	if mode != "" {
		m, _ = strconv.ParseUint(mode, 8, 32)
	}

	b.open(op, dirfd, a[0], flagBits(fl, openFlagBits), m)
}

func (b *phaseBuilder) doWrite(a []string) {
	if len(a) != 2 {
		return
	}

	of, ok := b.open("openat", atFDCWD, a[0], 0x241, 0o644)
	if !ok || of.Errno != 0 {
		return
	}

	b.fdIO("write", of.Ret, a[0], 2, rawArg{kind: rawBuf, b: []byte(a[1])}, uint64(len(a[1])))
	b.closeFD()
}

func (b *phaseBuilder) doRead(a []string) {
	if len(a) < 1 {
		return
	}

	n := uint64(4096)
	if len(a) == 2 {
		n, _ = strconv.ParseUint(a[1], 10, 32)
	}

	of, ok := b.open("openat", atFDCWD, a[0], 0, 0)
	if !ok || of.Errno != 0 {
		return
	}

	b.fdIO("read", of.Ret, a[0], 4, rawArg{kind: rawNone}, n)
	b.closeFD()
}

// fdIO adds a read or write on a regular file, with the permission check the
// VFS makes before it.
func (b *phaseBuilder) fdIO(name string, fd int64, path string, mask int64, buf rawArg, n uint64) {
	cl, ok, known := b.rep.next(name, int64(n))
	if !ok {
		return
	}

	c := syscallCall(name, cl, known, map[int]rawArg{0: rawNumber(fd), 1: buf, 2: {kind: rawNum, u: n}})
	if cl.Errno == 0 && strings.HasPrefix(path, "/") {
		c.evs = append(c.evs, internalEvent("security_file_permission", map[int]rawArg{0: fileArg(path), 1: rawNumber(mask)}))
	}

	b.add(c)
}

func (b *phaseBuilder) doMount(a []string) {
	if len(a) < 3 || len(a) > 5 {
		return
	}

	var fl, data string
	if len(a) > 3 {
		fl = a[3]
	}

	if len(a) > 4 {
		data = a[4]
	}

	if cl, ok, known := b.rep.next("mount", 0); ok {
		b.add(syscallCall("mount", cl, known, map[int]rawArg{
			0: rawString(a[0]), 1: rawString(a[1]), 2: rawString(a[2]),
			3: {kind: rawNum, u: flagBits(fl, mountFlagBits)}, 4: rawString(data),
		}))
	}
}

func (b *phaseBuilder) doPtrace(a []string) {
	if len(a) != 1 {
		return
	}

	cl, ok, known := b.rep.next("ptrace", 0)
	if !ok {
		return
	}

	pid, _ := strconv.ParseInt(a[0], 10, 64)
	if a[0] == "child" {
		pid = 0

		if rest, found := strings.CutPrefix(b.st.note, "child "); found {
			pid, _ = strconv.ParseInt(rest, 10, 64)
		}
	}

	ptrace := func(req int64, cl scenario.Call, known bool) {
		b.add(syscallCall("ptrace", cl, known, map[int]rawArg{
			0: rawNumber(req), 1: rawNumber(pid), 2: rawNumber(0), 3: rawNumber(0),
		}))
	}

	ptrace(16, cl, known) // PTRACE_ATTACH

	if cl.Errno == 0 {
		// The helper detaches with an unrecorded call, then the child's
		// wait4 returns.
		b.add(&synthCall{name: "wait4", evs: []*synthFn{tpEvent("wait4")}})
		ptrace(17, scenario.Call{Name: "ptrace"}, false) // PTRACE_DETACH
	}
}

func (b *phaseBuilder) doConnect(a []string) {
	if len(a) != 2 {
		return
	}

	ap, err := netip.ParseAddrPort(a[1])
	if err != nil {
		return
	}

	typ := uint64(1) // SOCK_STREAM
	if a[0] == "udp" {
		typ = 2
	}

	sc, ok, known := b.rep.next("socket", 3)
	if !ok {
		return
	}

	b.add(syscallCall("socket", sc, known, map[int]rawArg{0: rawNumber(2), 1: {kind: rawNum, u: typ | 0x80000}, 2: rawNumber(0)}))

	if sc.Errno != 0 {
		return
	}

	b.add(&synthCall{name: "setsockopt", evs: []*synthFn{tpEvent("setsockopt")}})

	cl, ok, known := b.rep.next("connect", 0)
	if !ok {
		return
	}

	addr := rawArg{kind: rawAddr, s: ap.Addr().String(), port: uint32(ap.Port())}
	c := syscallCall("connect", cl, known, map[int]rawArg{0: rawNumber(sc.Ret), 1: addr, 2: rawNumber(16)})

	tcp := typ == 1
	v4 := ap.Addr().Is4()

	// connect reaches tcp_connect once routing found a way out; the loopback
	// refuses (ECONNREFUSED) after it, a missing route (ENETUNREACH) does not.
	reached := tcp && v4 && (cl.Errno == 0 || cl.Errno == 111 || cl.Errno == 110)
	if reached {
		src := "127.0.0.1"
		if !ap.Addr().IsLoopback() {
			src = ""
			b.st.notes = append(b.st.notes, "tcp_connect to a non-loopback address: source address not known, no event synthesized")
		}

		if src != "" {
			c.evs = append(c.evs, internalEvent("tcp_connect", map[int]rawArg{0: {kind: rawSock, sock: &Sock{
				Family: "AF_INET", Type: "SOCK_STREAM", Protocol: "IPPROTO_TCP", State: "TCP_SYN_SENT",
				Saddr: src, Daddr: ap.Addr().String(), Sport: 40000, Dport: uint32(ap.Port()),
			}}}))
		}
	}

	b.add(c)

	cc := &synthCall{name: "close", evs: []*synthFn{tpEvent("close")}}

	switch {
	case tcp && v4 && cl.Errno == 111:
		cc.evs = append(cc.evs, internalEvent("tcp_close", map[int]rawArg{0: {kind: rawSock, sock: &Sock{
			Family: "AF_INET", Type: "SOCK_STREAM", Protocol: "IPPROTO_TCP", State: "TCP_CLOSE",
			Saddr: "0.0.0.0", Daddr: ap.Addr().String(),
		}}}))
	case tcp:
		b.st.notes = append(b.st.notes, fmt.Sprintf("tcp_close after connect errno %d: socket state not known, no event synthesized", cl.Errno))
	}

	b.add(cc)
}

func (b *phaseBuilder) doUnshare(a []string) {
	if len(a) < 2 {
		return
	}

	cl, ok, known := b.rep.next("unshare", 0)
	if !ok {
		return
	}

	b.add(syscallCall("unshare", cl, known, map[int]rawArg{0: {kind: rawNum, u: flagBits(a[0], unshareBits)}}))

	if cl.Errno != 0 {
		return
	}

	if b.ns == nil {
		b.ns = map[string]Namespace{}
	}

	for _, name := range strings.Split(a[0], "|") {
		name = strings.ToLower(name)

		// unshare(CLONE_NEWPID) and unshare(CLONE_NEWTIME) leave the
		// caller in its namespace; only the one its children get changes.
		if name == "pid" || name == "time" {
			name += "_for_children"
		}

		b.ns[name] = Namespace{Inum: 4026539000 + uint32(len(b.ns)), IsHost: false} //nolint:gosec // small.
	}

	b.run(a[1], a[2:])
}

// hugepageSize is the file the Go runtime reads the hugepage size from.
const hugepageSize = "/sys/kernel/mm/transparent_hugepage/hpage_pmd_size"

// runtimeNoise adds the calls every Go helper makes at startup: the hugepage
// size probe (a path the agent cannot read) and the cgroup-aware GOMAXPROCS
// reads.
//
// The probed file exists only on a kernel with transparent hugepages.
func (b *phaseBuilder) runtimeNoise() {
	pid := b.st.pid

	noisy := func(path string, ret int64, errno int, unreadable bool) {
		cl := scenario.Call{Name: "openat", Ret: ret, Errno: errno}
		if errno != 0 {
			cl.Ret = -1
		}

		arg1 := rawString(path)
		if unreadable {
			arg1 = rawArg{kind: rawBad}
		}

		flags := uint64(0x80000) // O_CLOEXEC
		if unreadable {
			flags = 0
		}

		c := syscallCall("openat", cl, true, map[int]rawArg{0: rawNumber(atFDCWD), 1: arg1, 2: {kind: rawNum, u: flags}, 3: rawNumber(0)})
		c.noise = true

		if errno == 0 {
			real := path
			if strings.HasPrefix(path, "/proc/self/") {
				real = fmt.Sprintf("/proc/%d/%s", pid, strings.TrimPrefix(path, "/proc/self/"))
			}

			c.evs = append(c.evs, internalEvent("security_file_open", map[int]rawArg{0: fileArg(real)}))
		}

		b.add(c)
	}

	if b.st.el9 || b.st.arm64 {
		noisy(hugepageSize, 3, 0, true)
	} else {
		noisy(hugepageSize, -2, 2, true)
	}

	noisy("/proc/self/cgroup", 3, 0, false)
	noisy("/proc/self/mountinfo", 3, 0, false)
	noisy("/sys/fs/cgroup/cpu.max", -2, 2, false)
}

// loadSynthSteps builds the calls of every step of the case.
func loadSynthSteps(dir string, set *EventSet) ([]*synthStep, error) {
	sb, err := os.ReadFile(filepath.Join(dir, "scenario.yaml"))
	if err != nil {
		return nil, err
	}

	sc, err := scenario.Parse(sb)
	if err != nil {
		return nil, err
	}

	ob, err := os.ReadFile(filepath.Join(dir, "outcomes.json"))
	if err != nil {
		return nil, err
	}

	oc, err := scenario.ReadOutcomes(ob)
	if err != nil {
		return nil, err
	}

	execs, err := execIDs(filepath.Join(dir, "export.json"))
	if err != nil {
		return nil, err
	}

	var steps []*synthStep

	for _, so := range oc.Steps {
		var spec *scenario.Step

		for i := range sc.Steps {
			if sc.Steps[i].Name == so.Name {
				spec = &sc.Steps[i]
			}
		}

		if spec == nil || len(so.Argv) < 2 {
			continue
		}

		st := &synthStep{name: so.Name, pid: uint32(so.PID), bin: so.Argv[0], uid: spec.UID, signal: so.Signal} //nolint:gosec // pid.

		st.el9 = strings.Contains(dir, "oracle-el9")
		st.arm64 = strings.Contains(dir, "oracle-arm64")

		steps = append(steps, st)

		ids := execs[st.pid]
		if len(ids) == 0 {
			st.notes = append(st.notes, "no process_exec in the export")

			continue
		}

		st.build(set, ids, so)

		if st.el9 {
			st.addEL9Index()
		}

		if st.arm64 {
			if err := st.toARM64(); err != nil {
				return nil, err
			}
		}
	}

	return steps, nil
}

// toARM64 gives the system calls of the step the symbols, numbers and ABI of
// arm64.
func (st *synthStep) toARM64() error {
	for _, ph := range st.phases {
		for _, c := range ph.calls {
			for _, e := range c.evs {
				e.arm64 = true

				if !e.tp {
					continue
				}

				r := e.args[4]

				nr, ok := seccomp.ArchAARCH64.Syscall(r.s)
				if !ok {
					return fmt.Errorf("arm64 has no system call %q", r.s)
				}

				r.u, r.abi = uint64(nr), "arm64" //nolint:gosec // small ids.
				e.args[4] = r
			}
		}
	}

	return nil
}

// addEL9Index adds the system call number of raw_syscalls/sys_enter at its
// index on EL9, 5. It stays at index 4 too, although the agent reads another
// field there: silentKnown has the cases that use that index.
func (st *synthStep) addEL9Index() {
	for _, ph := range st.phases {
		for _, c := range ph.calls {
			for _, e := range c.evs {
				if e.tp {
					e.args[5] = e.args[4]
				}
			}
		}
	}
}

// execIDs maps a pid to the exec IDs of its process_exec events, in order.
func execIDs(file string) (map[uint32][]string, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	out := map[uint32][]string{}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<24)

	for sc.Scan() {
		var l struct {
			Exec *struct {
				Process struct {
					ExecID string `json:"exec_id"`
					PID    uint32 `json:"pid"`
				} `json:"process"`
			} `json:"process_exec"`
		}

		if json.Unmarshal(sc.Bytes(), &l) != nil || l.Exec == nil {
			continue
		}

		out[l.Exec.Process.PID] = append(out[l.Exec.Process.PID], l.Exec.Process.ExecID)
	}

	return out, sc.Err()
}

// chainOf lists the processes above p, nearest first, as ReadExport does.
func chainOf(set *EventSet, p *Process) []*Process {
	var chain []*Process

	seen := map[string]bool{p.ExecID: true}

	for id := p.ParentExecID; id != "" && !seen[id]; {
		q, ok := set.Processes[id]
		if !ok || len(chain) >= maxAncestors {
			break
		}

		seen[id] = true
		chain = append(chain, q)
		id = q.ParentExecID
	}

	return chain
}

func (ph *synthPhase) setProc(set *EventSet, p Process) {
	ph.proc = p

	chain := chainOf(set, &p)
	if len(chain) > 0 {
		parent := *chain[0]
		ph.parent = &parent
	}

	for _, q := range chain {
		ph.ancestors = append(ph.ancestors, q.Binary)
	}
}

// build fills the phases of the step from the exec IDs the agent saw.
func (st *synthStep) build(set *EventSet, ids []string, so scenario.StepOutcome) {
	first, ok := set.Processes[ids[0]]
	if !ok {
		st.notes = append(st.notes, "process of the first exec is not in the export")

		return
	}

	// With a uid or gid the driver sets the credentials between fork and
	// exec; the agent sees that as a call of the driver binary under the
	// step's pid.
	if st.uid != nil {
		if parent, ok := set.Processes[first.ParentExecID]; ok {
			ph := &synthPhase{}
			drv := *parent
			drv.PID, drv.TID, drv.NSPID = st.pid, st.pid, 0
			drv.ExecID = ids[0] + "/driver"
			drv.ParentExecID = parent.ExecID // the fork child's parent is the driver.
			ph.setProc(set, drv)

			rep := &reportCursor{have: false}
			b := &phaseBuilder{st: st, ph: ph, rep: rep}
			b.add(syscallCall("setuid", scenario.Call{Name: "setuid"}, false, map[int]rawArg{0: {kind: rawNum, u: uint64(*st.uid)}}))
			st.phases = append(st.phases, ph)
		}
	}

	res := so.Result
	rep := &reportCursor{}

	if res != nil {
		rep = &reportCursor{calls: res.Calls, have: true}
	}

	args := so.Argv[1:]

	for i, id := range ids {
		p, ok := set.Processes[id]
		if !ok {
			continue
		}

		ph := &synthPhase{}
		ph.setProc(set, *p)
		st.phases = append(st.phases, ph)

		b := &phaseBuilder{st: st, ph: ph, rep: rep}
		b.runtimeNoise()

		if i < len(ids)-1 {
			// An exec into another program: this program's last act is the
			// execve, the next phase carries the operation.
			if len(args) > 1 && args[0] == "exec" {
				ret := int64(0)
				b.add(&synthCall{name: "execve", evs: []*synthFn{tpEvent("execve"), {fn: "sys_execve", syscall: true, args: map[int]rawArg{0: rawString(args[1]), 1: {kind: rawNone}, 2: {kind: rawNone}}, ret: &ret}}})
				args = args[2:]
			}

			continue
		}

		if res != nil {
			st.note = res.Note
		}

		b.run(args[0], args[1:])

		if res != nil {
			// The report line goes to stdout.
			out := []byte(so.Stdout)
			cl := scenario.Call{Name: "write", Ret: int64(len(out))}
			c := syscallCall("write", cl, true, map[int]rawArg{0: rawNumber(1), 1: {kind: rawBuf, b: out}, 2: {kind: rawNum, u: uint64(len(out))}})
			c.noise = true
			b.add(c)
		}

		b.add(&synthCall{name: "exit_group", noise: true, evs: []*synthFn{tpEvent("exit_group")}})
	}
}

// ---- events ---------------------------------------------------------------

// hookMatches says whether the hook is on the function, with its own
// reading of the names.
func hookMatches(h *Hook, e *synthFn) bool {
	if h.Kind == HookTracepoint {
		return e.tp && h.Subsystem+"/"+h.Event == e.fn
	}

	if e.tp {
		return false
	}

	if h.Kind == HookUprobe {
		// A uprobe fires on its binary and symbol; an offset-only probe
		// (no symbols) matches on path alone.
		return e.uprobe && h.Path == e.path && (len(h.Symbols) == 0 || slices.Contains(h.Symbols, e.fn))
	}

	if h.Kind == HookUSDT {
		return e.usdt && h.Path == e.path && h.Provider == usdtProvider && h.Probe == e.fn
	}

	if e.uprobe || e.usdt {
		return false
	}

	if h.Kind == HookLSM {
		// A BPF LSM hook attaches at the security_<hook> LSM hook point, the
		// same kernel function a kprobe on security_<hook> reaches.
		for _, c := range h.Calls {
			if e.fn == c || e.fn == "security_"+c {
				return true
			}
		}

		return false
	}

	for _, c := range h.Calls {
		c = strings.TrimPrefix(c, "__x64_")
		if c == e.fn {
			return true
		}
	}

	return false
}

// argJSON turns a raw argument into the export's JSON for a declared type.
func argJSON(a Arg, r rawArg) (string, string) {
	typ := strings.ToLower(a.Type)

	var body map[string]any

	switch {
	case r.kind == rawNone:
		return "", "value of this argument not known to the table"
	case r.kind == rawBad:
		body = map[string]any{"error_arg": map[string]any{"Message": "Bad address for basic type"}}
	case r.kind == rawNum:
		switch typ {
		case "int", "int32":
			body = map[string]any{"int_arg": int64(int32(r.u))} //nolint:gosec // C int.
		case "long", "int64":
			body = map[string]any{"int_arg": int64(r.u)} //nolint:gosec // register image.
		case "uint32":
			body = map[string]any{"uint_arg": uint64(uint32(r.u))} //nolint:gosec // C unsigned.
		case "uint64", "ulong":
			body = map[string]any{"uint_arg": r.u}
		case "size_t":
			body = map[string]any{"size_arg": r.u}
		default:
			return "", fmt.Sprintf("a number is not a %q argument", a.Type)
		}
	case r.kind == rawStr && typ == "string":
		body = map[string]any{"string_arg": r.s}
	case r.kind == rawBuf && typ == "char_buf":
		body = map[string]any{"bytes_arg": base64.StdEncoding.EncodeToString(r.b)}
	case r.kind == rawFile && (typ == "file" || typ == "path"):
		body = map[string]any{"file_arg": map[string]any{"path": r.s, "permission": r.perm}}
	case r.kind == rawSock && typ == "sock":
		s := map[string]any{
			"family": r.sock.Family, "type": r.sock.Type, "protocol": r.sock.Protocol, "state": r.sock.State,
			"saddr": r.sock.Saddr, "daddr": r.sock.Daddr,
		}
		if r.sock.Sport != 0 {
			s["sport"] = r.sock.Sport
		}

		if r.sock.Dport != 0 {
			s["dport"] = r.sock.Dport
		}

		body = map[string]any{"sock_arg": s}
	case r.kind == rawAddr && typ == "sockaddr":
		body = map[string]any{"sockaddr_arg": map[string]any{"family": "AF_INET", "addr": r.s, "port": r.port}}
	case r.kind == rawSyscall && typ == "syscall64":
		abi := r.abi
		if abi == "" {
			abi = "x64"
		}

		body = map[string]any{"syscall_id": map[string]any{"id": r.u, "abi": abi}}
	default:
		return "", fmt.Sprintf("a raw %d value is not a %q argument", r.kind, a.Type)
	}

	if a.Label != "" {
		body["label"] = a.Label
	}

	b, _ := json.Marshal(body)

	return string(b), ""
}

// buildEvent makes the event for hook h from the function e in phase ph. A
// non-empty reason says why the table cannot make it.
func synthEvent(h *Hook, e *synthFn, ph *synthPhase, c *synthCall) (*Event, string) {
	ev := &Event{Process: ph.proc, Parent: ph.parent, Ancestors: ph.ancestors}

	if ph.parent != nil {
		p := *ph.parent
		ev.Parent = &p
	}

	if len(c.ns) > 0 && len(ev.Process.Namespaces) > 0 {
		ns := map[string]Namespace{}
		for k, v := range ev.Process.Namespaces {
			ns[k] = v
		}

		for k, v := range c.ns {
			ns[k] = v
		}

		ev.Process.Namespaces = ns
	}

	switch {
	case e.tp:
		ev.Kind = EventTracepoint
		ev.Subsystem, ev.Event, _ = strings.Cut(e.fn, "/")
	case h.Kind == HookUprobe:
		ev.Kind = EventUprobe
		ev.Path, ev.Symbol = e.path, e.fn
	case h.Kind == HookUSDT:
		ev.Kind = EventUSDT
		ev.Path, ev.Provider, ev.Probe = e.path, usdtProvider, e.fn
	case h.Kind == HookLSM:
		ev.Kind = EventLSM
		ev.Function = h.Call
	default:
		ev.Kind = EventKprobe
		ev.Function = e.fn

		if e.syscall {
			ev.Function = "__x64_" + e.fn
			if e.arm64 {
				ev.Function = "__arm64_" + e.fn
			}
		}
	}

	for _, a := range h.Args {
		if strings.EqualFold(a.Type, "nop") || h.Kind == HookUSDT && classify(a.Type) == classAuto {
			continue
		}

		r, ok := e.args[int(a.Index)]
		if !ok {
			return nil, fmt.Sprintf("table has no argument %d of %s", a.Index, e.fn)
		}

		js, why := argJSON(a, r)
		if why != "" {
			return nil, fmt.Sprintf("%s arg %d (%s): %s", e.fn, a.Index, a.Type, why)
		}

		v, err := decodeArg(json.RawMessage(js))
		if err != nil {
			return nil, err.Error()
		}

		ev.Args = append(ev.Args, v)
	}

	if h.Return {
		if e.ret == nil {
			return nil, "return value of the call not known"
		}

		v, err := decodeArg(json.RawMessage(fmt.Sprintf(`{"int_arg": %d}`, *e.ret)))
		if err != nil {
			return nil, err.Error()
		}

		ev.Return = &v
	}

	return ev, ""
}

// ---- keys -----------------------------------------------------------------

func canonValue(v Value) string {
	switch v.Kind {
	case ValueInt:
		return "i" + strconv.FormatInt(v.Int, 10)
	case ValueUint:
		if v.Str != "" {
			return fmt.Sprintf("sys%d/%s", v.Uint, v.Str)
		}

		return "u" + strconv.FormatUint(v.Uint, 10)
	case ValueString:
		return "s" + strconv.Quote(v.Str)
	case ValuePath:
		return "p" + strconv.Quote(v.Str)
	case ValueBytes:
		return fmt.Sprintf("b%d", len(v.Bytes))
	case ValueSock:
		s := v.Sock
		return fmt.Sprintf("k%s>%s:%d/%s", s.Saddr, s.Daddr, s.Dport, s.State)
	default:
		// v1.7.0 has the shorter message for an argument that cannot be read.
		raw := bytes.ReplaceAll(v.Raw, []byte(`"Bad address"`), []byte(`"Bad address for basic type"`))

		return "o" + string(bytes.TrimSpace(raw))
	}
}

// eventKey identifies an event for counting: the pid and binary it came
// from, the function, the argument values, the hook's message and the return
// value.
func eventKey(ev *Event, message string) string {
	var sb strings.Builder

	fmt.Fprintf(&sb, "%d|%s|", ev.Process.PID, ev.Process.Binary)

	switch ev.Kind { //nolint:exhaustive // the others have a function.
	case EventTracepoint:
		fmt.Fprintf(&sb, "tp:%s/%s", ev.Subsystem, ev.Event)
	case EventUSDT:
		fmt.Fprintf(&sb, "usdt:%s:%s", ev.Provider, ev.Probe)
	default:
		sb.WriteString(normSyscall(ev.Function))
	}

	for _, a := range ev.Args {
		sb.WriteString("|" + canonValue(a))
	}

	if ev.Return != nil {
		sb.WriteString("|ret " + canonValue(*ev.Return))
	}

	sb.WriteString("|msg " + message)

	return sb.String()
}
