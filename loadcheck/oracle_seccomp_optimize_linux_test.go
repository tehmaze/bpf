//go:build linux && (amd64 || arm64 || riscv64)

package loadcheck_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/loadcheck"
	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/policy"
)

// The seccomp compiler optimizes its programs and has two layouts of the
// syscall number search. These tests install every variant of a set of
// policies in a child process of the VM, make the same harmless calls under
// each and check that the kernel gives every variant the same answers, and
// the errno the policy says where it says one.

const optChildEnv = "LOADCHECK_SECCOMP_OPT_CHILD"

func init() {
	if os.Getenv(optChildEnv) == "1" {
		os.Exit(optChild())
	}
}

// optCall is a call the child makes: a syscall number and its arguments.
type optCall struct {
	nr   uint64
	args [6]uint64
}

// optDone marks, after the errnos, that the child has made every call.
const optDone = 0x600df00d

// optChild reads a filter and a list of calls from stdin, installs the
// filter on its own thread, makes the calls and stores the errno of each
// as a u32 in the shared file on descriptor 3, followed by optDone. The
// input is the number of instructions (u32), the instructions, and then the
// calls, seven u64 each.
//
// Many filters deny calls the Go runtime makes, so after the filter is in
// place the thread runs only optProbe: the results go through the shared
// mapping, and the parent kills the child once optDone is there, should
// exit_group be denied too.
func optChild() int {
	data, err := io.ReadAll(os.Stdin)
	if err != nil || len(data) < 4 {
		fmt.Fprintln(os.Stderr, "bad input")
		return 2
	}
	n := int(binary.NativeEndian.Uint32(data))
	data = data[4:]
	if n == 0 || len(data) < 8*n || (len(data)-8*n)%56 != 0 {
		fmt.Fprintln(os.Stderr, "bad input")
		return 2
	}
	filters := make([]unix.SockFilter, n)
	for i := range filters {
		b := data[8*i:]
		filters[i] = unix.SockFilter{Code: binary.NativeEndian.Uint16(b), Jt: b[2], Jf: b[3], K: binary.NativeEndian.Uint32(b[4:])}
	}
	data = data[8*n:]
	calls := make([]optCall, len(data)/56)
	for i := range calls {
		b := data[56*i:]
		calls[i].nr = binary.NativeEndian.Uint64(b)
		for j := range 6 {
			calls[i].args[j] = binary.NativeEndian.Uint64(b[8+8*j:])
		}
	}
	shared, err := unix.Mmap(3, 0, 4*(len(calls)+1), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mmap:", err)
		return 2
	}
	out := unsafe.Slice((*uint32)(unsafe.Pointer(&shared[0])), len(calls)+1)
	prog := unix.SockFprog{Len: uint16(n), Filter: &filters[0]}

	runtime.LockOSThread()
	if _, _, e := unix.RawSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
		fmt.Fprintln(os.Stderr, "no_new_privs:", e)
		return 2
	}
	e := optProbe(&prog, calls, out)
	fmt.Fprintln(os.Stderr, "seccomp:", e)
	return 2
}

// optProbe installs prog on the calling thread, makes the calls, stores
// their errnos in out followed by optDone, and exits the process. It
// returns only if the filter cannot be installed.
//
// Once the filter is in place, the thread must not run any Go code that
// can enter the scheduler: the filter may deny the runtime's own futex
// calls, and the runtime throws when one fails. So the function is nosplit,
// which leaves out the stack check where a pending preemption request would
// reschedule it, and norace and nocheckptr, which leave out the calls that
// -race adds. It calls only the raw system call stubs, which are nosplit
// too. If exit_group is denied it spins until the parent, which has seen
// optDone, kills it.
//
//go:nosplit
//go:norace
//go:nocheckptr
func optProbe(prog *unix.SockFprog, calls []optCall, out []uint32) syscall.Errno {
	if _, _, e := unix.RawSyscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(prog))); e != 0 {
		return e
	}
	for i := range calls {
		c := &calls[i]
		_, _, e := unix.RawSyscall6(uintptr(c.nr), uintptr(c.args[0]), uintptr(c.args[1]), uintptr(c.args[2]), uintptr(c.args[3]), uintptr(c.args[4]), uintptr(c.args[5]))
		out[i] = uint32(e)
	}
	out[len(calls)] = optDone
	for {
		_, _, _ = unix.RawSyscall(unix.SYS_EXIT_GROUP, 0, 0, 0)
	}
}

// errnosUnderFilter runs calls in a child under prog and returns their
// errnos.
func errnosUnderFilter(t *testing.T, prog []cbpf.RawInstruction, calls []optCall) []syscall.Errno {
	t.Helper()
	input := binary.NativeEndian.AppendUint32(nil, uint32(len(prog)))
	for _, ins := range prog {
		input = binary.NativeEndian.AppendUint16(input, ins.Op)
		input = append(input, ins.Jt, ins.Jf)
		input = binary.NativeEndian.AppendUint32(input, ins.K)
	}
	for _, c := range calls {
		input = binary.NativeEndian.AppendUint64(input, c.nr)
		for _, a := range c.args {
			input = binary.NativeEndian.AppendUint64(input, a)
		}
	}
	size := 4 * (len(calls) + 1)
	res, err := os.CreateTemp(t.TempDir(), "errnos")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Close() }()
	if err := res.Truncate(int64(size)); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/proc/self/exe")
	cmd.Env = append(os.Environ(), optChildEnv+"=1", "GOMAXPROCS=2", "GOGC=off", "GODEBUG=asyncpreemptoff=1", "GORACE=atexit_sleep_ms=0")
	cmd.Stdin = bytes.NewReader(input)
	cmd.ExtraFiles = []*os.File{res}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	buf := make([]byte, size)
	done := func() bool {
		if _, err := res.ReadAt(buf, 0); err != nil {
			t.Fatal(err)
		}
		return binary.NativeEndian.Uint32(buf[size-4:]) == optDone
	}
	deadline := time.Now().Add(5 * time.Minute)
	var waitErr error
	for running := true; running; {
		select {
		case waitErr = <-exited:
			running = false
		case <-time.After(20 * time.Millisecond):
			if done() || time.Now().After(deadline) {
				_ = cmd.Process.Kill()
				waitErr = <-exited
				running = false
			}
		}
	}
	if !done() {
		t.Fatalf("child: no answer: %v (%s)", waitErr, strings.TrimSpace(stderr.String()))
	}
	out := make([]syscall.Errno, len(calls))
	for i := range out {
		out[i] = syscall.Errno(binary.NativeEndian.Uint32(buf[4*i:]))
	}
	return out
}

// optCalls are harmless calls: bad descriptors, null pointers and zero
// lengths, so that whatever a filter lets through fails or does nothing.
// vary lists the argument positions that may take any value.
var optCalls = []struct {
	name string
	args [6]uint64
	vary []int
}{
	{"read", [6]uint64{^uint64(0), 0, 0}, []int{2}},
	{"write", [6]uint64{^uint64(0), 0, 0}, []int{2}},
	{"close", [6]uint64{^uint64(0)}, nil},
	{"fstat", [6]uint64{^uint64(0), 0}, nil},
	{"lseek", [6]uint64{^uint64(0), 0, 0}, []int{1, 2}},
	{"getpid", [6]uint64{}, nil},
	{"getppid", [6]uint64{}, nil},
	{"gettid", [6]uint64{}, nil},
	{"getuid", [6]uint64{}, nil},
	{"getgid", [6]uint64{}, nil},
	{"geteuid", [6]uint64{}, nil},
	{"getegid", [6]uint64{}, nil},
	{"umask", [6]uint64{0o22}, []int{0}},
	{"dup", [6]uint64{^uint64(0)}, nil},
	{"fcntl", [6]uint64{^uint64(0), 0, 0}, []int{1, 2}},
	{"ioctl", [6]uint64{^uint64(0), 0, 0}, []int{1, 2}},
	{"socket", [6]uint64{1, 1, 0}, []int{0, 1, 2}},
	{"mmap", [6]uint64{0, 0, 0, 0, ^uint64(0), 0}, []int{0, 2, 3}},
	{"mprotect", [6]uint64{0, 0, 0}, []int{2}},
	{"futex", [6]uint64{0, 0, 0, 0, 0, 0}, []int{1, 2}},
	{"personality", [6]uint64{0xffffffff}, []int{0}},
	{"openat", [6]uint64{^uint64(0), 0, 0, 0}, []int{2, 3}},
	{"epoll_wait", [6]uint64{^uint64(0), 0, 0, 0}, nil},
	{"epoll_pwait", [6]uint64{^uint64(0), 0, 0, 0, 0, 0}, nil},
	{"clock_gettime", [6]uint64{0, 0}, nil},
	{"bogus", [6]uint64{}, nil}, // nr 1000, below
}

// optValues are the values the varied arguments take.
var optValues = []uint64{0, 1, 2, 3, 4, 8, 0x5401, 0x7fffffff, 0x80000000, 0xffffffff, 1 << 32, 1<<32 | 1, 0xffffffff00000000, 0xffffffff00000001, ^uint64(0)}

// callsFor lists the calls for p compiled with opts on arch a whose verdict
// lets the child live: allow, errno, log and trace (without a tracer, ENOSYS).
func callsFor(t *testing.T, p *seccomp.Policy, opts seccomp.CompileOptions, a seccomp.Arch) []optCall {
	t.Helper()
	var out []optCall
	add := func(nr int32, args [6]uint64) {
		d := seccomp.Data{NR: nr, Arch: a.AuditArch(), Args: args}
		act, err := p.EvaluateWith(a, &d, opts)
		if err != nil {
			t.Fatal(err)
		}
		switch act.Kind() {
		case seccomp.ActAllow, seccomp.ActErrnoBase, seccomp.ActLog, seccomp.ActTraceBase:
			out = append(out, optCall{uint64(uint32(nr)), args})
		}
	}
	for _, c := range optCalls {
		nr, ok := a.Syscall(c.name)
		if c.name == "bogus" {
			nr, ok = 1000, true
		}
		if !ok {
			continue
		}
		add(nr, c.args)
		for _, i := range c.vary {
			for _, v := range optValues {
				args := c.args
				args[i] = v
				add(nr, args)
			}
		}
	}
	return out
}

// TestOracleSeccompOptimizer loads the fixture policies, Docker's default
// profile and the builtins compiled with and without the optimizer, in both
// layouts, and checks the kernel's answers to the calls of callsFor.
func TestOracleSeccompOptimizer(t *testing.T) {
	needSeccomp(t)
	arch := nativeArch(t)

	type named struct {
		name string
		p    *seccomp.Policy
		opts seccomp.CompileOptions
	}
	var pols []named
	files, _ := filepath.Glob(repoPath("seccomp", "testdata", "libseccomp", "*.oci.json"))
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		p, err := seccomp.ParseOCI(data)
		if err != nil {
			t.Fatal(err)
		}
		pols = append(pols, named{strings.TrimSuffix(filepath.Base(f), ".oci.json"), p, seccomp.CompileOptions{Multiplexed: seccomp.MultiplexLibseccomp}})
	}
	// make loadcheck copies Docker's profile into the guest; a runner that
	// leaves it out skips the profile.
	if docker, err := os.ReadFile(repoPath("seccomp", "testdata", "docker-default.json")); err == nil {
		dp, err := seccomp.ParseDocker(docker, seccomp.DockerOptions{Arch: arch, Caps: seccomp.DockerDefaultCapabilities()})
		if err != nil {
			t.Fatal(err)
		}
		pols = append(pols, named{"docker-default", dp, seccomp.CompileOptions{Multiplexed: seccomp.MultiplexLibseccomp, UnknownSyscalls: seccomp.UnknownSyscallsErrno}})
	} else {
		t.Logf("no Docker profile: %v", err)
	}
	for _, b := range policy.Builtins() {
		f, err := policy.Builtin(b)
		if err != nil {
			t.Fatal(err)
		}
		c, err := f.Documents[0].Compile(policy.Target{Architectures: []string{arch.String()}})
		if err != nil {
			t.Fatal(err)
		}
		pols = append(pols, named{"builtin:" + b, c.Policy, c.Options})
	}

	for _, pol := range pols {
		t.Run(pol.name, func(t *testing.T) {
			calls := callsFor(t, pol.p, pol.opts, arch)
			var want []syscall.Errno
			for _, v := range []struct {
				name   string
				layout seccomp.Layout
				noOpt  bool
			}{{"tree", seccomp.LayoutTree, true}, {"tree+opt", seccomp.LayoutTree, false}, {"compact", seccomp.LayoutCompact, true}, {"compact+opt", seccomp.LayoutCompact, false}} {
				o := pol.opts
				o.ByteOrder, o.Layout, o.NoOptimize = binary.NativeEndian, v.layout, v.noOpt
				prog, err := pol.p.CompileWith(o)
				if err != nil {
					t.Fatalf("%s: %v", v.name, err)
				}
				rec, res := loadSeccompRecord(t, "seccomp-optimizer", "seccomp-optimizer:"+pol.name+":"+v.name, prog, 0)
				rec.Expected = loadcheck.VerdictPresent
				rec.Detail += " (" + strconv.Itoa(len(prog)) + " instructions)"
				if record(t, rec) {
					t.Fatalf("%s: %d instructions rejected by kernel %v: %v", v.name, len(prog), kernel(), res.Errno)
				}
				got := errnosUnderFilter(t, prog, calls)
				if want == nil {
					want = got
					// Where the policy returns an errno, the kernel must.
					// EvaluateWith applies the compile options, such as the
					// ENOSYS that UnknownSyscallsErrno gives numbers above
					// the newest system call the policy knows.
					for i, c := range calls {
						d := seccomp.Data{NR: int32(uint32(c.nr)), Arch: arch.AuditArch(), Args: c.args}
						act, err := pol.p.EvaluateWith(arch, &d, pol.opts)
						if err != nil {
							t.Fatal(err)
						}
						if act.Kind() == seccomp.ActErrnoBase && got[i] != syscall.Errno(act.Data()) {
							t.Errorf("%s: nr %d args %#x: errno %d, policy says %v", v.name, c.nr, c.args, got[i], act)
						}
					}
					continue
				}
				for i := range calls {
					if got[i] != want[i] {
						t.Errorf("%s: nr %d args %#x: errno %d, unoptimized tree %d", v.name, calls[i].nr, calls[i].args, got[i], want[i])
					}
				}
			}
			t.Logf("%d calls agree in all four variants", len(calls))
		})
	}
}
