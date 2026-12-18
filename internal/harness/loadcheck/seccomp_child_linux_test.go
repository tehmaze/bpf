//go:build linux && (amd64 || arm64 || riscv64)

package loadcheck_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/cbpf"
)

// The seccomp oracles install filters in a child process and make calls
// under them. A filter may deny the Go runtime's own calls (futex above
// all), and the runtime throws or hangs when one fails, so the thread that
// installs the filters must not run Go code that can enter the scheduler
// once they are in place. The child here hands that part to filterProbe,
// and passes the results back through a shared file mapping rather than a
// write the filter may deny.

const filterChildEnv = "LOADCHECK_SECCOMP_FILTER_CHILD"

func init() {
	if os.Getenv(filterChildEnv) == "1" {
		os.Exit(filterChild())
	}
}

// sysCall is a call the child makes: a system call number and its
// arguments.
type sysCall struct {
	nr   uint64
	args [6]uint64
}

// filterChild reads filters and calls from stdin, installs the filters in
// order on its own thread and makes the calls. The shared file on
// descriptor 3 gets the number of calls made so far (u32), then the errno
// of each call (u32). The input is the number of filters (u32), each
// filter as its number of instructions (u32) and the instructions, and
// then the calls, seven u64 each.
func filterChild() int {
	in, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bad input:", err)
		return 2
	}
	ne := binary.NativeEndian
	next := func(n int) []byte {
		if len(in) < n {
			fmt.Fprintln(os.Stderr, "bad input: short")
			os.Exit(2)
		}
		b := in[:n]
		in = in[n:]
		return b
	}
	progs := make([]unix.SockFprog, ne.Uint32(next(4)))
	for i := range progs {
		n := int(ne.Uint32(next(4)))
		if n == 0 {
			fmt.Fprintln(os.Stderr, "bad input: empty filter")
			return 2
		}
		filters := make([]unix.SockFilter, n)
		for j := range filters {
			b := next(8)
			filters[j] = unix.SockFilter{Code: ne.Uint16(b), Jt: b[2], Jf: b[3], K: ne.Uint32(b[4:])}
		}
		progs[i] = unix.SockFprog{Len: uint16(n), Filter: &filters[0]}
	}
	if len(in)%56 != 0 {
		fmt.Fprintln(os.Stderr, "bad input: calls")
		return 2
	}
	calls := make([]sysCall, len(in)/56)
	for i := range calls {
		b := next(56)
		calls[i].nr = ne.Uint64(b)
		for j := range calls[i].args {
			calls[i].args[j] = ne.Uint64(b[8+8*j:])
		}
	}
	shared, err := unix.Mmap(3, 0, 4*(len(calls)+1), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mmap:", err)
		return 2
	}
	out := unsafe.Slice((*uint32)(unsafe.Pointer(&shared[0])), len(calls)+1)

	runtime.LockOSThread()
	if _, _, e := unix.RawSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
		fmt.Fprintln(os.Stderr, "no_new_privs:", e)
		return 2
	}
	e := filterProbe(progs, calls, out[1:], &out[0])
	fmt.Fprintln(os.Stderr, "seccomp:", e)
	return 2
}

// filterProbe installs progs on the calling thread, makes the calls,
// stores the errno of each in errnos and the number made in progress, and
// exits the process. It returns only if a filter cannot be installed.
//
// Once the first filter is in place the thread must not run Go code that
// can enter the scheduler. So the function is nosplit, which leaves out
// the stack check where a pending preemption request would reschedule it,
// and norace and nocheckptr, which leave out the calls that -race adds. It
// calls only the raw system call stubs, which are nosplit too, and stores
// without atomics, whose race detector versions could make system calls:
// the parent reads the results once the child has exited, when every store
// is visible. If exit_group is denied it spins until the parent, which has
// seen that every call is made, kills it.
//
//go:nosplit
//go:norace
//go:nocheckptr
func filterProbe(progs []unix.SockFprog, calls []sysCall, errnos []uint32, progress *uint32) syscall.Errno {
	for i := range progs {
		if _, _, e := unix.RawSyscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&progs[i]))); e != 0 {
			return e
		}
	}
	for i := range calls {
		c := &calls[i]
		_, _, e := unix.RawSyscall6(uintptr(c.nr), uintptr(c.args[0]), uintptr(c.args[1]), uintptr(c.args[2]), uintptr(c.args[3]), uintptr(c.args[4]), uintptr(c.args[5]))
		errnos[i] = uint32(e)
		*progress = uint32(i + 1)
	}
	for {
		_, _, _ = unix.RawSyscall(unix.SYS_EXIT_GROUP, 0, 0, 0)
	}
}

// filterRun is what a child made of its calls: the errnos of the first
// done, and when it ended before the last, how it ended.
type filterRun struct {
	errnos []syscall.Errno
	done   int

	// err and stderr are the child's wait error and its standard error,
	// when it ended before making every call.
	err    error
	stderr string
}

// runUnderFilters installs progs, in order, in a child and makes the
// calls under them.
func runUnderFilters(t *testing.T, progs [][]cbpf.RawInstruction, calls []sysCall) filterRun {
	t.Helper()
	ne := binary.NativeEndian
	input := ne.AppendUint32(nil, uint32(len(progs)))
	for _, p := range progs {
		input = ne.AppendUint32(input, uint32(len(p)))
		for _, ins := range p {
			input = ne.AppendUint16(input, ins.Op)
			input = append(input, ins.Jt, ins.Jf)
			input = ne.AppendUint32(input, ins.K)
		}
	}
	for _, c := range calls {
		input = ne.AppendUint64(input, c.nr)
		for _, a := range c.args {
			input = ne.AppendUint64(input, a)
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
	cmd.Env = append(os.Environ(), filterChildEnv+"=1", "GOMAXPROCS=2", "GOGC=off", "GODEBUG=asyncpreemptoff=1", "GORACE=atexit_sleep_ms=0")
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
	progress := func() int {
		if _, err := res.ReadAt(buf, 0); err != nil {
			t.Fatal(err)
		}
		return int(ne.Uint32(buf))
	}
	deadline := time.Now().Add(5 * time.Minute)
	var waitErr error
	for running := true; running; {
		select {
		case waitErr = <-exited:
			running = false
		case <-time.After(20 * time.Millisecond):
			if progress() == len(calls) {
				_ = cmd.Process.Kill()
				waitErr = <-exited
				running = false
			} else if time.Now().After(deadline) {
				_ = cmd.Process.Kill()
				waitErr = <-exited
				t.Fatalf("child: no answer after %d of %d calls in 5 minutes: %v (%s)", progress(), len(calls), waitErr, strings.TrimSpace(stderr.String()))
			}
		}
	}
	run := filterRun{done: min(progress(), len(calls))}
	run.errnos = make([]syscall.Errno, run.done)
	for i := range run.errnos {
		run.errnos[i] = syscall.Errno(ne.Uint32(buf[4+4*i:]))
	}
	if run.done < len(calls) {
		run.err, run.stderr = waitErr, strings.TrimSpace(stderr.String())
	}
	return run
}

// errnosUnderFilters is runUnderFilters for calls none of which may end
// the child.
func errnosUnderFilters(t *testing.T, progs [][]cbpf.RawInstruction, calls []sysCall) []syscall.Errno {
	t.Helper()
	run := runUnderFilters(t, progs, calls)
	if run.done < len(calls) {
		t.Fatalf("child stopped after %d of %d calls: %v (%s)", run.done, len(calls), run.err, run.stderr)
	}
	return run.errnos
}
