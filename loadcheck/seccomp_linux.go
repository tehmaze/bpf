//go:build linux

package loadcheck

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/ebpf"
)

// childEnv marks a re-executed copy of the current binary as the seccomp
// helper: the init function below turns the process into one that installs
// the filter it reads from stdin, reports, and exits.
const (
	childEnv      = "LOADCHECK_SECCOMP_CHILD"
	childFlagsEnv = "LOADCHECK_SECCOMP_FLAGS"
	childTimeout  = 30 * time.Second
)

func init() {
	if os.Getenv(childEnv) == "1" {
		os.Exit(seccompChild())
	}
}

// Flags of seccomp(2) for [LoadSeccomp] (include/uapi/linux/seccomp.h).
const (
	// SeccompFilterFlagTSync is SECCOMP_FILTER_FLAG_TSYNC (Linux 3.17).
	SeccompFilterFlagTSync uint32 = 1 << 0

	// SeccompFilterFlagLog is SECCOMP_FILTER_FLAG_LOG (Linux 4.14).
	SeccompFilterFlagLog uint32 = 1 << 1

	// SeccompFilterFlagSpecAllow is SECCOMP_FILTER_FLAG_SPEC_ALLOW (Linux 4.17).
	SeccompFilterFlagSpecAllow uint32 = 1 << 2

	// SeccompFilterFlagNewListener is SECCOMP_FILTER_FLAG_NEW_LISTENER (Linux 5.0).
	SeccompFilterFlagNewListener uint32 = 1 << 3

	// SeccompFilterFlagTSyncESRCH is SECCOMP_FILTER_FLAG_TSYNC_ESRCH (Linux 5.7).
	SeccompFilterFlagTSyncESRCH uint32 = 1 << 4

	// SeccompFilterFlagWaitKillableRecv is SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV (Linux 5.19).
	SeccompFilterFlagWaitKillableRecv uint32 = 1 << 5
)

// LoadSeccomp asks the kernel to install prog as a seccomp filter with the
// given seccomp(2) flags (0 for none), and reports whether it did.
//
// Installing a filter cannot be undone, so it happens in a child process: a
// copy of the current executable that is started with an environment marker
// and handled by an init function of this package before main runs. The
// child sets no_new_privs, calls seccomp(SECCOMP_SET_MODE_FILTER) and exits
// at once, passing the errno back. This works for any binary that imports
// the package, test binaries included. When seccomp(2) is missing the child
// falls back to prctl(PR_SET_SECCOMP) if flags is 0.
//
// Note that the kernel checks the filter's instructions (the classic rules
// plus seccomp's, as in [github.com/tehmaze/bpf/seccomp.ValidateFilter]) but not the values it
// returns: a filter that returns an action this kernel does not know loads,
// and is only killed when it runs. See [SeccompActions] for the actions a
// kernel supports.
//
// With SeccompFilterFlagTSync every thread of the child is filtered, so a
// filter that forbids write or exit_group kills the child; that is
// reported as an error, not as a verdict.
func LoadSeccomp(prog []cbpf.RawInstruction, flags uint32) (Result, error) {
	res := newResult()
	if len(prog) > 0xffff {
		return res, fmt.Errorf("loadcheck: %d instructions do not fit a sock_fprog", len(prog))
	}
	input := make([]byte, 0, 8*len(prog))
	for _, ins := range prog {
		input = binary.NativeEndian.AppendUint16(input, ins.Op)
		input = append(input, ins.Jt, ins.Jf)
		input = binary.NativeEndian.AppendUint32(input, ins.K)
	}
	ctx, cancel := context.WithTimeout(context.Background(), childTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe")
	// The child spins on the thread that has the filter, so give the Go
	// runtime a second thread, and keep it from signalling or collecting
	// garbage, which would need system calls the filter may forbid. A race
	// detector build would sleep a second before it exits.
	cmd.Env = append(os.Environ(), childEnv+"=1", childFlagsEnv+"="+strconv.FormatUint(uint64(flags), 10),
		"GOMAXPROCS=2", "GOGC=off", "GODEBUG=asyncpreemptoff=1", "GORACE=atexit_sleep_ms=0")
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return res, fmt.Errorf("loadcheck: seccomp child: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	var ret uint64
	var errno int
	if _, err := fmt.Sscanf(strings.TrimSpace(stdout.String()), "ret %d errno %d", &ret, &errno); err != nil {
		return res, fmt.Errorf("loadcheck: seccomp child said %q: %w", stdout.String(), err)
	}
	switch {
	case errno != 0:
		res.Errno = syscall.Errno(errno)
	case ret > 0 && flags&SeccompFilterFlagTSync != 0 && flags&SeccompFilterFlagNewListener == 0:
		// With TSYNC the call returns the id of the thread that could not
		// be synchronised.
		res.Log = "seccomp: TSYNC failed for thread " + strconv.FormatUint(ret, 10)
	default:
		res.Loaded = true
	}
	return res, nil
}

type sockFprog struct {
	len    uint16
	filter unsafe.Pointer
}

// childResult is filled in by the thread that installs the filter, with
// one store of a word that packs the outcome: resultDone, the errno in
// bits 32 to 47 and the return value in the low 32 bits. It is allocated
// beforehand: after the filter is in place that thread must not make
// system calls (the runtime would on an allocation or park).
type childResult struct {
	word uint64
}

// resultDone marks a childResult word as set.
const resultDone = 1 << 63

// packResult packs the outcome of seccomp(2) into a childResult word. The
// return value is a thread id or a descriptor, which fit 32 bits, and an
// errno fits 16.
//
//go:nosplit
func packResult(ret uintptr, errno syscall.Errno) uint64 {
	return resultDone | uint64(errno&0xffff)<<32 | uint64(uint32(ret))
}

// seccompChild is the main function of the helper process. It returns the
// exit status.
func seccompChild() int {
	flags, _ := strconv.ParseUint(os.Getenv(childFlagsEnv), 10, 32)
	data, err := io.ReadAll(os.Stdin)
	if err != nil || len(data)%8 != 0 {
		fmt.Fprintln(os.Stderr, "loadcheck: bad program on stdin")
		return 2
	}
	filters := make([]unix.SockFilter, len(data)/8)
	for i := range filters {
		b := data[8*i:]
		filters[i] = unix.SockFilter{
			Code: binary.NativeEndian.Uint16(b), Jt: b[2], Jf: b[3], K: binary.NativeEndian.Uint32(b[4:]),
		}
	}
	fprog := &sockFprog{len: uint16(len(filters))}
	if len(filters) > 0 {
		fprog.filter = unsafe.Pointer(&filters[0])
	}
	res := new(childResult)

	// The filter is per thread (without TSYNC): do it on a thread of its
	// own, and leave that thread spinning, without system calls, while this
	// goroutine, on another thread, reports and exits the process.
	go func() {
		runtime.LockOSThread()
		install(fprog, uintptr(flags), res)
	}()
	deadline := time.Now().Add(childTimeout)
	var word uint64
	for word = atomic.LoadUint64(&res.word); word&resultDone == 0; word = atomic.LoadUint64(&res.word) {
		if time.Now().After(deadline) {
			fmt.Fprintln(os.Stderr, "loadcheck: timeout installing the filter")
			return 2
		}
		time.Sleep(100 * time.Microsecond)
	}
	if _, err := fmt.Fprintf(os.Stdout, "ret %d errno %d\n", uint32(word), int(word>>32&0xffff)); err != nil {
		return 2
	}
	return 0
}

// install installs fprog on the calling thread, fills in res and spins
// forever; the process exits from another thread.
//
// Once the filter is in place the thread must not run Go code that can
// enter the scheduler: the filter may deny the runtime's own futex calls,
// and the runtime throws or hangs when one fails. So the function is
// nosplit, which leaves out the stack check where a pending preemption
// request would reschedule it, and norace and nocheckptr, which leave out
// the calls that -race adds. It calls only the raw system call stubs, which
// are nosplit too, and storeResult, which makes no call in any build: the
// race detector's atomics could, so it does without them there.
//
//go:nosplit
//go:norace
//go:nocheckptr
func install(fprog *sockFprog, flags uintptr, res *childResult) {
	r, _, e := unix.RawSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0)
	if e == 0 {
		r, _, e = unix.RawSyscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, flags, uintptr(unsafe.Pointer(fprog)))
		if e == unix.ENOSYS && flags == 0 {
			r, _, e = unix.RawSyscall(unix.SYS_PRCTL, unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(fprog)))
		}
	}
	storeResult(&res.word, packResult(r, e))
	// Spin, without system calls, until the process exits.
	for res.word != 0 { //nolint:staticcheck // SA5002: spinning is the point
	}
}

// SeccompActions returns the seccomp return actions the running kernel
// supports, as listed by /proc/sys/kernel/seccomp/actions_avail ("kill_process",
// "kill_thread", "trap", "errno", "user_notif", "trace", "log", "allow"). That
// file exists since Linux 4.14; before it the set is the original five
// (kill_thread, trap, errno, trace, allow) and ok is false.
func SeccompActions() (actions []string, ok bool) {
	b, err := os.ReadFile("/proc/sys/kernel/seccomp/actions_avail")
	if err != nil {
		return []string{"kill_thread", "trap", "errno", "trace", "allow"}, false
	}
	return strings.Fields(string(b)), true
}

// seccompProbe is a filter that allows everything.
var seccompProbe = []cbpf.RawInstruction{{Op: 0x06, K: 0x7fff0000}} // SECCOMP_RET_ALLOW

// Available checks that this process can ask the kernel the questions of the
// package, and returns an actionable error when it cannot. A nil result
// means that eBPF programs and maps can be created, classic filters can be
// attached to sockets and seccomp filters can be installed.
//
// The error joins one error per missing part, each wrapping
// [ErrEBPFUnavailable] or [ErrSeccompUnavailable], so that callers can run
// the parts that work. Typical causes are a missing CAP_BPF/CAP_SYS_ADMIN
// (eBPF needs more than CAP_BPF alone: CAP_PERFMON or CAP_NET_ADMIN for most
// program types), kernel.unprivileged_bpf_disabled, a kernel built without
// CONFIG_BPF_SYSCALL, or a container runtime whose seccomp profile or
// sandbox blocks bpf(2) or seccomp(2).
func Available() error {
	return errors.Join(availableEBPF(), availableSeccomp())
}

// AvailableEBPF is the eBPF half of [Available].
func AvailableEBPF() error { return availableEBPF() }

// AvailableSeccomp is the seccomp half of [Available].
func AvailableSeccomp() error { return availableSeccomp() }

func availableEBPF() error {
	raiseMemlock()
	fd, errno := createMap(MapSpec{Type: 2, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if errno != 0 {
		switch errno {
		case syscall.ENOSYS:
			return fmt.Errorf("%w: bpf(2) is not implemented (kernel built without CONFIG_BPF_SYSCALL, or blocked by the sandbox): %w", ErrEBPFUnavailable, errno)
		case syscall.EPERM, syscall.EACCES:
			return fmt.Errorf("%w: %s: %w", ErrEBPFUnavailable, privilegeHint(), errno)
		}
		return fmt.Errorf("%w: creating a map: %w", ErrEBPFUnavailable, errno)
	}
	_ = unix.Close(fd)
	res, err := LoadEBPF(ProgramSpec{
		Type:         ProgSocketFilter,
		Instructions: []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()},
	})
	if err != nil {
		return err
	}
	if !res.Loaded {
		return fmt.Errorf("%w: the kernel rejected a trivial program: %w\n%s", ErrEBPFUnavailable, res.Errno, res.Log)
	}
	return nil
}

func availableSeccomp() error {
	res, err := LoadSeccomp(seccompProbe, 0)
	switch {
	case err != nil:
		return fmt.Errorf("%w: %w", ErrSeccompUnavailable, err)
	case !res.Loaded:
		hint := ""
		if res.Errno == syscall.ENOSYS || res.Errno == syscall.EINVAL {
			hint = " (kernel built without CONFIG_SECCOMP_FILTER?)"
		}
		return fmt.Errorf("%w: installing a trivial filter failed%s: %w", ErrSeccompUnavailable, hint, res.Errno)
	}
	return nil
}
