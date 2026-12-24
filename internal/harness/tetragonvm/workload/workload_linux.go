//go:build linux && (amd64 || arm64)

package workload

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/internal/harness/tetragonvm/steps"
	"github.com/tehmaze/bpf/internal/tetragon/scenario"
)

// usageError is a command line the helper cannot act on.
type usageError string

func (e usageError) Error() string { return string(e) }

// recorder collects the syscalls one subcommand makes.
type recorder struct {
	calls []scenario.Call
	note  string
	state *scenario.ThreadState
}

// sys makes a raw system call and records it.
func (r *recorder) sys(name string, trap uintptr, a ...uintptr) int64 {
	var arg [6]uintptr
	copy(arg[:], a)
	ret, _, errno := unix.Syscall6(trap, arg[0], arg[1], arg[2], arg[3], arg[4], arg[5])
	r.record(name, int64(ret), errno)
	if errno != 0 {
		return -1
	}
	return int64(ret)
}

func (r *recorder) record(name string, ret int64, errno unix.Errno) {
	c := scenario.Call{Name: name, Ret: ret, Errno: int(errno)}
	if errno != 0 {
		c.Ret = -1
		c.ErrName = unix.ErrnoName(errno)
		if c.ErrName == "" {
			c.ErrName = errno.Error()
		}
	}
	r.calls = append(r.calls, c)
}

// result builds the report: the first failed call, else the last.
func (r *recorder) result(op string) scenario.HelperResult {
	res := scenario.HelperResult{Op: op, Calls: r.calls, Note: r.note, State: r.state}
	if len(r.calls) == 0 {
		return res
	}
	pick := r.calls[len(r.calls)-1]
	for _, c := range r.calls {
		if c.Errno != 0 {
			pick = c
			break
		}
	}
	res.Ret, res.Errno, res.ErrName = pick.Ret, pick.Errno, pick.ErrName
	return res
}

// Main runs one helper command line and returns the process exit status.
func Main(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "tvw: need a subcommand")
		return 2
	}
	op, rest := args[0], args[1:]
	switch op {
	case "serve":
		if err := steps.Serve(os.Stdin, stdout); err != nil {
			_, _ = fmt.Fprintf(stderr, "tvw serve: %v\n", err)
			return 1
		}
		return 0
	case "gate":
		if len(rest) == 0 {
			_, _ = fmt.Fprintln(stderr, "tvw gate: need a subcommand")
			return 2
		}
		_, _ = io.Copy(io.Discard, os.Stdin)
		op, rest = rest[0], rest[1:]
	}
	r := &recorder{}
	if err := run(r, op, rest); err != nil {
		_, _ = fmt.Fprintf(stderr, "tvw %s: %v\n", op, err)
		var ue usageError
		if errors.As(err, &ue) {
			return 2
		}
		return 1
	}
	b, _ := json.Marshal(r.result(op))
	_, _ = fmt.Fprintf(stdout, "%s\n", b)
	return 0
}

func usage(format string, a ...any) error { return usageError(fmt.Sprintf(format, a...)) }

func run(r *recorder, op string, a []string) error {
	switch op {
	case "noop":
		r.record("noop", 0, 0)
	case "sleep":
		if len(a) != 1 {
			return usage("sleep <duration>")
		}
		d, err := time.ParseDuration(a[0])
		if err != nil {
			return usage("%v", err)
		}
		time.Sleep(d)
		r.record("sleep", 0, 0)
	case "open", "openat":
		return doOpen(r, op, a)
	case "write":
		return doWrite(r, a)
	case "read":
		return doRead(r, a)
	case "unlink":
		if len(a) != 1 {
			return usage("unlink <path>")
		}
		p, err := cstr(a[0])
		if err != nil {
			return err
		}
		unlinkCall(p).do(r.sys)
		runtime.KeepAlive(p)
	case "setuid":
		if len(a) != 1 {
			return usage("setuid <uid>")
		}
		uid, err := strconv.ParseUint(a[0], 10, 32)
		if err != nil {
			return usage("uid: %v", err)
		}
		// Raw call: Go's syscall.Setuid changes every thread.
		r.sys("setuid", unix.SYS_SETUID, uintptr(uid))
	case "connect":
		return doConnect(r, a)
	case "mount":
		return doMount(r, a)
	case "ptrace-attach":
		return doPtrace(r, a)
	case "exec":
		return doExec(r, a)
	case "link", "symlink":
		return doLink(r, op, a)
	case "dup", "dup2", "dup-i386", "dup2-i386":
		return doDup(r, op, a)
	case "clock-settime":
		return doClockSettime(r, a)
	case "unshare":
		return doUnshare(r, a)
	case "seq":
		return doSeq(r, a)
	case "uprobe":
		return doUprobe(r, a)
	case "uprobe-c":
		return doUprobeC(r, a)
	case "usdt":
		return doUSDT(r, a)
	case "capset-drop", "capset-drop-effective":
		return doCapsetDrop(r, op, a)
	default:
		return usage("unknown subcommand %q", op)
	}
	return nil
}

var openFlags = map[string]int{
	"rdonly": unix.O_RDONLY, "wronly": unix.O_WRONLY, "rdwr": unix.O_RDWR,
	"creat": unix.O_CREAT, "excl": unix.O_EXCL, "trunc": unix.O_TRUNC,
	"append": unix.O_APPEND, "nonblock": unix.O_NONBLOCK, "directory": unix.O_DIRECTORY,
	"nofollow": unix.O_NOFOLLOW, "cloexec": unix.O_CLOEXEC,
}

var mountFlags = map[string]uintptr{
	"ro": unix.MS_RDONLY, "nosuid": unix.MS_NOSUID, "nodev": unix.MS_NODEV,
	"noexec": unix.MS_NOEXEC, "remount": unix.MS_REMOUNT, "bind": unix.MS_BIND,
}

func parseFlags[T int | uintptr](s string, names map[string]T) (T, error) {
	var out T
	if s == "" {
		return out, nil
	}
	if n, err := strconv.ParseUint(s, 0, 64); err == nil {
		return T(n), nil
	}
	for _, name := range strings.Split(s, "|") {
		v, ok := names[strings.ToLower(strings.TrimSpace(name))]
		if !ok {
			return 0, usage("unknown flag %q", name)
		}
		out |= v
	}
	return out, nil
}

func cstr(s string) (*byte, error) {
	p, err := unix.BytePtrFromString(s)
	if err != nil {
		return nil, usage("%v", err)
	}
	return p, nil
}

func parseMode(s string) (uintptr, error) {
	if s == "" {
		return 0o644, nil
	}
	m, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, usage("mode: %v", err)
	}
	return uintptr(m), nil
}

func doOpen(r *recorder, op string, a []string) error {
	dirfd := atFDCWD()
	if op == "openat" {
		if len(a) < 2 {
			return usage("openat <dirfd|cwd> <path> [flags] [mode]")
		}
		if a[0] != "cwd" {
			n, err := strconv.Atoi(a[0])
			if err != nil {
				return usage("dirfd: %v", err)
			}
			dirfd = uintptr(n)
		}
		a = a[1:]
	}
	if len(a) < 1 || len(a) > 3 {
		return usage("%s [dirfd] <path> [flags] [mode]", op)
	}
	var fl, mode string
	if len(a) > 1 {
		fl = a[1]
	}
	if len(a) > 2 {
		mode = a[2]
	}
	flags, err := parseFlags(fl, openFlags)
	if err != nil {
		return err
	}
	m, err := parseMode(mode)
	if err != nil {
		return err
	}
	p, err := cstr(a[0])
	if err != nil {
		return err
	}
	var fd int64
	if op == "open" {
		fd = openCall(p, uintptr(flags), m).do(r.sys)
	} else {
		fd = r.sys("openat", unix.SYS_OPENAT, dirfd, uintptr(unsafe.Pointer(p)), uintptr(flags), m)
	}
	runtime.KeepAlive(p)
	if fd >= 0 {
		_ = unix.Close(int(fd))
	}
	return nil
}

func doWrite(r *recorder, a []string) error {
	if len(a) != 2 {
		return usage("write <path> <data>")
	}
	p, err := cstr(a[0])
	if err != nil {
		return err
	}
	fd := r.sys("openat", unix.SYS_OPENAT, atFDCWD(), uintptr(unsafe.Pointer(p)),
		uintptr(unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC), 0o644)
	runtime.KeepAlive(p)
	if fd < 0 {
		return nil
	}
	defer func() { _ = unix.Close(int(fd)) }()
	data := []byte(a[1])
	var ptr uintptr
	if len(data) > 0 {
		ptr = uintptr(unsafe.Pointer(&data[0]))
	}
	r.sys("write", unix.SYS_WRITE, uintptr(fd), ptr, uintptr(len(data)))
	runtime.KeepAlive(data)
	return nil
}

func doRead(r *recorder, a []string) error {
	if len(a) < 1 || len(a) > 2 {
		return usage("read <path> [n]")
	}
	n := 4096
	if len(a) == 2 {
		v, err := strconv.Atoi(a[1])
		if err != nil || v <= 0 {
			return usage("n must be a positive number")
		}
		n = v
	}
	p, err := cstr(a[0])
	if err != nil {
		return err
	}
	fd := r.sys("openat", unix.SYS_OPENAT, atFDCWD(), uintptr(unsafe.Pointer(p)), uintptr(unix.O_RDONLY), 0)
	runtime.KeepAlive(p)
	if fd < 0 {
		return nil
	}
	defer func() { _ = unix.Close(int(fd)) }()
	buf := make([]byte, n)
	r.sys("read", unix.SYS_READ, uintptr(fd), uintptr(unsafe.Pointer(&buf[0])), uintptr(n))
	runtime.KeepAlive(buf)
	return nil
}

func doConnect(r *recorder, a []string) error {
	if len(a) != 2 {
		return usage("connect tcp|udp <ip:port>")
	}
	var typ int
	switch a[0] {
	case "tcp":
		typ = unix.SOCK_STREAM
	case "udp":
		typ = unix.SOCK_DGRAM
	default:
		return usage("protocol %q: want tcp or udp", a[0])
	}
	ap, err := netip.ParseAddrPort(a[1])
	if err != nil {
		return usage("address: %v", err)
	}
	var sa unix.Sockaddr
	family := unix.AF_INET
	if ap.Addr().Is4() {
		sa = &unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()}
	} else {
		family = unix.AF_INET6
		sa = &unix.SockaddrInet6{Port: int(ap.Port()), Addr: ap.Addr().As16()}
	}
	fd, err := unix.Socket(family, typ|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		var en unix.Errno
		if errors.As(err, &en) {
			r.record("socket", -1, en)
			return nil
		}
		return err
	}
	r.record("socket", int64(fd), 0)
	defer func() { _ = unix.Close(fd) }()
	// A connect to a black hole must not hang the step.
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &unix.Timeval{Sec: 2})
	err = unix.Connect(fd, sa)
	var en unix.Errno
	if errors.As(err, &en) {
		r.record("connect", -1, en)
	} else {
		r.record("connect", 0, 0)
	}
	return nil
}

func doMount(r *recorder, a []string) error {
	if len(a) < 3 || len(a) > 5 {
		return usage("mount <source> <target> <fstype> [flags] [data]")
	}
	var fl, data string
	if len(a) > 3 {
		fl = a[3]
	}
	if len(a) > 4 {
		data = a[4]
	}
	flags, err := parseFlags(fl, mountFlags)
	if err != nil {
		return err
	}
	src, err := cstr(a[0])
	if err != nil {
		return err
	}
	dst, err := cstr(a[1])
	if err != nil {
		return err
	}
	typ, err := cstr(a[2])
	if err != nil {
		return err
	}
	dp, err := cstr(data)
	if err != nil {
		return err
	}
	r.sys("mount", unix.SYS_MOUNT, uintptr(unsafe.Pointer(src)), uintptr(unsafe.Pointer(dst)),
		uintptr(unsafe.Pointer(typ)), flags, uintptr(unsafe.Pointer(dp)))
	runtime.KeepAlive(src)
	runtime.KeepAlive(dst)
	runtime.KeepAlive(typ)
	runtime.KeepAlive(dp)
	return nil
}

func doPtrace(r *recorder, a []string) error {
	if len(a) != 1 {
		return usage("ptrace-attach <pid|child>")
	}
	var pid int
	if a[0] == "child" {
		self, err := os.Executable()
		if err != nil {
			return err
		}
		c := exec.Command(self, "sleep", "30s")
		if err := c.Start(); err != nil {
			return err
		}
		defer func() { _ = c.Process.Kill(); _ = c.Wait() }()
		pid = c.Process.Pid
		r.note = "child " + strconv.Itoa(pid)
		time.Sleep(200 * time.Millisecond) // let the child reach its sleep
	} else {
		n, err := strconv.Atoi(a[0])
		if err != nil {
			return usage("pid: %v", err)
		}
		pid = n
	}
	// ptrace requests must come from one thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r.sys("ptrace", unix.SYS_PTRACE, uintptr(unix.PTRACE_ATTACH), uintptr(pid), 0, 0) >= 0 {
		var ws unix.WaitStatus
		_, _ = unix.Wait4(pid, &ws, unix.WALL, nil)
		_, _, _ = unix.Syscall6(unix.SYS_PTRACE, uintptr(unix.PTRACE_DETACH), uintptr(pid), 0, 0, 0, 0)
	}
	return nil
}

func doExec(r *recorder, a []string) error {
	if len(a) < 1 {
		return usage("exec <path> [args...]")
	}
	// A successful execve does not return; the new program reports.
	err := unix.Exec(a[0], a, os.Environ())
	var en unix.Errno
	if errors.As(err, &en) {
		r.record("execve", -1, en)
		return nil
	}
	return err
}

// atFDCWD is AT_FDCWD as a syscall argument; a negative constant does not
// convert to uintptr.
func atFDCWD() uintptr {
	fd := unix.AT_FDCWD
	return uintptr(fd)
}

func doLink(r *recorder, op string, a []string) error {
	if len(a) != 2 {
		return usage("%s <old> <new>", op)
	}
	old, err := cstr(a[0])
	if err != nil {
		return err
	}
	nw, err := cstr(a[1])
	if err != nil {
		return err
	}
	if op == "link" {
		// linkat(AT_FDCWD, old, AT_FDCWD, new, 0)
		r.sys("linkat", unix.SYS_LINKAT, atFDCWD(), uintptr(unsafe.Pointer(old)),
			atFDCWD(), uintptr(unsafe.Pointer(nw)), 0)
	} else {
		// symlinkat(target, AT_FDCWD, linkpath)
		r.sys("symlinkat", unix.SYS_SYMLINKAT, uintptr(unsafe.Pointer(old)), atFDCWD(), uintptr(unsafe.Pointer(nw)))
	}
	runtime.KeepAlive(old)
	runtime.KeepAlive(nw)
	return nil
}

// doClockSettime sets a clock to its current reading, so that the call
// succeeds for root and does not move the clock.
func doClockSettime(r *recorder, a []string) error {
	clock := uintptr(unix.CLOCK_REALTIME)
	if len(a) > 1 {
		return usage("clock-settime [clockid]")
	}
	if len(a) == 1 {
		n, err := strconv.ParseUint(a[0], 10, 32)
		if err != nil {
			return usage("clockid: %v", err)
		}
		clock = uintptr(n)
	}
	var ts unix.Timespec
	if err := unix.ClockGettime(int32(clock), &ts); err != nil {
		return err
	}
	r.sys("clock_settime", unix.SYS_CLOCK_SETTIME, clock, uintptr(unsafe.Pointer(&ts)))
	runtime.KeepAlive(&ts)
	return nil
}

var unshareFlags = map[string]int{
	"uts": unix.CLONE_NEWUTS, "ipc": unix.CLONE_NEWIPC, "mnt": unix.CLONE_NEWNS,
	"net": unix.CLONE_NEWNET, "pid": unix.CLONE_NEWPID, "cgroup": unix.CLONE_NEWCGROUP,
}

// doUnshare moves the calling thread into new namespaces, then runs another
// subcommand on that thread (after a first child, for pid), so that a policy that compares the namespaces of
// the process sees them differ from the host's.
func doUnshare(r *recorder, a []string) error {
	if len(a) < 2 {
		return usage("unshare <uts|ipc|mnt|net|cgroup>[|...] <subcommand> [args...]")
	}
	flags, err := parseFlags(a[0], unshareFlags)
	if err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	r.sys("unshare", unix.SYS_UNSHARE, uintptr(flags))
	if r.calls[len(r.calls)-1].Errno != 0 {
		return nil
	}
	if flags&unix.CLONE_NEWPID != 0 {
		// The thread's pid_for_children link reads as empty until a child
		// exists, so start one (fork runs on this thread).
		self, err := os.Executable()
		if err != nil {
			return err
		}
		pid, err := syscall.ForkExec(self, []string{self, "noop"}, &syscall.ProcAttr{Env: os.Environ()})
		if err != nil {
			return err
		}
		var ws syscall.WaitStatus
		if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil {
			return err
		}
	}
	if err := r.snapshot(); err != nil {
		return err
	}
	return run(r, a[1], a[2:])
}

// doSeq runs several subcommands one after the other on the calling thread,
// as in "seq unlink /tmp/a -- dup 1". It lets a process change its state once
// (after unshare or capset-drop) and then call hooked functions repeatedly.
func doSeq(r *recorder, a []string) error {
	cmds := splitSeq(a)
	if len(cmds) == 0 {
		return usage("seq <subcommand> [args...] [-- <subcommand> [args...]]...")
	}

	for _, c := range cmds {
		if err := run(r, c[0], c[1:]); err != nil {
			return err
		}
	}

	return nil
}

// splitSeq splits the arguments of seq at each "--". Empty commands are
// dropped.
func splitSeq(a []string) [][]string {
	var cmds [][]string

	cur := []string{}

	for _, s := range a {
		if s == "--" {
			if len(cur) > 0 {
				cmds = append(cmds, cur)
			}

			cur = []string{}

			continue
		}

		cur = append(cur, s)
	}

	if len(cur) > 0 {
		cmds = append(cmds, cur)
	}

	return cmds
}

// uprobeTarget is a stable, non-inlined function of the helper binary that the
// "uprobe" subcommand calls, so an oracle uprobe can attach to a known symbol
// (github.com/tehmaze/bpf/internal/harness/tetragonvm/workload.uprobeTarget).
// It makes no system call: the probe fires on the function itself.
//
//go:noinline
func uprobeTarget(n uint64) uint64 {
	return n*2 + 1
}

// doUprobe calls uprobeTarget count times (default 1), then optionally holds
// the process open for the given duration so a Sigkill or Override from the
// uprobe lands before the process exits on its own.
func doUprobe(r *recorder, a []string) error {
	count := uint64(1)

	if len(a) >= 1 && a[0] != "" {
		v, err := strconv.ParseUint(a[0], 10, 64)
		if err != nil {
			return usage("uprobe [count] [hold]: count: %v", err)
		}

		count = v
	}

	var hold time.Duration

	if len(a) >= 2 && a[1] != "" {
		d, err := time.ParseDuration(a[1])
		if err != nil {
			return usage("uprobe [count] [hold]: hold: %v", err)
		}

		hold = d
	}

	// The note has the sum, which shows whether a probe changed an argument or
	// the result of a call. Unchanged, one call gives 1.
	var sum uint64
	for i := uint64(0); i < count; i++ {
		sum += uprobeTarget(i)
	}

	if hold > 0 {
		time.Sleep(hold)
	}

	r.note = fmt.Sprintf("uprobeTarget called %d time(s), sum %d", count, sum)
	r.record("uprobe", 0, 0)

	return nil
}

// doUprobeC calls a function with the C calling convention; ret is its result.
func doUprobeC(r *recorder, a []string) error {
	if len(a) != 1 {
		return usage("uprobe-c <n>")
	}

	n, err := strconv.ParseUint(a[0], 10, 32)
	if err != nil {
		return usage("uprobe-c <n>: %v", err)
	}

	r.record("uprobe-c", int64(callC(uintptr(n))), 0) //nolint:gosec // a small number.

	return nil
}

func doDup(r *recorder, op string, a []string) error {
	want := 1
	if op == "dup2" || op == "dup2-i386" {
		want = 2
	}
	if len(a) != want {
		return usage("dup <fd> | dup2 <old> <new> | dup-i386 <fd> | dup2-i386 <old> <new>")
	}
	var fds [2]uintptr
	for i, v := range a {
		n, err := strconv.ParseUint(v, 10, 31)
		if err != nil {
			return usage("fd: %v", err)
		}
		fds[i] = uintptr(n)
	}
	switch op {
	case "dup-i386", "dup2-i386":
		if !i386Calls {
			return usage("%s: the 32-bit ABI is not available on this architecture", op)
		}

		if op == "dup-i386" {
			if fd := r.i386Sys("dup", i386Dup, fds[0]); fd >= 0 {
				_ = unix.Close(int(fd))
			}
		} else {
			r.i386Sys("dup2", i386Dup2, fds[0], fds[1])
		}

		return nil
	}
	if op == "dup" {
		if fd := r.sys("dup", unix.SYS_DUP, fds[0]); fd >= 0 {
			_ = unix.Close(int(fd))
		}
		return nil
	}
	dup2Call(fds[0], fds[1]).do(r.sys)
	return nil
}
