//go:build linux

package tetragondiff

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/internal/harness/tetragonvm/workload"
	"github.com/tehmaze/bpf/internal/tetragon/scenario"
)

// childEnv makes the test binary act as the workload helper: it waits for a
// byte on descriptor 3, then runs the command line of its arguments.
const childEnv = "TETRAGON_DIFF_CHILD"

// childResumed is the value of childEnv in a helper that ran another program
// of its own command line with exec: it already passed its gate.
const childResumed = "resumed"

// childGate is the descriptor of the pipe the helper waits on: the first of
// ExtraFiles.
const childGate = 3

// childReady is the descriptor of the pipe on which the helper says that it
// is about to wait.
const childReady = 4

// childTimeout bounds the life of a helper.
const childTimeout = 30 * time.Second

// RunChild runs the helper when the process was started as one and reports
// whether it did; the caller exits with the status. A test binary calls it
// first in TestMain.
func RunChild() (status int, ok bool) {
	mode := os.Getenv(childEnv)
	if mode == "" {
		return 0, false
	}
	if mode != childResumed {
		if status, ok := passGate(); !ok {
			return status, true
		}
	}
	switch {
	case len(os.Args) > 1 && os.Args[1] == "exec":
		return doExec(os.Args[2:]), true
	case len(os.Args) > 1 && os.Args[1] == "mmap":
		return doMmap(os.Args[2:]), true
	}
	return workload.Main(os.Args[1:], os.Stdout, os.Stderr), true
}

// passGate tells the parent that the helper is at its gate and waits for the
// gate to open. It reports false, with the status of the helper, when it
// failed.
func passGate() (status int, ok bool) {
	ready := os.NewFile(childReady, "ready")
	if _, err := ready.Write([]byte{1}); err != nil {
		fmt.Fprintln(os.Stderr, "helper: telling the parent:", err)
		return 2, false
	}
	_ = ready.Close()
	gate := os.NewFile(childGate, "gate")
	var b [1]byte
	if _, err := gate.Read(b[:]); err != nil {
		fmt.Fprintln(os.Stderr, "helper: the gate closed:", err)
		return 2, false
	}
	return 0, true
}

// doExec is the helper operation the plan adds to those of the workload
// helper: exec <path> <command line...> runs the test binary again, in the
// same process, with the command line after the path. The path is the one the
// agent saw in the recording and the step names, which the process does not
// have here: the programs find it in the execve map, where the differential
// put it, and not in the kernel. The new image does not wait at the gate
// again, and reports like the helper does.
func doExec(a []string) int {
	if len(a) < 2 {
		fmt.Fprintln(os.Stderr, "usage: exec <path> <command line...>")
		return 2
	}
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "helper:", err)
		return 2
	}
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, childEnv+"=") {
			env = append(env, e)
		}
	}
	env = append(env, childEnv+"="+childResumed)
	err = syscall.Exec(self, append([]string{self}, a[1:]...), env)
	fmt.Fprintln(os.Stderr, "helper: exec:", err)
	return 2
}

// doMmap is the helper operation the plan adds to those of the workload
// helper: mmap <path> <prot> opens the file and maps one page of it privately,
// with the protection prot (see [ProtFlags]), without touching it, and unmaps
// it. It reports like the helper does, with the result of the mmap.
func doMmap(a []string) int {
	if len(a) != 2 {
		fmt.Fprintln(os.Stderr, "usage: mmap <path> <prot>")
		return 2
	}
	prot, err := ProtFlags(a[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	res := scenario.HelperResult{Op: "mmap"}
	fd, err := unix.Open(a[0], unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		res.Ret, res.Errno = -1, errnoOf(err)
	} else {
		defer func() { _ = unix.Close(fd) }()
		b, err := unix.Mmap(fd, 0, os.Getpagesize(), int(prot), unix.MAP_PRIVATE)
		if err != nil {
			res.Ret, res.Errno = -1, errnoOf(err)
		} else {
			_ = unix.Munmap(b)
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
		return 2
	}
	return 0
}

// child is a helper process that waits for its gate to open.
type child struct {
	cmd    *exec.Cmd
	gate   *os.File
	cancel context.CancelFunc
	out    bytes.Buffer
	errOut bytes.Buffer
}

// pid is the process id of the helper, which is its thread group id.
func (c *child) pid() uint32 { return uint32(c.cmd.Process.Pid) } //nolint:gosec // a pid.

// startChild starts the helper with the command line args and holds it at its
// gate. The helper runs on CPU 0: it inherits the affinity of the thread that
// forks it, which is set for the fork and restored.
func startChild(args []string) (*child, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	rr, rw, err := os.Pipe()
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, err
	}
	defer func() { _ = rr.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), childTimeout)
	c := &child{gate: pw, cancel: cancel}
	c.cmd = exec.CommandContext(ctx, exe, args...)
	c.cmd.Env = append(os.Environ(), childEnv+"=1")
	c.cmd.ExtraFiles = []*os.File{pr, rw}
	c.cmd.Stdout, c.cmd.Stderr = &c.out, &c.errOut

	err = pinned0(c.cmd.Start)
	_ = pr.Close()
	_ = rw.Close()
	if err != nil {
		_ = pw.Close()
		cancel()
		return nil, err
	}
	// The runtime of the helper opens files when it starts. Wait until it is
	// at its gate, so that the programs do not see those calls.
	if _, err := io.ReadFull(rr, make([]byte, 1)); err != nil {
		c.abort()
		return nil, fmt.Errorf("the helper did not reach its gate: %w: %s", err, bytes.TrimSpace(c.errOut.Bytes()))
	}
	return c, nil
}

// pinned0 runs fn on an OS thread bound to CPU 0, as the machine's CPU is,
// and puts the affinity back.
func pinned0(fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var old unix.CPUSet
	if err := unix.SchedGetaffinity(0, &old); err != nil {
		return fmt.Errorf("sched_getaffinity: %w", err)
	}
	var one unix.CPUSet
	one.Set(0)
	if err := unix.SchedSetaffinity(0, &one); err != nil {
		return fmt.Errorf("pinning to CPU 0: %w", err)
	}
	defer func() { _ = unix.SchedSetaffinity(0, &old) }()
	return fn()
}

// release opens the gate and waits for the helper. It returns the report the
// helper printed, and whether SIGKILL ended it, in which case there is no
// report.
func (c *child) release() (res scenario.HelperResult, killed bool, err error) {
	defer c.cancel()
	if _, err := c.gate.Write([]byte{1}); err != nil {
		return res, false, fmt.Errorf("opening the gate: %w", err)
	}
	_ = c.gate.Close()
	werr := c.cmd.Wait()
	if ws, ok := c.cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		if ws.Signal() == syscall.SIGKILL {
			return res, true, nil
		}
		return res, false, fmt.Errorf("the helper died of %v", ws.Signal())
	}
	if werr != nil {
		var ee *exec.ExitError
		if errors.As(werr, &ee) {
			return res, false, fmt.Errorf("the helper failed: %w: %s", werr, bytes.TrimSpace(c.errOut.Bytes()))
		}
		return res, false, werr
	}
	if err := json.Unmarshal(bytes.TrimSpace(c.out.Bytes()), &res); err != nil {
		return res, false, fmt.Errorf("the report of the helper %q: %w", c.out.String(), err)
	}
	return res, false, nil
}

// abort ends a helper that never reached its gate.
func (c *child) abort() {
	_ = c.gate.Close()
	_ = c.cmd.Process.Kill()
	_ = c.cmd.Wait()
	c.cancel()
}

// errnoOf is the errno of the error of a system call.
func errnoOf(err error) int {
	var en unix.Errno
	if errors.As(err, &en) {
		return int(en)
	}
	return int(unix.EIO)
}
