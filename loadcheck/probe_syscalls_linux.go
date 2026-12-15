//go:build linux

package loadcheck

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/features"
	"github.com/tehmaze/bpf/internal/since"
)

// syscallChildEnv marks a re-executed copy of the current binary as the
// helper of [SyscallExecute]: it reads system call numbers from stdin, calls
// each with invalid arguments and reports the errno.
const syscallChildEnv = "LOADCHECK_SYSCALL_CHILD"

func init() {
	if os.Getenv(syscallChildEnv) == "1" {
		os.Exit(syscallChild())
	}
}

// tracefsRoots are the places tracefs is mounted at, in the order to look.
var tracefsRoots = []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"}

// archOf maps the name that [goArchName] gives to the table of the
// architecture. Only the running architecture is probed: tracefs traces the
// native calls only, and the compatibility entry points of the kernel depend
// on its configuration.
func archOf(name string) (since.Arch, bool) {
	switch name {
	case "x86_64":
		return since.ArchX86_64, true
	case "i386":
		return since.ArchI386, true
	case "aarch64":
		return since.ArchAARCH64, true
	case "arm":
		return since.ArchARM, true
	case "riscv64":
		return since.ArchRISCV64, true
	}
	return 0, false
}

// probeSyscallsPart measures which system calls the kernel implements on the
// architecture it runs, with the keys "syscall:<arch>:<name>".
func (p *prober) probeSyscallsPart() error {
	arch, ok := archOf(goArchName())
	if !ok {
		p.addResult(ProbeResult{Key: "syscalls", State: features.Unknown, Detail: "no system call table for " + goArchName()})
		return nil
	}
	method := p.opts.Syscalls
	if method == SyscallExecute {
		if err := checkDisposable(); err != nil {
			return err
		}
	}
	ev, why := p.collectSyscallEvidence(method, arch)
	return p.recordSyscalls(method, arch, ev, why)
}

// collectSyscallEvidence gathers what the method needs. why is the reason
// the evidence is missing, for the results.
func (p *prober) collectSyscallEvidence(method SyscallMethod, arch since.Arch) (ev syscallEvidence, why string) {
	switch method {
	case SyscallKallsyms:
		syms, err := readKallsyms(arch)
		if err != nil {
			return ev, err.Error()
		}
		ev.Symbols = syms
	case SyscallExecute:
		// The fallback evidence of the calls that are not executed.
		ev.Events, ev.EventsPath, _ = readTracefsEvents()
		if ev.Events == nil {
			ev.Symbols, _ = readKallsyms(arch)
		}
		var err error
		if ev.Exec, err = executeSyscalls(p.ctx, arch, p.logf); err != nil {
			return ev, err.Error()
		}
	default:
		var err error
		if ev.Events, ev.EventsPath, err = readTracefsEvents(); err != nil {
			return ev, err.Error()
		}
	}
	return ev, ""
}

// recordSyscalls classifies every call of the table of arch and records it.
func (p *prober) recordSyscalls(method SyscallMethod, arch since.Arch, ev syscallEvidence, why string) error {
	name := goArchName()
	var present, absent, unknown int
	for _, c := range since.Syscalls(arch) {
		st, detail := classifySyscall(method, arch, c, ev)
		if why != "" {
			st, detail = features.Unknown, why
		}
		p.b.SetSyscall(name, c.Name, st)
		p.addResult(ProbeResult{Key: "syscall:" + name + ":" + c.Name, State: st, Detail: detail})
		switch st {
		case features.Present:
			present++
		case features.Absent:
			absent++
		default:
			unknown++
		}
	}
	p.logf("syscalls (%s): %d present, %d absent, %d unknown", method, present, absent, unknown)
	return nil
}

// readTracefsEvents lists the sys_enter_<name> events of tracefs.
func readTracefsEvents() (map[string]bool, string, error) {
	var last error
	for _, root := range tracefsRoots {
		dir := root + "/events/syscalls"
		entries, err := os.ReadDir(dir)
		if err != nil {
			last = err
			continue
		}
		events := map[string]bool{}
		for _, e := range entries {
			if name, ok := strings.CutPrefix(e.Name(), "sys_enter_"); ok {
				events[name] = true
			}
		}
		if len(events) == 0 {
			last = fmt.Errorf("%s has no sys_enter_ events", dir)
			continue
		}
		return events, dir, nil
	}
	return nil, "", fmt.Errorf("no tracefs events/syscalls (CONFIG_FTRACE_SYSCALLS, and tracefs mounted): %w", last)
}

// readKallsyms returns the system call entry points of /proc/kallsyms, by
// name, with whether they are strong or weak symbols.
func readKallsyms(arch since.Arch) (map[string]symKind, error) {
	f, err := os.Open(kallsymsPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return parseKallsyms(f, arch)
}

// neverExecute are the calls that SyscallExecute leaves alone, because
// whatever the arguments they stop or duplicate the child, block for good or
// stop the machine. Their
// state comes from the other evidence.
var neverExecute = map[string]bool{
	"exit": true, "exit_group": true, "pause": true, "vfork": true, "fork": true,
	"clone": true, "clone3": true, "sched_yield": true, "rt_sigreturn": true,
	"sigreturn": true, "reboot": true, "kexec_load": true, "kexec_file_load": true,
	"vhangup": true, "restart_syscall": true, "sigsuspend": true, "rt_sigsuspend": true,
}

// execArgs are the arguments of the calls for which the default (the
// address of an unmapped page for every argument) makes the kernel answer
// ENOSYS although it has the call: they have a switch on an argument whose
// default is ENOSYS.
var execArgs = map[string][6]uintptr{
	// futex: an unknown operation is ENOSYS. FUTEX_WAKE on an unmapped
	// address is EFAULT.
	"futex": {unmapped, 1, 0, 0, 0, 0},

	// modify_ldt: an unknown function is ENOSYS. Function 0 reads the (empty)
	// table.
	"modify_ldt": {0, unmapped, 0, 0, 0, 0},
}

// unmapped is a marker the child replaces with the address of a page it has
// mapped and protected.
const unmapped = ^uintptr(0)

const (
	callTimeout  = time.Second
	startTimeout = 30 * time.Second
)

// executeSyscalls calls every system call of the table that is safe to call
// from children, and returns what each answered. It runs only on a
// disposable kernel.
func executeSyscalls(ctx context.Context, arch since.Arch, logf func(string, ...any)) (map[string]execOutcome, error) {
	if err := checkDisposable(); err != nil {
		return nil, err
	}
	calls := since.Syscalls(arch)
	out := make(map[string]execOutcome, len(calls))
	var todo []since.Syscall
	for _, c := range calls {
		if neverExecute[c.Name] {
			out[c.Name] = execOutcome{Skipped: true}
			continue
		}
		todo = append(todo, c)
	}
	restarts := 0
	for len(todo) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		done, err := runExecChild(ctx, todo, out)
		if err != nil {
			return nil, err
		}
		if done >= len(todo) {
			break
		}
		// The call at done did not return: it is implemented, and blocks or
		// kills the child.
		c := todo[done]
		out[c.Name] = execOutcome{NoReturn: true}
		logf("execute: %s did not return, restarting the child", c.Name)
		todo = todo[done+1:]
		if restarts++; restarts > 200 {
			return nil, fmt.Errorf("loadcheck: the execution child died %d times", restarts)
		}
	}
	return out, nil
}

// runExecChild runs the helper over calls and stores the outcomes it
// reports. It returns how many calls were answered: the one after them is
// the one that hung or killed the child, unless all were.
func runExecChild(ctx context.Context, calls []since.Syscall, out map[string]execOutcome) (int, error) {
	var in bytes.Buffer
	for _, c := range calls {
		in.WriteString(strconv.FormatInt(c.Nr, 10))
		in.WriteByte('\n')
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe")
	cmd.Env = append(os.Environ(), syscallChildEnv+"=1", "GOMAXPROCS=2", "GORACE=atexit_sleep_ms=0")
	cmd.Stdin = &in
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	lines := make(chan string, 64)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	defer func() {
		_ = cmd.Process.Kill()
		waited := make(chan struct{})
		go func() { _ = cmd.Wait(); close(waited) }()
		select {
		case <-waited:
		case <-time.After(5 * time.Second): // stuck in the kernel: leave it
		}
	}()

	timer := time.NewTimer(startTimeout)
	defer timer.Stop()
	answered, ready := 0, false
	for answered < len(calls) {
		select {
		case <-ctx.Done():
			return answered, ctx.Err()
		case <-timer.C:
			if !ready {
				return answered, fmt.Errorf("loadcheck: the execution child did not start")
			}
			return answered, nil
		case line, ok := <-lines:
			if !ok {
				if !ready {
					return answered, fmt.Errorf("loadcheck: the execution child failed to start")
				}
				return answered, nil
			}
			if line == "ready" {
				ready = true
			} else {
				nr, errno, ok := parseExecLine(line)
				if !ok || answered >= len(calls) || calls[answered].Nr != nr {
					return answered, fmt.Errorf("loadcheck: the execution child said %q", line)
				}
				out[calls[answered].Name] = execOutcome{Errno: errno}
				answered++
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(callTimeout)
		}
	}
	return answered, nil
}

func parseExecLine(line string) (int64, syscall.Errno, bool) {
	a, b, ok := strings.Cut(line, " ")
	if !ok {
		return 0, 0, false
	}
	nr, err1 := strconv.ParseInt(a, 10, 64)
	e, err2 := strconv.Atoi(b)
	return nr, syscall.Errno(e), err1 == nil && err2 == nil
}

// syscallChild is the main function of the execution helper. It refuses to
// run unless the kernel is marked as disposable.
func syscallChild() int {
	if err := checkDisposable(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	// A page that nothing can touch: the address for every pointer argument.
	page, err := unix.Mmap(-1, 0, os.Getpagesize(), unix.PROT_NONE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		fmt.Fprintln(os.Stderr, "loadcheck: mmap:", err)
		return 2
	}
	addr := uintptr(unsafe.Pointer(&page[0]))
	names := syscallNumberNames()

	runtime.LockOSThread()
	out := bufio.NewWriter(os.Stdout)
	_, _ = out.WriteString("ready\n")
	_ = out.Flush()
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		nr, err := strconv.ParseInt(strings.TrimSpace(sc.Text()), 10, 64)
		if err != nil {
			return 2
		}
		args := [6]uintptr{addr, addr, addr, addr, addr, addr}
		if over, ok := execArgs[names[nr]]; ok {
			for i, a := range over {
				if a == unmapped {
					over[i] = addr
				}
			}
			args = over
		}
		_, _, errno := unix.Syscall6(uintptr(nr), args[0], args[1], args[2], args[3], args[4], args[5])
		_, _ = fmt.Fprintf(out, "%d %d\n", nr, int(errno))
		_ = out.Flush()
	}
	return 0
}

// syscallNumberNames maps the number of a call of the running architecture to
// its name.
func syscallNumberNames() map[int64]string {
	m := map[int64]string{}
	if arch, ok := archOf(goArchName()); ok {
		for _, c := range since.Syscalls(arch) {
			m[c.Nr] = c.Name
		}
	}
	return m
}
