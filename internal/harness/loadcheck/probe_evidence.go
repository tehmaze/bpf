package loadcheck

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/tehmaze/bpf/internal/since"
	"github.com/tehmaze/bpf/kernel"
)

// This file holds the pure part of the seccomp and system call probes: what
// the kernel said, as plain values, and how it is judged. The probes of
// probe_seccomp_linux.go and probe_syscalls_linux.go collect the evidence,
// and the recordings of testdata/probe-seccomp replay it offline.

// ErrNotDisposableKernel is returned by [Probe] when [SyscallExecute] is
// asked for on a kernel that is not marked as disposable. Executing every
// system call with invalid arguments can hang or crash a kernel, so it runs
// only where LOADCHECK_DISPOSABLE_KERNEL is 1: the virtual machines of
// "make loadcheck".
var ErrNotDisposableKernel = errors.New("loadcheck: SyscallExecute runs only on a disposable kernel: set LOADCHECK_DISPOSABLE_KERNEL=1 inside a throwaway virtual machine")

// disposableEnv names the variable that marks a kernel as disposable.
const disposableEnv = "LOADCHECK_DISPOSABLE_KERNEL"

// checkDisposable returns [ErrNotDisposableKernel] unless the environment
// says that the kernel can be lost.
func checkDisposable() error {
	if os.Getenv(disposableEnv) != "1" {
		return ErrNotDisposableKernel
	}
	return nil
}

// String names a method as the guest command's -syscalls flag does.
func (m SyscallMethod) String() string {
	switch m {
	case SyscallTracefs:
		return "tracefs"
	case SyscallKallsyms:
		return "kallsyms"
	case SyscallExecute:
		return "execute"
	}
	return "SyscallMethod(" + strconv.Itoa(int(m)) + ")"
}

// actionEvidence is what the kernel said about the seccomp actions.
type actionEvidence struct {
	// List is the content of /proc/sys/kernel/seccomp/actions_avail, valid
	// when Listed is set.
	List   string
	Listed bool

	// Query is the answer of seccomp(SECCOMP_GET_ACTION_AVAIL) for every
	// action by value, when the file was not there. It is nil when the call
	// was not made.
	Query map[uint32]syscall.Errno
}

// legacyActions are the actions of Linux 3.5, which a kernel without
// actions_avail has.
var legacyActions = map[string]bool{"kill_thread": true, "trap": true, "errno": true, "trace": true, "allow": true}

// classifyAction decides whether the kernel has an action: from the list of
// the kernel when it has one, else from the query, else (a kernel that
// predates the query too) from the original set.
func classifyAction(e since.Enum, ev actionEvidence) (kernel.State, syscall.Errno, string) {
	if ev.Listed {
		for _, name := range strings.Fields(ev.List) {
			if name == e.Name {
				return kernel.Present, 0, "listed in actions_avail"
			}
		}
		return kernel.Absent, 0, "not listed in actions_avail"
	}
	errno, ok := ev.Query[uint32(e.ID)]
	switch {
	case !ok:
		return kernel.Unknown, 0, "actions_avail is not readable and the action query was not made"
	case errno == 0:
		return kernel.Present, 0, "SECCOMP_GET_ACTION_AVAIL succeeds"
	case errno == syscall.EOPNOTSUPP:
		return kernel.Absent, errno, "SECCOMP_GET_ACTION_AVAIL says it is not supported"
	case errno == syscall.EINVAL:
		// The operation itself is unknown: the kernel predates Linux 4.14
		// and has the original actions.
		if legacyActions[e.Name] {
			return kernel.Present, errno, "the kernel predates SECCOMP_GET_ACTION_AVAIL and has the original actions"
		}
		return kernel.Absent, errno, "the kernel predates SECCOMP_GET_ACTION_AVAIL and has only the original actions"
	}
	return kernel.Unknown, errno, "SECCOMP_GET_ACTION_AVAIL answered " + errno.Error()
}

// The state of a flag attempt, as the child saw it.
type flagObs struct {
	// Loaded reports that the filter was installed.
	Loaded bool

	// Errno is the errno of a failed attempt.
	Errno syscall.Errno

	// Failed is set when the harness failed (the child did not report).
	Failed string
}

// classifyFlag decides a flag from its attempt, the control (the same filter
// without flags) and the state of the flag it depends on, if any: two flags
// are refused (EINVAL) without the flag they modify, tsync_esrch without tsync
// and wait_killable_recv without new_listener, so they are tried together
// and are absent where the flag they need is.
func classifyFlag(obs, control flagObs, dep kernel.State) (kernel.State, string) {
	switch {
	case obs.Failed != "":
		return kernel.Unknown, obs.Failed
	case obs.Loaded:
		return kernel.Present, "a filter with the flag is installed"
	case !control.Loaded:
		return kernel.Unknown, "the control filter without flags was refused (" + control.Errno.Error() + ")"
	case obs.Errno != syscall.EINVAL:
		return kernel.Unknown, "the kernel answered " + obs.Errno.Error()
	case dep == kernel.Absent:
		return kernel.Absent, "EINVAL, and the flag it needs is absent"
	case dep == kernel.Unknown:
		return kernel.Unknown, "EINVAL, which the flag it needs may have caused"
	}
	return kernel.Absent, "EINVAL, while the control filter loads"
}

// notifyEvidence is what the notification probes saw.
type notifyEvidence struct {
	// SizesErrno is the answer of SECCOMP_GET_NOTIF_SIZES.
	SizesErrno syscall.Errno

	// Child is set when the child that holds a listener ran. Send, SendControl
	// and AddFD are the errnos of the ioctls with an id that no notification
	// has: of a response with the CONTINUE flag, of a response without
	// flags, and of ADDFD.
	Child       bool
	Send        syscall.Errno
	SendControl syscall.Errno
	AddFD       syscall.Errno

	// Failed says why the child could not run.
	Failed string
}

// classifyNotify decides a user notification feature.
func classifyNotify(n kernel.SeccompNotify, ev notifyEvidence) (kernel.State, syscall.Errno, string) {
	if n == kernel.NotifySizes {
		switch ev.SizesErrno {
		case 0:
			return kernel.Present, 0, "SECCOMP_GET_NOTIF_SIZES succeeds"
		case syscall.EINVAL:
			return kernel.Absent, ev.SizesErrno, "SECCOMP_GET_NOTIF_SIZES is an unknown operation"
		}
		return kernel.Unknown, ev.SizesErrno, "SECCOMP_GET_NOTIF_SIZES answered " + ev.SizesErrno.Error()
	}
	if ev.SizesErrno == syscall.EINVAL {
		return kernel.Absent, 0, "the kernel has no listener to call it on (no user notification)"
	}
	if !ev.Child {
		return kernel.Unknown, 0, "no listener: " + ev.Failed
	}
	// ENOENT is the answer for an id no notification has: the ioctl got as
	// far as the lookup.
	switch n {
	case kernel.NotifyAddFD:
		switch ev.AddFD {
		case syscall.ENOENT:
			return kernel.Present, ev.AddFD, "NOTIF_ADDFD reaches the lookup of the id (ENOENT)"
		case syscall.ENOTTY, syscall.EINVAL:
			return kernel.Absent, ev.AddFD, "NOTIF_ADDFD is an unknown ioctl"
		}
		return kernel.Unknown, ev.AddFD, "NOTIF_ADDFD answered " + ev.AddFD.Error()
	case kernel.NotifyContinue:
		switch {
		case ev.SendControl != syscall.ENOENT:
			return kernel.Unknown, ev.SendControl, "NOTIF_SEND without flags answered " + ev.SendControl.Error() + ", not ENOENT"
		case ev.Send == syscall.ENOENT:
			return kernel.Present, ev.Send, "NOTIF_SEND with the CONTINUE flag reaches the lookup of the id (ENOENT)"
		case ev.Send == syscall.EINVAL:
			return kernel.Absent, ev.Send, "NOTIF_SEND refuses the CONTINUE flag (EINVAL) while it accepts none"
		}
		return kernel.Unknown, ev.Send, "NOTIF_SEND with the CONTINUE flag answered " + ev.Send.Error()
	}
	return kernel.Unknown, 0, "not probed"
}

// symKind is what /proc/kallsyms says about a symbol.
type symKind uint8

const (
	// symStrong is a symbol of a function that is there (type T or t).
	symStrong symKind = iota + 1

	// symWeak is a weak symbol (type W or w): for a system call entry, the
	// COND_SYSCALL stub that the kernel falls back to when the call is not
	// built.
	symWeak
)

// execOutcome is what a child saw when it called a system call.
type execOutcome struct {
	// Errno is the errno of the call, zero when it succeeded.
	Errno syscall.Errno

	// NoReturn is set when the call did not return in time, or took the
	// child with it.
	NoReturn bool

	// Skipped is set for the calls that are never executed.
	Skipped bool
}

// syscallEvidence is what the kernel said about its system calls, from one
// or more sources. A nil map means the source is not there.
type syscallEvidence struct {
	// Events are the names of the sys_enter_<name> events of tracefs, and
	// EventsPath is where they were read.
	Events     map[string]bool
	EventsPath string

	// Symbols are the entry point symbols of /proc/kallsyms by name, with the
	// architecture's prefix ("__x64_sys_read").
	Symbols map[string]symKind

	// Exec is the outcome of every call by name.
	Exec map[string]execOutcome
}

// kallsymsPrefixes are the prefixes the system call wrappers of an
// architecture have, newest first. Before Linux 4.17 and on the
// architectures without the wrappers a call is plain sys_<name>.
var kallsymsPrefixes = map[since.Arch][]string{
	since.ArchX86_64:  {"__x64_sys_", "sys_"},
	since.ArchX32:     {"__x32_sys_", "sys_"},
	since.ArchI386:    {"__ia32_sys_", "sys_"},
	since.ArchARM:     {"sys_"},
	since.ArchAARCH64: {"__arm64_sys_", "sys_"},
	since.ArchRISCV64: {"__riscv_sys_", "sys_"},
}

// kallsymsPath is the symbol table of the kernel.
const kallsymsPath = "/proc/kallsyms"

// parseKallsyms reads kallsyms lines ("address type name [module]") and keeps
// the entry points of the architecture. It reports an error when the table
// has no symbols at all.
func parseKallsyms(r io.Reader, arch since.Arch) (map[string]symKind, error) {
	prefixes := kallsymsPrefixes[arch]
	syms := map[string]symKind{}
	total := 0
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 {
			continue
		}
		total++
		name := f[2]
		if len(f) > 3 { // a module symbol
			continue
		}
		matched := false
		for _, p := range prefixes {
			if strings.HasPrefix(name, p) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		switch f[1] {
		case "T", "t":
			syms[name] = symStrong
		case "W", "w":
			if syms[name] == 0 {
				syms[name] = symWeak
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if total == 0 {
		return nil, fmt.Errorf("%s is empty", kallsymsPath)
	}
	if len(syms) == 0 {
		return nil, fmt.Errorf("%s has no system call symbols (kptr_restrict hides them from this process?)", kallsymsPath)
	}
	return syms, nil
}

// entryName returns the part of an entry point after sys_: the name of the
// SYSCALL_DEFINE, which is also the name of the tracefs event.
func entryName(arch since.Arch, c since.Syscall) string {
	name := strings.TrimPrefix(c.Entry, "sys_")
	if arch == since.ArchAARCH64 && name == "personality" {
		// arm64 puts its own function in the place of the one in the table.
		return "arm64_personality"
	}
	return name
}

// classifySyscall decides one system call by the method. The result is
// Unknown when the evidence of the method cannot decide.
func classifySyscall(method SyscallMethod, arch since.Arch, c since.Syscall, ev syscallEvidence) (kernel.State, string) {
	switch method {
	case SyscallKallsyms:
		return classifyKallsyms(arch, c, ev)
	case SyscallExecute:
		o, ok := ev.Exec[c.Name]
		switch {
		case !ok:
			return kernel.Unknown, "not executed"
		case o.Skipped:
			// A call that ignores its arguments is not executed. The
			// evidence of the other methods stands for it.
			if ev.Events != nil {
				st, why := classifyTracefs(arch, c, ev)
				return st, "not executed: " + why
			}
			st, why := classifyKallsyms(arch, c, ev)
			return st, "not executed: " + why
		case o.NoReturn:
			return kernel.Present, "the call did not return, so the kernel has it"
		case o.Errno == syscall.ENOSYS:
			return kernel.Absent, "executed: ENOSYS"
		}
		if o.Errno == 0 {
			return kernel.Present, "executed: succeeded"
		}
		return kernel.Present, "executed: " + o.Errno.Error()
	}
	return classifyTracefs(arch, c, ev)
}

// classifyTracefs decides a call from the events of tracefs: the kernel has an
// event for every call it implements, and none for COND_SYSCALL stubs.
func classifyTracefs(arch since.Arch, c since.Syscall, ev syscallEvidence) (kernel.State, string) {
	if ev.Events == nil {
		return kernel.Unknown, "tracefs has no events/syscalls"
	}
	names := []string{entryName(arch, c)}
	if names[0] == "" || c.Never {
		// The newest table has no entry point for it (sys_ni_syscall). An
		// older kernel may still have the call, under the name it was
		// defined with: the name of the call, without the underscore that
		// the table gives _sysctl.
		names = []string{c.Name, strings.TrimLeft(c.Name, "_")}
	}
	for _, name := range names {
		if ev.Events[name] {
			return kernel.Present, ev.EventsPath + "/sys_enter_" + name
		}
	}
	return kernel.Absent, "no " + ev.EventsPath + "/sys_enter_" + names[0]
}

// classifyKallsyms decides a call from kallsyms. A strong symbol of the entry
// point is the call; a weak one is the stub of a call that was not built; no
// symbol could be a call by another name, so it stays unknown.
func classifyKallsyms(arch since.Arch, c since.Syscall, ev syscallEvidence) (kernel.State, string) {
	if ev.Symbols == nil {
		return kernel.Unknown, "kallsyms has no symbols"
	}
	name := entryName(arch, c)
	if name == "" || c.Never {
		return kernel.Unknown, "the table maps the call to sys_ni_syscall: no entry point to look for"
	}
	for _, prefix := range kallsymsPrefixes[arch] {
		switch ev.Symbols[prefix+name] {
		case symStrong:
			return kernel.Present, "kallsyms has " + prefix + name
		case symWeak:
			return kernel.Absent, "kallsyms has only the weak stub " + prefix + name
		}
	}
	return kernel.Unknown, "kallsyms has no " + kallsymsPrefixes[arch][0] + name
}
