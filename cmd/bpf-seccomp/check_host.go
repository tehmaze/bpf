package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/tehmaze/bpf/internal/since"
	"github.com/tehmaze/bpf/seccomp"
)

// host is the machine that check reads. It only reads files and, in
// probeFlag, makes a call that fails before it acts. Tests replace its
// fields.
type host struct {
	// os is the GOOS of the machine, and machine its hardware name as
	// uname(2) gives it.
	os      string
	machine string

	readFile     func(string) ([]byte, error)
	readDir      func(string) ([]string, error)
	evalSymlinks func(string) (string, error)

	// probeFlag calls seccomp(2) to set a filter with the flags and no
	// filter program, and returns the errno.
	probeFlag func(flags uintptr) syscall.Errno

	// calls are the system calls the tables know for an architecture.
	calls func(since.Arch) []since.Syscall
}

func thisHost() *host {
	return &host{
		os:       runtime.GOOS,
		machine:  machineName(),
		readFile: os.ReadFile,
		readDir: func(dir string) ([]string, error) {
			entries, err := os.ReadDir(dir)

			names := make([]string, len(entries))
			for i, e := range entries {
				names[i] = e.Name()
			}

			return names, err
		},
		evalSymlinks: filepath.EvalSymlinks,
		probeFlag:    probeSeccompFlag,
		calls:        since.Syscalls,
	}
}

// arch is the native architecture of the machine.
func (h *host) arch() (seccomp.Arch, bool) {
	switch m := h.machine; {
	case m == "x86_64" || m == "amd64":
		return seccomp.ArchX86_64, true
	case m == "386" || len(m) == 4 && m[0] == 'i' && strings.HasSuffix(m, "86"):
		return seccomp.ArchI386, true
	case m == "aarch64" || m == "arm64":
		return seccomp.ArchAARCH64, true
	case strings.HasPrefix(m, "arm"):
		return seccomp.ArchARM, true
	case m == "riscv64":
		return seccomp.ArchRISCV64, true
	}

	return 0, false
}

// runs are the architectures whose calls a Linux machine runs, nil when it is
// not one.
func (h *host) runs() []seccomp.Arch {
	a, ok := h.arch()
	if !ok || h.os != "linux" {
		return nil
	}

	switch a {
	case seccomp.ArchX86_64:
		return []seccomp.Arch{a, seccomp.ArchI386, seccomp.ArchX32}
	case seccomp.ArchAARCH64:
		return []seccomp.Arch{a, seccomp.ArchARM}
	}

	return []seccomp.Arch{a}
}

func (h *host) release() string {
	data, err := h.readFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}

	return strings.TrimSpace(string(data))
}

// tracefsDirs are the places of the system call events of tracefs.
var tracefsDirs = []string{"/sys/kernel/tracing/events/syscalls", "/sys/kernel/debug/tracing/events/syscalls"}

const kallsymsPath = "/proc/kallsyms"

var sinceArches = map[seccomp.Arch]since.Arch{
	seccomp.ArchX86_64:  since.ArchX86_64,
	seccomp.ArchI386:    since.ArchI386,
	seccomp.ArchAARCH64: since.ArchAARCH64,
	seccomp.ArchARM:     since.ArchARM,
	seccomp.ArchRISCV64: since.ArchRISCV64,
}

// wrapperPrefix is the prefix of the system call wrappers in kallsyms. An
// architecture without one has no entry: its plain sys_ symbols include
// functions that are not system calls.
var wrapperPrefix = map[seccomp.Arch]string{
	seccomp.ArchX86_64:  "__x64_sys_",
	seccomp.ArchI386:    "__ia32_sys_",
	seccomp.ArchAARCH64: "__arm64_sys_",
	seccomp.ArchRISCV64: "__riscv_sys_",
}

// parseEvents returns the calls of the sys_enter_<name> events among the
// names of a tracefs events/syscalls directory.
func parseEvents(names []string) []string {
	var calls []string

	for _, n := range names {
		if call, ok := strings.CutPrefix(n, "sys_enter_"); ok {
			calls = append(calls, call)
		}
	}

	return calls
}

// parseKallsyms returns the calls of the wrappers with prefix in the lines of
// /proc/kallsyms ("address type name [module]"). Weak symbols are the stubs
// of calls that are not built, and are left out. total counts the symbols.
func parseKallsyms(data []byte, prefix string) (calls []string, total int) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)

	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 {
			continue
		}

		total++

		// A fourth field names a module; a dot, a part of a function.
		name, ok := strings.CutPrefix(f[2], prefix)
		if !ok || len(f) > 3 || (f[1] != "T" && f[1] != "t") || strings.ContainsRune(name, '.') {
			continue
		}

		calls = append(calls, name)
	}

	return calls, total
}

// unwired are calls that x86 kernels define and put in no system call table,
// so that they have a wrapper in kallsyms and cannot be made.
var unwired = []string{"gethostname", "stime"}

// compilerTables is the release of the system call tables that the compiler
// resolves names with, those of [seccomp.Arch.Syscall].
const compilerTables = "v6.12"

// knownCalls are the calls of a kernel by the names that tracefs and kallsyms
// know them by: what follows sys_ in the entry point, which is the name of the
// SYSCALL_DEFINE of the call. The tables of package since map those names to
// calls.
type knownCalls struct {
	// known are the calls that the compiler can name.
	known map[string]bool

	// newer maps the calls that only the tables of package since have to
	// their names: they are newer than the tables of the compiler.
	newer map[string]string
}

// knownCalls returns the calls of native. With otherABIs, the calls that only
// another ABI has count as known too: kallsyms has a wrapper for each of
// them, and they are not calls of the native ABI.
func (h *host) knownCalls(native seccomp.Arch, otherABIs bool) knownCalls {
	k := knownCalls{known: map[string]bool{}, newer: map[string]string{}}

	a := sinceArches[native]

	for _, c := range h.calls(a) {
		_, named := native.Syscall(c.Name)

		for _, n := range entryNames(a, c) {
			if named {
				k.known[n] = true
			} else {
				k.newer[n] = c.Name
			}
		}
	}

	for n := range k.known {
		delete(k.newer, n)
	}

	if !otherABIs {
		return k
	}

	for _, other := range []since.Arch{since.ArchX86_64, since.ArchX32, since.ArchI386, since.ArchARM, since.ArchAARCH64, since.ArchRISCV64} {
		for _, c := range h.calls(other) {
			for _, n := range entryNames(other, c) {
				if _, ok := k.newer[n]; !ok {
					k.known[n] = true
				}
			}
		}
	}

	if native == seccomp.ArchX86_64 || native == seccomp.ArchI386 {
		for _, n := range unwired {
			k.known[n] = true
		}
	}

	return k
}

// entryNames are the names of the entry points of the call c of a.
func entryNames(a since.Arch, c since.Syscall) []string {
	name, ok := strings.CutPrefix(c.Entry, "sys_")
	if !ok || c.Never {
		// No entry point in the newest table: an older kernel has the call
		// under its name, _sysctl without the underscore.
		return []string{c.Name, strings.TrimLeft(c.Name, "_")}
	}

	// arm64 puts its own function in the place of personality.
	if a == since.ArchAARCH64 && name == "personality" {
		return []string{name, "arm64_personality"}
	}

	return []string{name}
}

// kernelCalls returns the system calls the kernel implements on its native
// architecture, what is known of them, and where they were read.
func (h *host) kernelCalls(native seccomp.Arch) (calls []string, known knownCalls, source string, err error) {
	var errs []error

	for _, dir := range tracefsDirs {
		names, err := h.readDir(dir)
		if calls = parseEvents(names); len(calls) > 0 {
			// Only the native calls of the table have events.
			return calls, h.knownCalls(native, false), "tracefs", nil
		}

		if err == nil {
			err = errors.New("no sys_enter_ events")
		}

		errs = append(errs, fmt.Errorf("%s: %w", dir, withoutPath(err)))
	}

	prefix, ok := wrapperPrefix[native]
	if !ok {
		return nil, known, "", errors.Join(append(errs, fmt.Errorf("%s does not tell system calls apart on %s", kallsymsPath, native))...)
	}

	data, err := h.readFile(kallsymsPath)
	if err == nil {
		var total int

		if calls, total = parseKallsyms(data, prefix); len(calls) > 0 {
			// Any SYSCALL_DEFINE has a wrapper, also those of the calls
			// that only another ABI has, and of those no table has.
			return calls, h.knownCalls(native, true), "kallsyms", nil
		}

		err = fmt.Errorf("no %s symbols among %d", prefix, total)
	}

	return nil, known, "", errors.Join(append(errs, fmt.Errorf("%s: %w", kallsymsPath, withoutPath(err)))...)
}

// withoutPath drops the operation and path of a file error.
func withoutPath(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}

	return err
}

// unknownCalls returns the calls that the compiler cannot name, sorted, and
// those of them that are newer than its tables. The symbols of calls that are
// not built, and the calls of the compatibility ABI, are not calls of the
// native ABI.
func unknownCalls(calls []string, k knownCalls) (unknown, newer []string) {
	for _, c := range calls {
		if name, ok := k.newer[c]; ok {
			unknown, newer = append(unknown, name), append(newer, name)
		} else if !k.known[c] && !strings.HasPrefix(c, "ni_") && !strings.HasPrefix(c, "ia32_") {
			unknown = append(unknown, c)
		}
	}

	slices.Sort(unknown)
	slices.Sort(newer)

	return slices.Compact(unknown), slices.Compact(newer)
}

func (h *host) checkSyscalls(r *report, in *checkInput) {
	if h.os != "linux" {
		r.add(kindUnavailable, sevInfo, "the system calls of the kernel are read on Linux only")

		return
	}

	native, ok := h.arch()
	if !ok {
		r.add(kindUnavailable, sevInfo, "there are no system call tables for %s", h.machine)

		return
	}

	calls, known, source, err := h.kernelCalls(native)
	if err != nil {
		r.add(kindSyscallsUnreadable, sevWarning, "the system calls of the kernel cannot be read: %s",
			strings.ReplaceAll(err.Error(), "\n", "; "))

		return
	}

	r.checked = true
	r.Host.Syscalls = source

	unknown, newer := unknownCalls(calls, known)
	if len(unknown) == 0 {
		return
	}

	severity, effect := sevInfo, "a policy can only give them its default action"

	if in.given() {
		effect = "the policy gives them its default action"

		if slices.ContainsFunc(in.views, func(v view) bool { return defaultAllows(v.policy) }) {
			severity, effect = sevError, "the policy allows by default, so they pass unfiltered"
		}
	}

	what := "that the tables of the compiler (Linux " + compilerTables + ") do not have"
	list := strings.Join(unknown, ", ")

	switch {
	case len(newer) == len(unknown):
		what = "newer than the tables of the compiler (Linux " + compilerTables + ")"
	case len(newer) > 0:
		list += " (newer than those tables: " + strings.Join(newer, ", ") + ")"
	}

	r.add(kindUnknownSyscall, severity, "the kernel has %d system %s %s (%s): %s; %s",
		len(unknown), plural(len(unknown), "call"), what, source, list, effect).Syscalls = unknown
}

// actionNames are the names of actions_avail.
var actionNames = map[seccomp.Action]string{
	seccomp.ActKillProcess: "kill_process",
	seccomp.ActKillThread:  "kill_thread",
	seccomp.ActTrap:        "trap",
	seccomp.ActErrno(0):    "errno",
	seccomp.ActNotify:      "user_notif",
	seccomp.ActTrace(0):    "trace",
	seccomp.ActLog:         "log",
	seccomp.ActAllow:       "allow",
}

const actionsAvailPath = "/proc/sys/kernel/seccomp/actions_avail"

// maxErrno is MAX_ERRNO of the kernel. SECCOMP_RET_ERRNO data above it is
// returned as maxErrno: kernel/seccomp.c, __seccomp_filter, since Linux 4.0
// (commit 580c57f10768, first tag v4.0-rc1).
const maxErrno = 4095

// filterFlag is a SECCOMP_FILTER_FLAG_* that a runtime can pass to the
// kernel.
type filterFlag struct {
	value uintptr

	// with is a flag the kernel requires next to it.
	with uintptr
}

const flagNewListener = 1 << 3

var filterFlags = map[string]filterFlag{
	"SECCOMP_FILTER_FLAG_TSYNC":              {value: 1 << 0},
	"SECCOMP_FILTER_FLAG_LOG":                {value: 1 << 1},
	"SECCOMP_FILTER_FLAG_SPEC_ALLOW":         {value: 1 << 2},
	"SECCOMP_FILTER_FLAG_NEW_LISTENER":       {value: flagNewListener},
	"SECCOMP_FILTER_FLAG_TSYNC_ESRCH":        {value: 1 << 4},
	"SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV": {value: 1 << 5, with: flagNewListener},
}

// checkFeatures reports the actions and filter flags of the policy that the
// kernel lacks, and errno values it does not return.
func (h *host) checkFeatures(r *report, in *checkInput) {
	if !in.given() {
		return
	}

	var (
		used  []string
		large []int
	)

	for _, v := range in.views {
		acts := []seccomp.Action{v.policy.DefaultAction, v.policy.BadArchAction}
		for _, rule := range v.policy.Rules {
			acts = append(acts, rule.Action)
		}

		for _, a := range acts {
			// The zero BadArchAction is kill_thread, as ActKillThread.
			if n := actionNames[a.Kind()]; n != "" && !slices.Contains(used, n) {
				used = append(used, n)
			}

			if data := int(uint32(a) & 0xffff); a.Kind() == seccomp.ActErrno(0) && data > maxErrno && !slices.Contains(large, data) {
				large = append(large, data)
			}
		}
	}

	slices.Sort(used)
	slices.Sort(large)

	for _, e := range large {
		r.add(kindErrno, sevWarning, "errno %d is above %d: the kernel returns %d instead", e, maxErrno, maxErrno)
	}

	if h.os != "linux" {
		r.add(kindUnavailable, sevInfo, "the actions and filter flags of the kernel are checked on Linux only")

		return
	}

	if data, err := h.readFile(actionsAvailPath); err != nil {
		r.add(kindUnavailable, sevInfo, "actions are not checked: %s: %v", actionsAvailPath, withoutPath(err))
	} else {
		r.checked = true
		avail := strings.Fields(string(data))

		for _, a := range used {
			if !slices.Contains(avail, a) {
				r.add(kindAction, sevError, "the kernel does not have the action %s, which the policy uses", a)
			}
		}
	}

	for _, name := range in.flags {
		f, ok := filterFlags[name]
		if !ok {
			r.add(kindFlag, sevError, "%s is not a filter flag", name)

			continue
		}

		// The kernel checks the flags before it reads the filter: without a
		// filter it answers EFAULT for flags it knows and EINVAL for others
		// (kernel/seccomp.c of Linux v6.12, seccomp_set_mode_filter and
		// seccomp_prepare_user_filter).
		switch errno := h.probeFlag(f.value | f.with); errno {
		case syscall.EFAULT:
			r.checked = true
		case syscall.EINVAL, syscall.ENOSYS:
			r.checked = true
			r.add(kindFlag, sevError, "the kernel does not accept %s, which the policy asks for", name)
		default:
			r.add(kindUnavailable, sevInfo, "%s is not checked: seccomp(2) answered %q", name, errno.Error())
		}
	}
}

// parseStatus returns the Seccomp and Seccomp_filters fields of
// /proc/PID/status, -1 for one that is not there.
func parseStatus(data []byte) (mode, filters int) {
	mode, filters = -1, -1

	for line := range strings.Lines(string(data)) {
		key, value, _ := strings.Cut(line, ":")

		n, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			continue
		}

		switch key {
		case "Seccomp":
			mode = n
		case "Seccomp_filters":
			filters = n
		}
	}

	return mode, filters
}

func (h *host) checkPID(r *report, pid int) error {
	if h.os != "linux" {
		r.add(kindUnavailable, sevInfo, "-pid is read from /proc on Linux only")

		return nil
	}

	data, err := h.readFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return err
	}

	r.checked = true

	switch mode, filters := parseStatus(data); {
	case mode < 0:
		r.add(kindInForce, sevWarning, "process %d: the kernel does not report the seccomp mode", pid)
	case mode == 0:
		r.add(kindInForce, sevError, "process %d: no filter in force", pid)
	case mode == 1:
		r.add(kindInForce, sevWarning, "process %d is in strict mode: no filter in force", pid)
	case filters < 0:
		r.add(kindInForce, sevInfo, "process %d runs under a filter; the kernel does not report how many", pid)
	case filters == 0:
		r.add(kindInForce, sevError, "process %d: no filter in force", pid)
	default:
		r.add(kindInForce, sevInfo, "process %d runs under %d %s", pid, filters, plural(filters, "filter"))
	}

	return nil
}
