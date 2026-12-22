package lint

import (
	"fmt"
	"slices"
	"strings"

	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/tetragon"
)

// abiPrefix gives the prefix of the function of a system call by the ABI that
// a list entry such as "i386/sys_dup" names. arm64 has no functions of its own
// for the calls of 32-bit programs.
var abiPrefix = map[string]string{"x64": "__x64_", "i386": "__ia32_", "arm64": "__arm64_", "arm32": "__arm64_"}

// symbol returns the kernel symbol that Tetragon attaches the hook to for the
// function name.
func (l *linter) symbol(h *tetragon.Hook, name string) string {
	abi, call, found := strings.Cut(name, "/")
	if !found {
		abi, call = "", name
	}

	if !h.Syscall || strings.HasPrefix(call, "__") {
		return call
	}

	if abi == "" && l.kern != nil {
		switch l.kern.Arch {
		case "x86_64":
			abi = "x64"
		case "arm64":
			abi = "arm64"
		}
	}

	return abiPrefix[abi] + call
}

// duplicates reports the functions that more than one kprobe of the policy
// attaches to. Tetragon refuses those when it uses kprobe-multi.
func (l *linter) duplicates() {
	multi := l.kprobeMulti()
	if multi == kernel.Absent {
		return
	}

	first := map[string]int{}
	reported := map[string]bool{}

	for i, h := range l.pol.Spec.KProbes {
		if h == nil {
			continue
		}

		for _, name := range h.Calls {
			if h.IgnoreCallNotFound && len(l.resolve(h, name)) == 0 {
				continue // Tetragon leaves it out.
			}

			sym := l.symbol(h, name)

			j, dup := first[sym]
			if !dup {
				first[sym] = i

				continue
			}

			if reported[sym] {
				continue
			}

			reported[sym] = true

			who := fmt.Sprintf("spec.kprobes[%d] and spec.kprobes[%d] both name", j, i)
			if i == j {
				who = fmt.Sprintf("spec.kprobes[%d] names twice", i)
			}

			const msg = "%s the function %s, which Tetragon refuses when it attaches kprobes with kprobe-multi; run it with --disable-kprobe-multi, or set the policy option disable-kprobe-multi to true"

			if multi == kernel.Unknown {
				l.cannotTell(hookLabel(h), "cannot tell whether the kernel has kprobe-multi: "+msg, who, sym)
			} else {
				l.add(SeverityError, hookLabel(h), msg, who, sym)
			}
		}
	}
}

// kprobeMulti says whether Tetragon attaches the kprobes of the policy with
// kprobe-multi.
func (l *linter) kprobeMulti() kernel.State {
	if l.opts.NoKprobeMulti || l.optionNoKprobeMulti() {
		return kernel.Absent
	}

	st := l.feat.AttachType(progs.TypeKprobe, progs.AttachTraceKprobeMulti)

	if l.kern != nil && l.kern.Arch == "arm64" {
		// On arm64 Tetragon attaches the kprobes of a policy with an Override
		// or with enforcers one by one, whatever the kernel has.
		if slices.ContainsFunc(l.pol.Spec.KProbes, func(h *tetragon.Hook) bool { return h != nil && hasOverride(h) }) ||
			slices.Contains(l.pol.Spec.Unsupported, "enforcers") {
			return kernel.Absent
		}

		// arm64 has kprobe-multi for a shorter time than x86_64.
		if st == kernel.Present && l.otherArch() {
			return kernel.Unknown
		}
	}

	return st
}

// arm64Instead gives, for functions of system calls that arm64 programs do not
// make, the function of the call that they make for the same purpose.
var arm64Instead = map[string]string{
	"sys_access":       "sys_faccessat",
	"sys_chmod":        "sys_fchmodat",
	"sys_chown":        "sys_fchownat",
	"sys_creat":        "sys_openat",
	"sys_dup2":         "sys_dup3",
	"sys_epoll_create": "sys_epoll_create1",
	"sys_epoll_wait":   "sys_epoll_pwait",
	"sys_eventfd":      "sys_eventfd2",
	"sys_fadvise64":    "sys_fadvise64_64",
	"sys_fork":         "sys_clone",
	"sys_getdents":     "sys_getdents64",
	"sys_getpgrp":      "sys_getpgid",
	"sys_inotify_init": "sys_inotify_init1",
	"sys_lchown":       "sys_fchownat",
	"sys_link":         "sys_linkat",
	"sys_mkdir":        "sys_mkdirat",
	"sys_mknod":        "sys_mknodat",
	"sys_newlstat":     "sys_newfstatat",
	"sys_newstat":      "sys_newfstatat",
	"sys_open":         "sys_openat",
	"sys_personality":  "sys_arm64_personality",
	"sys_pipe":         "sys_pipe2",
	"sys_poll":         "sys_ppoll",
	"sys_readlink":     "sys_readlinkat",
	"sys_recv":         "sys_recvfrom",
	"sys_rename":       "sys_renameat",
	"sys_rmdir":        "sys_unlinkat",
	"sys_select":       "sys_pselect6",
	"sys_send":         "sys_sendto",
	"sys_sendfile":     "sys_sendfile64",
	"sys_signalfd":     "sys_signalfd4",
	"sys_symlink":      "sys_symlinkat",
	"sys_unlink":       "sys_unlinkat",
	"sys_vfork":        "sys_clone",
}

// arm64Calls reports whether a 64-bit program on the arm64 kernel has a system
// call that runs fn, such as sys_openat. The kernel lists a sys_enter tracepoint
// only for those. A kernel without these tracepoints does not tell, and then
// only the functions in arm64Instead count as not run.
func (l *linter) arm64Calls(fn string) bool {
	if slices.ContainsFunc(l.kern.Tracepoints, func(tp string) bool { return strings.HasPrefix(tp, "syscalls:sys_enter_") }) {
		return l.kern.HasTracepoint("syscalls", "sys_enter_"+strings.TrimPrefix(fn, "sys_"))
	}

	_, known := arm64Instead[fn]

	return !known
}

// unreached reports a function of a system call that an arm64 kernel has and
// that no arm64 program runs. The kernel keeps some of them for 32-bit
// programs, so the policy loads and stays silent. It is no finding when the
// policy hooks the call that arm64 programs make too.
func (l *linter) unreached(h *tetragon.Hook, label, name string) {
	if l.kern.Arch != "arm64" || strings.HasPrefix(name, "arm32/") {
		return
	}

	fn, ok := strings.CutPrefix(l.symbol(h, name), "__arm64_")
	if !ok || !strings.HasPrefix(fn, "sys_") || l.arm64Calls(fn) {
		return
	}

	const msg = "cannot tell whether the hook ever runs: 64-bit programs on arm64 have no system call that runs %s"

	instead := arm64Instead[fn]
	if instead == "" {
		l.cannotTell(label, msg, fn)

		return
	}

	for _, o := range l.pol.Spec.KProbes {
		if o != nil && slices.ContainsFunc(o.Calls, func(c string) bool { return l.symbol(o, c) == "__arm64_"+instead }) {
			return
		}
	}

	l.cannotTell(label, msg+"; they use %s", fn, instead)
}
