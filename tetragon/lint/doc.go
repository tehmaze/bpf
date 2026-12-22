// Package lint checks a parsed TracingPolicy against a recorded kernel.
//
// [Lint] compares the policy with a [symbols.Profile] and a [kernel.Set]: the
// kprobe symbols and tracepoints the hooks name must exist and stay off the
// kprobe blacklist, and the program types, attach types and helpers the actions
// need must be present.
//
// What an Override needs depends on the hook. On a system call it takes
// bpf_override_return: a kernel built with CONFIG_BPF_KPROBE_OVERRIDE, and the
// function on the error-injection list. On a security_ function it takes an
// fmod_ret program and neither of those, and Tetragon has to attach the kprobes
// one by one: with --disable-kprobe-multi, the policy option of that name, or on
// arm64 or a kernel without kprobe-multi. An LSM hook returns the error itself,
// and a uprobe writes the registers of the process. Their names, and the number
// of arguments that a Set on a uprobe can write, depend on the architecture of the
// profile.
//
// An LSM hook needs a kernel with BPF LSM programs, the bpf_lsm_ function of its
// name in the profile, and an active BPF LSM: "bpf" in the kernel's list of
// security modules. Without that Tetragon refuses the policy. The feature set
// has the list of a kernel that starts without an lsm= parameter; a machine
// that sets one can differ. A uprobe needs kprobe programs and, when the kernel
// configuration is known, CONFIG_UPROBE_EVENTS.
//
// A USDT probe attaches like a uprobe. A Set on one needs bpf_probe_write_user and
// a string argument the function bpf_copy_from_user_str (Linux 6.12). Whether the
// probe exists depends on its binary: with [LintOptions.Binaries] Lint reads the
// probes from the ELF notes of the binary and reports a probe that is not there,
// an argument the probe does not have or that Tetragon reads as 0, and a Set on
// an argument that is not 4 bytes in memory. Without the binary it gives a
// warning with Unknown set.
//
// SubString and SubStringIgnCase call the kernel functions bpf_strnstr (Linux
// 6.17) and bpf_strncasestr (Linux 6.19). Tetragon loads the policy without them
// and the filter never matches, so Lint reports the operator as an error when the
// profile does not list the function and its release is older.
//
// Tetragon refuses two kprobes on one function when it attaches the kprobes with
// kprobe-multi, also when one of them is in a list or is a return probe. Lint
// reports that as an error, with the same ways out as for an Override on a
// security_ function.
//
// # Tracepoint argument indexes
//
// The index of a tracepoint argument is the position of a field in the record,
// counting the common fields at its start. Mainline has four, so the first field
// of the tracepoint itself is index 4. RHEL 9.3 and later 9.x kernels, and
// others built from the same source, have a fifth, common_preempt_lazy_count, and
// there that field is index 5. An index of 4 then reads the wrong value: the
// policy can load and never match, or match every event.
//
// Lint reports index 4 as an error on such a kernel, and a higher index as a
// warning, because the policy may have been written for it. The system call number
// of the raw_syscalls events is recognized by its type, syscall64, and any index
// but the right one is an error on either kind of kernel. A policy with such an
// argument cannot serve both kinds of kernel: a fleet that has RHEL 9 next to
// RHEL 10 or a mainline kernel needs two policies.
//
// The findings give the common fields they assume with their indexes. The file
// /sys/kernel/tracing/events/SUBSYSTEM/EVENT/format lists the fields of a running
// kernel in the same order.
//
// # Architectures
//
// A feature can exist on one architecture and be missing on another. The set of
// [kernel.Mainline] describes x86_64. When the profile is of another architecture
// than the feature set, Lint says so in a warning with Unknown set, and it does
// not take an fmod_ret or an LSM program from the set for an arm64 kernel older
// than 6.12. Use the feature set of the same kernel where there is one.
//
// arm64 has no system call for some functions that its kernel does have, such as
// sys_open and sys_unlink. A kprobe on one of them loads and sees no 64-bit
// program. Lint gives a warning with Unknown set and names the function of the
// call that arm64 programs use, sys_openat or sys_unlinkat here, unless the
// policy has a kprobe on that function too.
//
// # Findings
//
// Each [Finding] is an error, meaning the policy cannot work on the kernel, or a
// warning, meaning something the lint could not settle.
//
// A profile lists the functions and tracepoints that are built into the kernel
// and those of the modules that were loaded when it was recorded
// ([symbols.Profile.Modules]). A name that is not listed can be in another
// module, so Lint cannot tell whether the kernel has it and gives a warning with
// Unknown set. A name that is one typing error away from a listed one gets that
// name as a suggestion. A system call or an LSM hook that is missing is an error,
// because no module can add one.
//
// The command bpf-tracing lint reads a policy and a kernel profile and prints
// the findings.
package lint
