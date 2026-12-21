// Package loadcheck asks a real Linux kernel whether a program loads.
//
// The other packages of this module predict what the kernel does:
// cbpf.Validate models bpf_check_classic, ebpf.WithKernel the instruction set
// and helper tables of each release, and seccomp.ActionSince the seccomp
// actions. This package checks those predictions against a kernel. Users can
// also run their own programs through it on the kernel they run.
//
//   - [LoadEBPF] loads an eBPF program with bpf(BPF_PROG_LOAD), creating the
//     maps it uses first. It returns the verifier's log, which [ParseLog]
//     turns into the failing instruction and message.
//   - [LoadProgram] does the same and keeps the program open, so that
//     [Program.TestRun] can run it with BPF_PROG_TEST_RUN and
//     [Program.UpdateMap] can seed its maps.
//   - [LoadSocketFilter] attaches a classic program to a socket with
//     SO_ATTACH_FILTER.
//   - [LoadSeccomp] installs a classic program as a seccomp filter, in a child
//     process (see "What it does").
//   - [Probe] measures the kernel itself: which program, map and attach types,
//     map flags, helpers (also per program type), instruction set features,
//     BTF kinds and program size limit it has, which seccomp actions, filter
//     flags and user notification features it has, and which system calls it
//     implements. It returns a [features.Set] and the evidence behind it.
//   - [Available] probes whether the process may do any of this, and says what
//     to change when it may not.
//
// # Probing a kernel
//
// [Probe] loads small programs and creates small maps, about 6,000 loads on a
// recent kernel and a few seconds of work, and closes them again: nothing is
// attached and nothing runs. Each probe says what the kernel answered, and a
// rejection counts as absence only where a control, the same attempt with
// the feature taken out, is accepted. A program type is present when its
// minimal program loads or when the verifier ran on it, which only a known
// type with a valid attach type reaches. A helper is present when the
// verifier gets to the call, absent on "invalid func", and for a program type
// absent when the type has no prototype for it. What a probe cannot decide
// stays [features.Unknown], with the reason in [ProbeReport] and in the notes
// of the set. A probe that does not come back within [ProbeOptions.Timeout] is
// given up; three in a row end the run.
//
// The seccomp probes never install a filter in the probing process: each
// flag is tried with an allow filter in a child process that exits at once,
// and the notification ioctls are asked of a listener in another. The
// actions come from /proc/sys/kernel/seccomp/actions_avail. System calls are
// found by the method in [ProbeOptions.Syscalls]. [SyscallTracefs], the
// default, takes a call as present when tracefs has its sys_enter event,
// which the kernel creates only for calls it implements, using the entry
// point names of the system call tables. [SyscallKallsyms] looks for the
// entry point in /proc/kallsyms: a function symbol confirms the call, and
// the weak stub of a call that was not built shows it absent, but a call
// without a symbol stays unknown. [SyscallExecute] calls each system call
// with the address of an unmapped page for every argument in a child process
// and takes ENOSYS as absent; it skips the calls that would exit, fork or
// block, and falls back on tracefs for them. It can hang or crash a kernel,
// and so refuses to run, with [ErrNotDisposableKernel], unless the
// environment variable LOADCHECK_DISPOSABLE_KERNEL is 1. Only the system
// calls of the architecture the kernel runs are probed.
//
// On a mainline kernel the probed set equals [features.Mainline] of its
// series, except for the differences that features/testdata/mainline_exceptions.txt
// explains: stable backports, and attach types that only a link can tell.
// The tests check this on every pinned kernel. The command
// cmd/bpf-loadcheck-probe runs Probe and writes the set as JSON, which is how
// the guest of a virtual machine measures its kernel.
//
// # Requirements
//
// The package works on Linux only. On other systems every function fails with
// [ErrUnsupportedOS].
//
// The kernel must have bpf(2) (CONFIG_BPF_SYSCALL) for eBPF and
// CONFIG_SECCOMP_FILTER for seccomp. Loading eBPF programs of most types needs
// privilege: root, or CAP_BPF together with CAP_PERFMON (tracing) or
// CAP_NET_ADMIN (networking) on Linux 5.8 and later, and CAP_SYS_ADMIN before
// that. Unprivileged users can load socket filters only when
// kernel.unprivileged_bpf_disabled is 0. Before Linux 5.11 maps and programs
// count against RLIMIT_MEMLOCK, and [LoadEBPF] raises the limit when it can.
// Classic socket filters and seccomp filters need no privilege.
//
// Container runtimes often block bpf(2) and seccomp(2) with their own seccomp
// profile. Run the container with --privileged, or with the profile
// unconfined.
//
// # What it does
//
// Every call opens what it needs and closes it again, so nothing stays loaded
// or attached; [LoadProgram] is the exception, which hands the program to the
// caller to close. A program the kernel refuses is a normal [Result] with Loaded
// false, the errno and, for eBPF, the log. The error return is for failures of
// the harness: no privilege, ENOSYS, a map that cannot be created (a [MapError]).
//
// [LoadSeccomp] cannot undo a filter, so it re-executes the current binary
// (/proc/self/exe) with an environment marker. An init function in this
// package notices the marker before main runs, installs the filter on a locked
// thread, reports through stdout and exits. The helper process works for any
// program that imports the package, tests included, and needs nothing but the
// binary itself.
//
// # Limits of the verdict
//
// A program that loads may still do something other than what you meant. The
// verifier proves safety, not correctness, and nothing here runs the program.
//
// The verdict holds for the running kernel only, with its configuration, JIT
// setting, LSMs and privilege. A program that loads as root can be refused to
// another user. Tests of the kind "present since release X" prove only one
// side of the boundary on a single kernel.
//
// The kernel does not check the values a seccomp filter returns when it
// installs the filter. A filter that returns an action the kernel does not
// know loads, and is killed only when it runs. [SeccompActions] returns the
// kernel's own list of actions.
//
// [ParseLog] is best effort: the log format is not an ABI and has changed
// between releases.
//
// # Oracle tests
//
// The tests in this package (*_linux_test.go) skip with an explanation when
// [AvailableEBPF] or [AvailableSeccomp] fail, so go test ./... on any other
// machine skips them. On a machine with privilege they check, on the running
// kernel:
//
//   - basic accept and reject behaviour, with the failing instruction found
//     in the log;
//   - every instruction set feature of the ebpf package's table (a program
//     using it and a control program without it; the rejection of the first
//     only counts when the second loads) and every helper of
//     ebpf.HelperSince (called from each program type until the verifier
//     recognises the ID: "invalid func" means the kernel has never heard of
//     it), each against the release the library predicts;
//   - seccomp.ActionSince against /proc/sys/kernel/seccomp/actions_avail, the
//     seccomp filter flags, and every OCI policy and libseccomp fixture of
//     the test data;
//   - the libpcap and Linux extension fixtures on a socket, and cbpf.Validate
//     and seccomp.ValidateFilter against the kernel over a generated corpus
//     and, without -short, every 16-bit opcode;
//   - that the since tables of the module know every helper, program type,
//     map type and attach type in the uapi enums of the kernel's own BTF
//     (/sys/kernel/btf/vmlinux), no later than the running release. A
//     failure means the kernels have moved past the tables: append the new
//     releases to internal/since/testdata/tags.txt and run gen.sh.
//
// Each check appends a [Record], one JSON object per line, to the file named
// by the LOADCHECK_RESULTS environment variable, so that a runner can combine
// the results of many kernels. A disagreement between prediction and kernel
// fails the test and is marked "agree": false in the record. A check whose
// outcome does not reflect the feature (a rejection for another reason) is
// recorded as inconclusive.
//
// To run the tests on another kernel, build them with go test -c ./loadcheck
// in internal/harness (GOOS=linux, any architecture) and run the binary as
// root inside the kernel under test. The tests read testdata directories of
// the repository (cbpf/testdata, seccomp/testdata/libseccomp,
// seccomp/testdata/kernel and internal/harness/loadcheck/testdata) and
// seccomp/testdata/docker-default.json. They look for them under the directory
// named by LOADCHECK_ROOT, by default the repository root three levels up from
// the working directory, which is right for go test in the package directory.
//
// # Selftest corpus
//
// TestSelftestCorpus runs the programs of the kernel's verifier selftests
// (internal/harness/selftests, compiled objects in build/selftests, or the directory
// named by BPF_SELFTESTS_DIR; without either the test skips) through
// [LoadProgram] the way the kernel's test_loader does in privileged mode:
// with the program type, attach type and flags of the section and tags, the
// log level of __log_level, and the maps of the object. It records, per
// program, a [Record] of suite [SuiteSelftests] with the kernel's verdict
// against the annotation (__success, __failure), whether the verifier log
// matches the __msg patterns, whether ebpf.Validate agrees with the kernel, and,
// for programs with a __retval, the return value of BPF_PROG_TEST_RUN (64
// zero bytes in, one repetition, a struct __sk_buff context for
// __linear_size) against the annotation and this module's interpreter. A
// disagreement is data and does not fail the test; only a failure of the
// harness does.
//
// The programs are loaded with the BTF of their object and the func_info and
// line_info of the function, which the verifier needs for some checks (LD_ABS
// in a subprogram, argument tags). As libbpf does, the harness fills in the
// sizes and offsets of the data sections that the compiler leaves at zero,
// and it treats the BTF as optional: a kernel that refuses it judges the
// program without, and [Result.BTF] says so.
//
// The corpus finds kernel bugs: some programs crash some releases (an oops in
// the verifier). The test therefore runs only where the environment variable
// LOADCHECK_DISPOSABLE_KERNEL is 1, which bpf-loadcheck run sets in its
// virtual machines, and skips everywhere else, the host runs included.
// BPF_SELFTESTS_RUN, a regular expression, limits the run to the cases whose
// "file:function" name matches.
//
// A rejection says nothing about the verifier when the release lacks the
// program type, attach type, flag or map type, when a map cannot be created,
// or when the program needs what the harness does not provide (an attach
// target in the kernel's BTF, the BTF of a map value). Those records are
// inconclusive and carry a Reason such as [ReasonProgType]. Programs that the
// corpus loader skips (CO-RE, kfuncs, global data) get an inconclusive record
// whose Reason starts with [ReasonSkipPrefix].
package loadcheck
