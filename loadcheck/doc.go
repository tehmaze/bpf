// Package loadcheck asks a real Linux kernel whether a program loads.
//
// The other packages of this module predict what the kernel does: bpf.Validate
// models bpf_check_classic, ebpf.WithKernel the instruction set and helper
// tables of each release, seccomp.ActionSince the seccomp actions. This
// package is the oracle that checks those predictions, and a way for users to
// try their own programs on the kernel they run.
//
//   - [LoadEBPF] loads an eBPF program with bpf(BPF_PROG_LOAD), creating the
//     maps it uses first, and returns the verifier's log, parsed with
//     [ParseLog] into the failing instruction and message.
//   - [LoadSocketFilter] attaches a classic program to a socket with
//     SO_ATTACH_FILTER.
//   - [LoadSeccomp] installs a classic program as a seccomp filter, in a child
//     process (see below).
//   - [Available] probes whether the process may do any of this, and says what
//     to change when it may not.
//
// # Requirements
//
// Linux only; on other systems every function fails with [ErrUnsupportedOS].
// The kernel must have bpf(2) (CONFIG_BPF_SYSCALL) for eBPF and
// CONFIG_SECCOMP_FILTER for seccomp. Loading eBPF programs of most types
// needs privilege: root, or CAP_BPF together with CAP_PERFMON (tracing) or
// CAP_NET_ADMIN (networking) on Linux 5.8 and later, CAP_SYS_ADMIN before.
// Unprivileged users can load socket filters only when
// kernel.unprivileged_bpf_disabled is 0. Before Linux 5.11 maps and programs
// count against RLIMIT_MEMLOCK; LoadEBPF raises the limit when it can.
// Classic socket filters and seccomp filters need no privilege.
// Container runtimes often block bpf(2) and seccomp(2) with their own seccomp
// profile; run with --privileged, or with the profile unconfined.
//
// # What it does
//
// Every call opens what it needs and closes it again: nothing stays loaded or
// attached. A program the kernel refuses is a normal [Result] with Loaded
// false, the errno and, for eBPF, the log; the error return is for failures of
// the harness (no privilege, ENOSYS, a map that cannot be created).
//
// [LoadSeccomp] cannot undo a filter, so it re-executes the current binary
// (/proc/self/exe) with an environment marker. An init function in this
// package notices the marker before main runs, installs the filter on a locked
// thread, reports through stdout and exits. The helper process therefore
// works for any program that imports the package, tests included, and
// needs nothing but the binary itself.
//
// # What it does not tell you
//
// A program that loads is not a program that does what you meant: the
// verifier proves safety, not correctness, and nothing here runs it. The
// verdict holds for the running kernel only, with its configuration, JIT
// setting, LSMs and privilege: a program that loads as root can be refused to
// another user, and tests of the kind "present since release X" only prove
// one side of the boundary on a single kernel. The kernel does not check
// the values a seccomp filter returns when it installs it, so a filter that
// returns an action the kernel does not know loads and is killed only when it
// runs; see [SeccompActions] for the kernel's own list of actions.
// [ParseLog] is best effort: the log format is not an ABI and has changed
// between releases.
//
// # The oracle tests
//
// The tests in this package (*_linux_test.go) skip with an explanation when
// [AvailableEBPF] or [AvailableSeccomp] fail, so go test ./... on any other
// machine just skips them. On a machine with privilege they check, on the
// running kernel:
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
//     seccomp filter flags, every OCI policy and libseccomp fixture of the
//     test data;
//   - the libpcap and Linux extension fixtures on a socket, and bpf.Validate
//     and bpf.ValidateSeccomp against the kernel over a generated corpus
//     and, without -short, every 16-bit opcode.
//
// Each check appends a [Record], one JSON object per line, to the file named
// by the LOADCHECK_RESULTS environment variable, so that a runner can
// combine the results of many kernels. Build the tests with
// go test -c ./loadcheck (GOOS=linux, any architecture) and run the binary as
// root inside the kernel under test. The tests read the module's testdata
// directories (testdata, seccomp/testdata and loadcheck/testdata): they look
// for them under the directory named by LOADCHECK_ROOT, by default the parent
// of the working directory, which is right for go test in the package
// directory. A disagreement between prediction and kernel fails
// the test and is marked "agree": false in the record. A check whose outcome
// does not reflect the feature (a rejection for another reason) is recorded
// as inconclusive.
package loadcheck
