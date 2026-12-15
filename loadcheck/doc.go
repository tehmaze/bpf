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
//   - [LoadSocketFilter] attaches a classic program to a socket with
//     SO_ATTACH_FILTER.
//   - [LoadSeccomp] installs a classic program as a seccomp filter, in a child
//     process (see "What it does").
//   - [Available] probes whether the process may do any of this, and says what
//     to change when it may not.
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
// or attached. A program the kernel refuses is a normal [Result] with Loaded
// false, the errno and, for eBPF, the log. The error return is for failures of
// the harness: no privilege, ENOSYS, a map that cannot be created.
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
//     and, without -short, every 16-bit opcode.
//
// Each check appends a [Record], one JSON object per line, to the file named
// by the LOADCHECK_RESULTS environment variable, so that a runner can combine
// the results of many kernels. A disagreement between prediction and kernel
// fails the test and is marked "agree": false in the record. A check whose
// outcome does not reflect the feature (a rejection for another reason) is
// recorded as inconclusive.
//
// To run the tests on another kernel, build them with go test -c ./loadcheck
// (GOOS=linux, any architecture) and run the binary as root inside the kernel
// under test. The tests read the module's testdata directories (cbpf/testdata,
// seccomp/testdata/libseccomp, seccomp/testdata/kernel and
// loadcheck/testdata). They look for them under the directory named by
// LOADCHECK_ROOT, by default the parent of the working directory, which is
// right for go test in the package directory.
package loadcheck
