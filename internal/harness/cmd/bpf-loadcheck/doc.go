// Command bpf-loadcheck runs a test binary in pinned Linux kernels under qemu.
//
// It finds out what a real kernel thinks of the programs this library
// produces: it boots each pinned kernel in a throwaway qemu VM, runs the test
// binary inside it as root and collects the results. See the "Checking against
// real kernels" section of the README.
//
// Usage:
//
//	bpf-loadcheck run -kernel 6.1 -test-binary loadcheck.test -- -test.v
//	bpf-loadcheck run -all -test-binary loadcheck.test
//	bpf-loadcheck matrix -results build/loadcheck
//	bpf-loadcheck list
//	bpf-loadcheck refresh
//	bpf-loadcheck profile generate -userspace userspace.json rhel-9.4
//	bpf-loadcheck profile show rhel-9
//	bpf-loadcheck profile diff -markdown old/ new/
//
// Run "bpf-loadcheck <command> -h" for the flags of a command.
//
// # Commands
//
// The run command boots kernels and runs a test binary in each. The list
// command lists the pinned kernels (series, tag and digest). The matrix
// command aggregates the results of many kernels and flags disagreements. The
// refresh command re-resolves the pinned kernel digests and needs network
// access.
//
// The kernel images are ghcr.io/cilium/ci-kernels images, pinned by digest in
// internal/harness/vmrun/kernels.txt.
//
// # Run
//
// The test binary must be a static linux/amd64 binary, for instance one built
// with go test -c ./loadcheck. Arguments after "--" are passed to it. The run
// command takes these flags:
//
//   - -kernel series: kernel series to boot, such as 6.1 (repeatable or comma
//     separated).
//   - -all: boot every pinned kernel.
//   - -profile name: boot a distro kernel profile instead, such as rhel-9.4,
//     from the cache that bpf-distro fetch fills (repeatable or comma
//     separated; replaces -kernel and -all).
//   - -test-binary path: the test binary to run in the guest (required).
//   - -init-binary path: the guest init binary. The default is built from
//     cmd/bpf-loadcheck-init.
//   - -out dir: directory for results, console logs and summaries (default
//     build/loadcheck).
//   - -cache dir: kernel image cache directory (default bpf-loadcheck in the
//     user cache directory).
//   - -kernels file: kernels file (default: the one compiled in).
//   - -qemu path: qemu-system-x86_64 binary (default: from PATH).
//   - -mem size: guest memory (default 1G).
//   - -cpus n: guest CPUs (default 2).
//   - -accel mode: accelerator, one of auto, kvm or tcg (default auto).
//   - -timeout duration: limit per kernel, boot included (default 20m).
//   - -j n: kernels to run at once (default 1).
//   - -data dir: directory to copy into the guest, as a path relative to the
//     current directory (placed at /src/path) or as host:guest (repeatable).
//   - -env KEY=VALUE: environment variable for the test binary (repeatable).
//   - -workdir dir: working directory of the test binary in the guest
//     (default /).
//   - -dump-logs dir: directory to receive the verifier logs the tests record;
//     each kernel gets a subdirectory. It needs a loadcheck that honours
//     LOADCHECK_DUMP_LOGS.
//   - -v: stream the guest console.
//   - -q: print only the summary line of each kernel. Without -q or -v, run
//     prints its progress on standard output: the kernel it fetches, whether
//     it boots under KVM or TCG, and the start and end of each top-level test.
//
// The test binary runs with LOADCHECK_DISPOSABLE_KERNEL=1 in its environment,
// the promise that the kernel can be lost, which the selftest corpus of
// package loadcheck requires.
//
// # Matrix
//
// The matrix command reads the <series>.jsonl and <series>.json files that run
// wrote and prints a matrix of the checks across kernels. Its flags are:
//
//   - -results dir: directory with the result files (default build/loadcheck).
//   - -fail-disagreements: exit non-zero if a check disagrees with its
//     predicted since (default true).
//   - -fail-tests: exit non-zero if a test binary failed on any kernel
//     (default true).
//   - -all: list every check, not only those with a prediction or differing
//     results.
//   - -format text|markdown: the output format (default text). Markdown is
//     meant for a GitHub job summary ($GITHUB_STEP_SUMMARY).
//
// When the results hold records of the selftest corpus (see "Selftest
// corpus" in package loadcheck), the matrix ends with a table of them, one
// row per kernel and a total: the cases, how many the kernel loaded and
// rejected, how many could not be put to the verifier (a program type, map
// type or flag that the release lacks), and how often the kernel agrees with
// the annotations (verdict, verifier messages, return value) and with this
// module's verifier and interpreter. It lists the disagreements on the 7.3
// kernel, the release the corpus is built from, or on the newest one without
// it. Disagreements in the corpus are
// data: they never change the exit status.
//
// # Refresh
//
// The refresh command resolves the newest patch release of each series in the
// kernels file and rewrites it. Its flags are:
//
//   - -file path: kernels file to rewrite (default internal/harness/vmrun/kernels.txt).
//   - -add series: extra series to pin, such as 6.7 (repeatable or comma
//     separated).
//
// The list command takes -kernels file, with the same meaning as for run. With
// -profiles it lists the names of the kernels' feature profiles, among them
// those of the arm64 kernels.
//
// # Profile
//
// The profile command works on the feature profiles of distro kernels, the
// JSON files in kernel/profiles (see docs/profiles.md). Its commands are:
//
//   - generate [names]: boot the kernel of each profile (the default is every
//     profile of internal/harness/distro/kernels.txt), run bpf-loadcheck-probe in the
//     guest and write the profile: the measurement, the package, about forty
//     kernel config values and the userspace versions. The kernels must be in
//     the cache that "bpf-distro fetch" fills, and -userspace names the JSON
//     that "bpf-distro userspace" prints. With -mainline it probes the pinned
//     mainline kernels and writes mainline-<series>, and
//     mainline-<series>-arm64 for the series that "list -profiles" names. A
//     profile whose name ends in -arm64 is probed in an arm64 guest. The probe
//     runs only in the VM, which is marked disposable. Flags: -cache, -out (default
//     kernel/profiles), -cross-out (default kernel/testdata/crosscheck,
//     for builds such as rhel-9.4/rocky that only the tests use), -work (logs
//     and probe reports), -manifest, -kernels, -userspace, -mainline,
//     -init-binary, -probe-binary, -qemu, -mem, -cpus, -accel, -syscalls
//     (tracefs, kallsyms or execute), -timeout and -j.
//   - show [-json] [-dir dir] name: print a profile and how it differs from
//     the mainline release its kernel is based on.
//   - diff [-markdown] [-max n] a b: print what two profiles, JSON files or
//     directories of profiles answer differently, by name: "helper loop:
//     absent -> present (xdp, sched_cls)". With directories, a profile that is
//     new or gone is listed and unchanged ones are not. -markdown writes a
//     table and a section per profile for the body of a pull request, and -max
//     cuts the output at a line end.
//   - aliases [-dir dir] [-manifest file]: make the aliases of the profile
//     files follow the manifest (the newest RHEL minor release has "rhel-9").
//   - table [-backports file] [-write file]: print the profile table of
//     docs/profiles.md, or rewrite it between its markers.
//
// # Exit status
//
// The exit status is 0 on success, 1 when a test binary failed or the matrix
// shows disagreements or kernels without a conclusive result, and 2 for bad
// flags or an environment problem.
package main
