// Command bpf-loadcheck-probe measures the running kernel and writes what it
// finds as a feature set in JSON.
//
// It calls loadcheck.Probe and writes the set that Probe returns, in the JSON
// format of the features package, to standard output or a file. The probe
// loads small eBPF programs and maps into the kernel it runs on and closes
// them again. It is the guest program of the virtual machines that generate
// kernel profiles, and it is safe to run on any machine where you may load
// eBPF programs: nothing is attached or executed. It needs root, or
// CAP_BPF and CAP_PERFMON.
//
// Usage:
//
//	bpf-loadcheck-probe [-o set.json] [-report report.json] [-skip categories] [-syscalls method] [-timeout d] [-v]
//
// The flags are:
//
//   - -o file: write the set to file (default: standard output).
//   - -report file: also write the evidence of every probe, as JSON.
//   - -skip list: comma separated categories not to probe: programs,
//     attach, maps, mapflags, helpers, isa, btf, limits, seccomp, syscalls.
//   - -syscalls method: how to probe system calls: tracefs (default),
//     kallsyms or execute. The execute method runs only when the environment
//     variable LOADCHECK_DISPOSABLE_KERNEL is 1.
//   - -timeout duration: how long one probe may take (default 30s).
//   - -v: print the progress to standard error.
//
// On other operating systems the command prints a message and exits with
// status 2.
package main
