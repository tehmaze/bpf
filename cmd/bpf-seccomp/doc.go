// Command bpf-seccomp checks and compiles YAML seccomp policies.
//
// The policies are written in the language of package seccomp/policy.
//
// Usage:
//
//	bpf-seccomp validate [flags] FILE...
//	bpf-seccomp lint     [flags] FILE...
//	bpf-seccomp compile  -to oci|docker|bpf [flags] FILE
//	bpf-seccomp groups   [NAME]
//
// FILE is a policy file, or "-" for standard input. In place of a file,
// -builtin NAME selects a shipped baseline such as internet-facing-daemon.
//
// The flags -arch, -kernel and -fallback override the target of the policy:
// a comma-separated list of architectures, a kernel release such as 5.10, and
// Error or Downgrade for an action the kernel lacks.
//
// validate prints the errors of each file with file:line:column and a stable
// code, and exits 1 if there are any. lint prints the warnings and infos
// besides. compile writes OCI seccomp JSON, Docker profile JSON, or the raw
// classic BPF program (struct sock_filter records, little endian) to standard
// output or to -o. groups lists the built-in groups, or the system calls of
// one.
//
// The exit status is 0 on success, 1 when a policy has errors or cannot be
// written in the chosen format, and 2 for a usage error.
package main
