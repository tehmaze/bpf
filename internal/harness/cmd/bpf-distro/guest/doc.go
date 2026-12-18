// Command guest is the program bpf-distro boot runs in a distro kernel's VM.
//
// It loads no BPF program. It prints the kernel release and a few facts a
// distro kernel may lack (vmlinux BTF, the syscall tracepoints, seccomp action
// list), so the boot check shows that the guest init mounted what it needs.
// The init reports the program's exit status to the host.
package main
