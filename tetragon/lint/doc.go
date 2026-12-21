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
// fmod_ret program and neither of those. An LSM hook returns the error itself,
// and a uprobe writes the registers of the process.
//
// An LSM
// hook needs a kernel with BPF LSM programs and the bpf_lsm_ function of its
// name in the profile. A uprobe needs kprobe programs and, when the kernel
// configuration is known, CONFIG_UPROBE_EVENTS. Each
// [Finding] is an error, meaning the policy cannot work on the kernel, or a
// warning, meaning something the lint could not settle.
//
// The command bpf-tracing lint reads a policy and a kernel profile and prints
// the findings.
package lint
