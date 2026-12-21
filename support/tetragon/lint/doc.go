// Package lint checks a parsed TracingPolicy against a recorded kernel.
//
// [Lint] compares the policy with a [symbols.Profile] and a [kernel.Set]: the
// kprobe symbols and tracepoints the hooks name must exist, the functions an
// Override action targets must be on the error-injection list, and the program
// types, attach types and helpers the actions need must be present. Each
// [Finding] is an error, meaning the policy cannot work on the kernel, or a
// warning, meaning something the lint could not settle.
//
// The command bpf-tracing lint reads a policy and a kernel profile and prints
// the findings.
package lint
