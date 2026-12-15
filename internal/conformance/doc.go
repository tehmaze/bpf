// Package conformance loads and runs eBPF test vectors for the interpreter.
//
// It reads the bpf_conformance vectors, vendored under
// ebpf/testdata/conformance (upstream:
// https://github.com/Alan-Jowett/bpf_conformance), and the clang-compiled
// compute fixtures under ebpf/testdata/compute. The ebpf tests and benchmarks
// use it.
//
// The package does not execute programs itself, so the interpreter's own tests
// can import it: callers supply the execution function.
package conformance
