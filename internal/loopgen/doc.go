// Package loopgen generates random eBPF programs with loops.
//
// The programs call bpf_loop, at times from a callback of bpf_loop, and use
// may_goto. They are inputs for comparing ebpf/verifier with its own walk
// without pruning and with real kernels. A seed always gives the same program.
package loopgen
