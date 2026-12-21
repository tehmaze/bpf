// Package verifier judges eBPF programs the way the Linux kernel's verifier does.
//
// [Verify] walks every path through a program and tracks what each register
// and stack slot holds: a number with known bits and signed and unsigned
// bounds, or a pointer to the context, the stack, a map value or the packet.
// It accepts a program when every load, store, helper call and exit is safe
// on every path, and otherwise returns an [*Error] with the instruction, a
// message worded as the kernel words it, and the source line when the
// program carries line info.
//
// The limits and the helpers on offer come from a [features.Set], so the
// same program can be judged as different kernel releases judge it
// ([WithKernel], [WithFeatures]). The verdicts are checked against real
// kernels from 4.19 to 7.3; the programs on which they still differ are
// listed as known gaps in the package's tests.
//
// A [Checker] runs Verify inside [ebpf.New] through [ebpf.WithVerifier], so
// that New refuses what the kernel would refuse.
//
// This package is written from the kernel's documented and observed
// behaviour. It contains no code from the kernel.
package verifier
