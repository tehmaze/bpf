// Package bpf holds the errors and types shared by this module's BPF packages.
//
// The module is a pure-Go implementation of classic and extended BPF. This
// package has no cgo, no dependency on the operating system and imports
// nothing outside the standard library, so every other package can depend on
// it.
//
// The root package contains:
//
//   - the sentinel errors [ErrInvalidInstruction], [ErrInvalidProgram],
//     [ErrOutOfBounds], [ErrInstructionLimit], [ErrCallDepth],
//     [ErrUnknownHelper] and [ErrShortBuffer]. Errors returned by the other
//     packages wrap one of them; test with [errors.Is].
//   - [InstructionError], which carries the program counter of the
//     instruction an error is about; find it with [errors.As].
//   - [KernelVersion], with [ParseKernelVersion], to name the Linux release
//     a feature needs.
//
// The functionality lives in the subpackages:
//
//   - [github.com/tehmaze/bpf/cbpf] is classic BPF, the instruction set of
//     tcpdump filters, SO_ATTACH_FILTER and seccomp. It decodes programs,
//     validates them as the kernel does, assembles them with labels and runs
//     them in a virtual machine.
//   - [github.com/tehmaze/bpf/ebpf] is extended BPF: instructions, programs,
//     a virtual machine and helpers.
//   - [github.com/tehmaze/bpf/ebpf/maps] provides the map types eBPF programs
//     use.
//   - [github.com/tehmaze/bpf/ebpf/progs] names the eBPF program types and
//     attach types.
//   - [github.com/tehmaze/bpf/seccomp] builds, runs and decompiles seccomp
//     filters on top of classic BPF.
//   - [github.com/tehmaze/bpf/loadcheck] asks a real Linux kernel whether a
//     program loads.
package bpf
