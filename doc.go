// Package bpf is a pure-Go Berkeley Packet Filter parser and runtime. It has
// no cgo and no dependency on the operating system, so programs run the same
// on every platform Go supports.
//
// The root package implements classic BPF (cBPF), the instruction set of
// tcpdump filters, SO_ATTACH_FILTER and seccomp: decoding and encoding of
// sock_filter bytecode, kernel-compatible validation, and a virtual machine
// that runs a program over a packet (or any other byte buffer) and returns a
// verdict. Extended BPF (eBPF) lives in the [github.com/tehmaze/bpf/ebpf]
// subpackage.
//
// # Programs
//
// A program is a slice of [Instruction] values, or the equivalent
// [RawInstruction] records of the wire format. Raw programs come from
// [Decode] (binary sock_filter records), from [ParseDD] (the text printed by
// "tcpdump -dd") or from [Assemble]. [New] and [NewRaw] validate a program
// with [Validate], as the kernel does when a filter is attached, and compile
// it into a [VM]. A VM is immutable and safe for concurrent use.
//
// The instruction types are aliases of those in golang.org/x/net/bpf
// ([Instruction], [RawInstruction], [LoadAbsolute], [JumpIf] and so on, and
// the [Assemble] and [Disassemble] functions), so values built with either
// package are interchangeable and callers only need to import this one.
//
// # Assembling
//
// An [Assembler] builds a program from instructions and jumps to named
// labels, so nobody has to count instructions: [Assembler.Emit] adds plain
// instructions, [Assembler.Label] names the next one, and [Assembler.JumpIf],
// [Assembler.JumpIfX] and [Assembler.Jump] jump to labels, with "" meaning
// "fall through". Classic jumps only go forward; a backward jump is an
// [ErrJumpRange]. Every [JumpTest] is accepted, the ones without an opcode of
// their own (JumpNotEqual, JumpLessThan, JumpLessOrEqual, JumpBitsNotSet) by
// swapping the two targets, as [Assemble] does. A conditional jump reaches
// 255 instructions ahead; for a farther target [Assembler.Assemble] adds a JA
// trampoline, which is why seccomp policies of any size compile. Problems are
// collected and reported together as [*AsmError] values, and the result
// passes [Validate]. The output is checked against the Linux kernel's
// bpf_asm.
//
// # Running
//
// [VM.Run] executes a program over a packet and returns the number of bytes
// to accept; zero means reject. [VM.RunPacket] takes the wire length of the
// packet separately from the captured bytes, as libpcap does for truncated
// captures: packet loads are bounded by the captured bytes, while LD LEN
// yields the wire length. [VM.RunMeta] also takes a [Metadata], the part of
// the Linux sk_buff that ancillary loads (LoadExtension, SKF_AD_*) read, such
// as the VLAN tag, interface index or packet type. A VM without metadata sees
// a zeroed sk_buff.
//
// # Semantics
//
// Where the Linux kernel and other implementations disagree on observable
// behaviour, this package follows the kernel:
//
//   - A load outside the packet ends the program with the verdict zero. It is
//     not an error.
//   - Division or modulus by a zero X register ends the program with the
//     verdict zero; by a constant zero it is rejected by [Validate].
//   - Shifts by X use the low five bits of X; a constant shift of 32 or more
//     is rejected.
//   - Reading a scratch word that some path has not written is rejected by
//     [Validate]; registers and scratch memory start at zero on every run.
//   - Negative offsets address the link layer (SKF_LL_OFF) and network layer
//     (SKF_NET_OFF, see [Metadata.NetworkOffset]) as in the kernel.
//
// # Seccomp
//
// With [WithSeccomp] a VM is a seccomp filter: the program is checked with
// [ValidateSeccomp], the input is a [SeccompData] in the byte order of the
// target machine, and the verdict is a SECCOMP_RET_* value (see
// [SeccompRetAllow] and the other SeccompRet constants). Run it with
// [VM.RunSeccomp].
//
// # Errors
//
// Errors wrap the sentinels [ErrInvalidInstruction], [ErrInvalidProgram] and
// [ErrShortBuffer] (shared with package ebpf, which adds more); use
// [errors.Is]. Errors about a single instruction are [*InstructionError]
// values carrying its program counter.
package bpf
