// Package testasm assembles the bpf_conformance assembly dialect for tests.
//
// The dialect is the uBPF-style text of the bpf_conformance suite
// (https://github.com/Alan-Jowett/bpf_conformance). Assemble turns it into
// [ebpf.Instruction] values, and package conformance uses it to read the test
// vectors.
//
// The dialect is line oriented:
//
//	# comment            (a '#' starts a comment anywhere on a line)
//	label:               (labels sit on their own line)
//	mov %r0, 1           (registers are %r0..%r15, commas are optional)
//	ldxw %r0, [%r1+4]    (memory operands are [%rN], [%rN+off] or [%rN-off])
//	jeq %r1, 0x11, +2    (jump targets are signed offsets in raw slots or labels)
//	lddw %r0, 0x1122334455667788
//	lock fetch add [%r10-8], %r1
//	call local func1     (call [helper] N, call %rN, call local T, call runtime N)
//	exit
//
// Mnemonics: add sub mul div sdiv or and lsh rsh neg mod smod xor mov movsxNM
// arsh with an optional 32 or 64 width suffix (64 is the default), the byte
// swaps le16/32/64, be16/32/64, swap16/32/64 and bswap16/32/64, the loads
// ldxb ldxh ldxw ldxdw ldxsb ldxsh ldxsw and lddw, the stores stb sth stw stdw
// stxb stxh stxw stxdw, the jumps ja ja32 jeq jgt jge jset jne jsgt jsge jlt
// jle jslt jsle (each with an optional 32 suffix), call, exit, and the
// atomics lock [fetch] add|and|or|xor|xchg|cmpxchg with an optional 32 suffix.
//
// Jump offsets and call immediates are in raw 8-byte slot units, so a lddw
// counts as two slots. The first exit is implicitly labelled "exit".
package testasm
