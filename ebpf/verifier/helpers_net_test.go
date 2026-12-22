package verifier

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// atKernel is the verifier option for Linux major.minor.
func atKernel(major, minor uint16) []Option {
	return []Option{WithKernel(bpf.KernelVersion{Major: major, Minor: minor})}
}

// packetPtr checks 64 bytes of the packet of a tc (off 76) or an XDP (off 0)
// program, leaves the pointer to them in R7 and the context in R6, and runs
// body.
func packetPtr(off int16, body ...ebpf.Instruction) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1), ebpf.LdxW(r7, r1, off), ebpf.LdxW(r8, r1, off+4), ebpf.Mov64Reg(r2, r7),
			ebpf.Add64Imm(r2, 64), ebpf.JleReg(r2, r8, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Emit(body...)
		exit0(a)
	}
}

// ctxCall calls helper id with the context, and with args set up before.
func ctxCall(id int32, args ...ebpf.Instruction) []ebpf.Instruction {
	return append(append(args, ebpf.Mov64Reg(r1, r6)), ebpf.CallImm(id))
}

// stackBuf points dst to the n bytes at the top of the stack, zeroed.
func stackBuf(dst ebpf.Register, n int32) []ebpf.Instruction {
	var out []ebpf.Instruction
	for o := -n; o < 0; o += 8 {
		out = append(out, ebpf.StDW(r10, int16(o), 0))
	}
	return append(out, ebpf.Mov64Reg(dst, r10), ebpf.Add64Imm(dst, -n))
}

// TestNetworkHelpers checks the calls of the helpers of tc and XDP programs
// that look a route up, redirect, or handle tunnel options and XDP packets in
// several buffers. The kernels' answers are in the TestOracleCil tests of
// package loadcheck.
func TestNetworkHelpers(t *testing.T) {
	const denied = "helper access to the packet is not allowed"
	cls, xdp := progs.TypeSchedCLS, progs.TypeXDP
	keep := ebpf.LdxB(r0, r7, 0) // the packet pointer still holds
	fib := func(size int32, after ...ebpf.Instruction) []ebpf.Instruction {
		return append(ctxCall(ebpf.HelperFibLookup, append(stackBuf(r2, 64), ebpf.Mov64Imm(r3, size), ebpf.Mov64Imm(r4, 0))...), after...)
	}
	load := func(ptr ebpf.Instruction) []ebpf.Instruction {
		return ctxCall(ebpf.HelperXDPLoadBytes, ebpf.Mov64Imm(r2, 0), ptr, ebpf.Mov64Imm(r4, 8))
	}
	neigh := func(size int32, ptr ...ebpf.Instruction) []ebpf.Instruction {
		return append(ptr, ebpf.Mov64Imm(r1, 1), ebpf.Mov64Imm(r3, size), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(ebpf.HelperRedirectNeigh))
	}
	tunnel := func(id int32, ptr ...ebpf.Instruction) []ebpf.Instruction {
		return ctxCall(id, append(ptr, ebpf.Mov64Imm(r3, 16))...)
	}
	runWalkCases(t, []walkCase{
		{name: "fib_lookup", typ: cls, gpl: true, prog: packetPtr(76, fib(64, keep)...), noRun: true},
		{name: "fib_lookup in XDP on 4.19", typ: xdp, gpl: true, opts: atKernel(4, 19), prog: packetPtr(0, fib(64)...), noRun: true},
		{name: "fib_lookup past the buffer", typ: cls, gpl: true, prog: packetPtr(76, fib(65)...), want: "invalid indirect access to stack", insn: 21, kind: KindMemAccess},
		{name: "fib_lookup in a socket filter", typ: progs.TypeSocketFilter, gpl: true, prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r6, r1))
			a.Emit(fib(64)...)
			exit0(a)
		}, want: "program of this type cannot use helper", insn: 14, kind: KindHelper},
		{name: "fib_lookup in a program that is not GPL", typ: cls, prog: packetPtr(76, fib(64)...),
			want: "cannot call GPL-restricted function", insn: 21, kind: KindHelper},
		{name: "fib_lookup with packet memory", typ: cls, gpl: true, prog: packetPtr(76, ctxCall(ebpf.HelperFibLookup, ebpf.Mov64Reg(r2, r7),
			ebpf.Mov64Imm(r3, 64), ebpf.Mov64Imm(r4, 0))...), want: denied, insn: 12, kind: KindMemAccess},
		{name: "redirect_neigh without a next hop", typ: cls, prog: packetPtr(76, append(neigh(0, ebpf.Mov64Imm(r2, 0)), keep)...), noRun: true},
		{name: "redirect_neigh with a next hop", typ: cls, prog: packetPtr(76, append(neigh(24, stackBuf(r2, 24)...), keep)...), noRun: true},
		{name: "redirect_neigh with NULL and a size", typ: cls, prog: packetPtr(76, neigh(24, ebpf.Mov64Imm(r2, 0))...),
			want: "R2 type=scalar expected=fp", insn: 12, kind: KindHelper},
		{name: "redirect_neigh with packet memory", typ: cls, prog: packetPtr(76, neigh(24, ebpf.Mov64Reg(r2, r7))...),
			want: denied, insn: 12, kind: KindMemAccess},
		{name: "redirect_neigh on 5.4", typ: cls, opts: atKernel(5, 4), prog: packetPtr(76, neigh(0, ebpf.Mov64Imm(r2, 0))...),
			want: "redirect_neigh", insn: 12, kind: KindUnsupported},
		{name: "redirect_peer", typ: cls, prog: packetPtr(76, ebpf.Mov64Imm(r1, 1), ebpf.Mov64Imm(r2, 0), ebpf.CallImm(ebpf.HelperRedirectPeer), keep), noRun: true},
		{name: "redirect_peer on 5.4", typ: cls, opts: atKernel(5, 4), prog: packetPtr(76, ebpf.Mov64Imm(r1, 1), ebpf.Mov64Imm(r2, 0),
			ebpf.CallImm(ebpf.HelperRedirectPeer)), want: "redirect_peer", insn: 10, kind: KindUnsupported},
		{name: "redirect_peer in XDP", typ: xdp, prog: packetPtr(0, ebpf.Mov64Imm(r1, 1), ebpf.Mov64Imm(r2, 0),
			ebpf.CallImm(ebpf.HelperRedirectPeer)), want: "program of this type cannot use helper", insn: 10, kind: KindHelper},
		{name: "set tunnel options", typ: cls, prog: packetPtr(76, append(tunnel(ebpf.HelperSkbSetTunnelOpt, stackBuf(r2, 16)...), keep)...), noRun: true},
		{name: "set tunnel options not set on 5.15", typ: cls, opts: atKernel(5, 15), prog: packetPtr(76, tunnel(ebpf.HelperSkbSetTunnelOpt,
			ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -16))...), want: "invalid indirect read from stack", insn: 12, kind: KindUninit},
		{name: "get tunnel options", typ: progs.TypeLWTXmit, opts: atKernel(5, 4), prog: packetPtr(76, append(tunnel(ebpf.HelperSkbGetTunnelOpt,
			ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -16)), ebpf.LdxDW(r0, r10, -8))...), noRun: true},
		{name: "get tunnel options into the packet", typ: cls, prog: packetPtr(76, tunnel(ebpf.HelperSkbGetTunnelOpt, ebpf.Mov64Reg(r2, r7))...),
			want: denied, insn: 11, kind: KindMemAccess},
		{name: "xdp_get_buff_len", typ: xdp, prog: packetPtr(0, append(ctxCall(ebpf.HelperXDPGetBuffLen), keep)...), noRun: true},
		{name: "xdp_get_buff_len on 5.15", typ: xdp, opts: atKernel(5, 15), prog: packetPtr(0, ctxCall(ebpf.HelperXDPGetBuffLen)...),
			want: "xdp_get_buff_len", insn: 9, kind: KindUnsupported},
		{name: "xdp_load_bytes", typ: xdp, prog: packetPtr(0, append(append([]ebpf.Instruction{ebpf.Mov64Reg(r9, r10), ebpf.Add64Imm(r9, -8)},
			load(ebpf.Mov64Reg(r3, r9))...), keep, ebpf.LdxDW(r0, r10, -8))...), noRun: true},
		{name: "xdp_load_bytes into the packet", typ: xdp, prog: packetPtr(0, load(ebpf.Mov64Reg(r3, r7))...), want: denied, insn: 12, kind: KindMemAccess},
		{name: "xdp_store_bytes from the packet", typ: xdp, prog: packetPtr(0, ctxCall(ebpf.HelperXDPStoreBytes, ebpf.Mov64Imm(r2, 0),
			ebpf.Mov64Reg(r3, r7), ebpf.Mov64Imm(r4, 8))...), want: denied, insn: 12, kind: KindMemAccess},
	})
}

// TestHelperPacketMemory checks which helpers take packet memory. The
// kernels' answers are in TestOracleHelperPacketArguments of package
// loadcheck.
func TestHelperPacketMemory(t *testing.T) {
	const denied = "helper access to the packet is not allowed"
	cls := progs.TypeSchedCLS
	runWalkCases(t, []walkCase{
		{name: "checksum of the packet", typ: cls, prog: packetPtr(76, ebpf.Mov64Reg(r1, r7), ebpf.Mov64Imm(r2, 64), ebpf.Mov64Imm(r3, 0),
			ebpf.Mov64Imm(r4, 0), ebpf.Mov64Imm(r5, 0), ebpf.CallImm(ebpf.HelperCsumDiff)), noRun: true},
		{name: "print the packet", typ: cls, gpl: true, prog: packetPtr(76, ebpf.Mov64Reg(r1, r7), ebpf.Mov64Imm(r2, 8),
			ebpf.CallImm(ebpf.HelperTracePrintk)), want: denied, insn: 10, kind: KindMemAccess},
		{name: "store the packet in the packet", typ: cls, prog: packetPtr(76, ctxCall(ebpf.HelperSkbStoreBytes, ebpf.Mov64Imm(r2, 0),
			ebpf.Mov64Reg(r3, r7), ebpf.Mov64Imm(r4, 8), ebpf.Mov64Imm(r5, 0))...), want: denied, insn: 13, kind: KindMemAccess},
		{name: "copy_from_user in a program that may not sleep", typ: cls, prog: func(a *ebpf.Assembler) {
			a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(ebpf.HelperCopyFromUser))
			exit0(a)
		}, want: "helper call might sleep in a non-sleepable prog", insn: 4, kind: KindHelper},
	})
}
