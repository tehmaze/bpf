package verifier

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// lookupSock looks up a TCP socket into R7, which holds a reference, and
// returns when there is none.
func lookupSock(a *ebpf.Assembler) {
	a.Emit(ebpf.StDW(r10, -16, 0), ebpf.StDW(r10, -8, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -16),
		ebpf.Mov64Imm(r3, 12), ebpf.Mov64Imm(r4, 0), ebpf.Mov64Imm(r5, 0), ebpf.CallImm(hSkLookupTCP),
		ebpf.Mov64Reg(r7, r0), ebpf.JneImm(r7, 0, 2))
	exit0(a)
}

// castSock casts the looked-up socket in R7 with helper h into R8.
func castSock(h int32, body ...ebpf.Instruction) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		lookupSock(a)
		a.Emit(ebpf.Mov64Reg(r1, r7), ebpf.CallImm(h), ebpf.Mov64Reg(r8, r0))
		a.Emit(body...)
		exit0(a)
	}
}

// releaseR7 releases the looked-up socket.
var releaseR7 = []ebpf.Instruction{ebpf.Mov64Reg(r1, r7), ebpf.CallImm(helperSkRelease)}

// nullR8 returns from the program, with the socket in R7 released, when the
// cast in R8 is NULL.
var nullR8 = []ebpf.Instruction{ebpf.JneImm(r8, 0, 3), ebpf.Mov64Reg(r1, r7), ebpf.CallImm(helperSkRelease),
	ebpf.Exit()}

func then(a []ebpf.Instruction, b ...ebpf.Instruction) []ebpf.Instruction {
	return append(append([]ebpf.Instruction(nil), a...), b...)
}

var skcCases = []walkCase{
	{name: "cast and release the socket", prog: castSock(helperSkcToTCPSock, releaseR7...)},
	{name: "request socket cast", prog: castSock(helperSkcToTCPRequestSock, releaseR7...)},
	{name: "release the cast", prog: castSock(helperSkcToTCPSock,
		then(nullR8, ebpf.Mov64Reg(r1, r8), ebpf.CallImm(helperSkRelease))...)},
	{name: "release the cast on Linux 5.9", opts: []Option{WithKernel(bpf.KernelVersion{Major: 5, Minor: 9})},
		prog: castSock(helperSkcToTCPSock, then(nullR8, ebpf.Mov64Reg(r1, r8), ebpf.CallImm(helperSkRelease))...),
		want: "not implemented"},
	{name: "release the cast at an offset", prog: castSock(helperSkcToTCPSock,
		then(nullR8, ebpf.Mov64Reg(r1, r8), ebpf.Add64Imm(r1, 8), ebpf.CallImm(helperSkRelease))...),
		want: "not implemented"},
	{name: "release the unchecked cast", prog: castSock(helperSkcToTCPSock,
		ebpf.Mov64Reg(r1, r8), ebpf.CallImm(helperSkRelease)), want: "not implemented"},
	{name: "cast that leaks the socket", prog: castSock(helperSkcToTCPSock),
		want: "Unreleased reference", insn: 16, kind: KindHelper},
	{name: "read through the unchecked cast", prog: castSock(helperSkcToTCPSock,
		then([]ebpf.Instruction{ebpf.LdxB(r0, r8, 0)}, releaseR7...)...),
		want: "R8 invalid mem access 'ptr_or_null_'", insn: 15, kind: KindMemAccess},
	{name: "read through the cast", prog: castSock(helperSkcToTCPSock,
		then(nullR8, ebpf.LdxB(r0, r8, 0))...), want: "not implemented"},
	{name: "read through the cast after release", prog: castSock(helperSkcToTCPSock,
		then(nullR8, then(releaseR7, ebpf.LdxB(r0, r8, 0))...)...),
		want: "R8 invalid mem access 'scalar'", insn: 21, kind: KindMemAccess},
	{name: "cast of a scalar", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r1, 0), ebpf.CallImm(helperSkcToTCPSock))
		exit0(a)
	}, want: "R1 type=scalar expected=sock_common", insn: 1, kind: KindHelper},
	{name: "cast of an unchecked lookup", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -16, 0), ebpf.StDW(r10, -8, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -16),
			ebpf.Mov64Imm(r3, 12), ebpf.Mov64Imm(r4, 0), ebpf.Mov64Imm(r5, 0), ebpf.CallImm(hSkLookupTCP),
			ebpf.Mov64Reg(r1, r0), ebpf.CallImm(helperSkcToTCPSock))
		exit0(a)
	}, want: "R1 type=sock_or_null expected=sock_common", insn: 9, kind: KindHelper},
	{name: "cast of a cast", prog: castSock(helperSkcToTCPSock,
		then(nullR8, ebpf.Mov64Reg(r1, r8), ebpf.CallImm(helperSkcToTCPRequestSock))...),
		want: "not implemented"},
	{name: "cast of the socket of a packet", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxDW(r1, r1, skbSk), ebpf.JneImm(r1, 0, 2))
		exit0(a)
		a.Emit(ebpf.CallImm(helperSkcToTCPSock), ebpf.JneImm(r0, 0, 2))
		exit0(a)
		a.Emit(ebpf.Mov64Reg(r1, r0), ebpf.CallImm(helperSkRelease))
		exit0(a)
	}, want: "R1 must be referenced when passed to release function", insn: 9, kind: KindHelper},
	{name: "socket storage of a cast", prog: castSock(helperSkcToTCPSock,
		then(nullR8, ebpf.LdMapFD(r1, skStorage), ebpf.Mov64Reg(r2, r8), ebpf.Mov64Imm(r3, 0), ebpf.Mov64Imm(r4, 0),
			ebpf.CallImm(hSkStorageGet))...), want: "not implemented"},
	{name: "cast on Linux 5.4", opts: []Option{WithKernel(bpf.KernelVersion{Major: 5, Minor: 4})},
		prog: castSock(helperSkcToTCPSock, releaseR7...), want: "invalid func skc_to_tcp_sock#137", insn: 13, kind: KindUnsupported},
}

func TestSocketCasts(t *testing.T) {
	ms := append(testMaps(), MapSpec{Name: "sk", Type: maps.TypeSkStorage, KeySize: 4, ValueSize: 8})
	for _, c := range skcCases {
		t.Run(c.name, func(t *testing.T) {
			c.typ = progs.TypeSchedCLS
			p := c.program(t)
			p.Maps, p.GPL = ms, true
			checkWalk(t, c, p)
		})
	}
}
