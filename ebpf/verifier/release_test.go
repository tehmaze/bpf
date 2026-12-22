package verifier

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

func TestReleaseBranchRange(t *testing.T) {
	// The jump to "dead" cannot happen: R0 is at least 3 and R2 is 2. Only
	// kernels that compare ranges drop it, so on older ones R1 is read
	// after the call has cleared it.
	prog := func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(hKtime))
		a.Jump(ebpf.JltImm(r0, 3, 0), "out")
		a.Emit(ebpf.Mov64Imm(r2, 2))
		a.Jump(ebpf.JeqReg(r0, r2, 0), "dead")
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("dead")
		a.Emit(ebpf.Sub64Reg(r0, r1), ebpf.Exit())
	}
	runUnsound(t, []unsoundCase{
		{name: "6.1 keeps the path", typ: progs.TypeSocketFilter, kernel: "6.1", prog: prog, want: "R1 !read_ok", kind: KindUninit},
		{name: "6.6 drops the path", typ: progs.TypeSocketFilter, kernel: "6.6", prog: prog},
		{name: "7.3 drops the path", typ: progs.TypeSocketFilter, kernel: "7.3", prog: prog},
	})
}

func TestReleaseExcludeEnds(t *testing.T) {
	// R6 is in [0, 7]. After "R6 == 7" falls through, newer kernels know it
	// is at most 6, which keeps the access at R6+9 inside the 16 byte value.
	prog := func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(hKtime), ebpf.And64Imm(r0, 7), ebpf.Mov64Reg(r6, r0))
		lookup(a, 0)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Jump(ebpf.JeqImm(r6, 7, 0), "out")
		a.Emit(ebpf.Add64Reg(r0, r6), ebpf.LdxB(r0, r0, 9))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	runUnsound(t, []unsoundCase{
		{name: "6.6 keeps 7", typ: progs.TypeSocketFilter, kernel: "6.6", prog: prog, want: "invalid access to map value", kind: KindMemAccess},
		{name: "6.12 drops 7", typ: progs.TypeSocketFilter, kernel: "6.12", prog: prog},
	})
}

func TestReleaseEndBounds(t *testing.T) {
	prog := func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(hKtime), ebpf.And64Imm(r0, 0x3f00), ebpf.Be(r0, 16))
		a.Jump(ebpf.JgtImm(r0, 0x3f, 0), "trap")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("trap")
		a.Emit(ebpf.Mov64Imm(r1, 42), ebpf.LdxDW(r0, r1, 0), ebpf.Exit())
	}
	runUnsound(t, []unsoundCase{
		{name: "6.12 forgets the bits", typ: progs.TypeSocketFilter, kernel: "6.12", prog: prog, want: "invalid mem access", kind: KindMemAccess},
		{name: "6.18 keeps the bits", typ: progs.TypeSocketFilter, kernel: "6.18", prog: prog},
	})
}

func TestOversizedShiftCount(t *testing.T) {
	prog := func(a *ebpf.Assembler) {
		lookup(a, 0)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		a.Emit(ebpf.Mov64Imm(r2, 32), ebpf.Mov64Imm(r1, 1), ebpf.Lsh32Reg(r1, r2), ebpf.And64Imm(r1, 0xffff),
			ebpf.Add64Reg(r0, r1), ebpf.LdxB(r0, r0, 0))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	runUnsound(t, []unsoundCase{
		{name: "count 32 on a 32-bit shift", typ: progs.TypeSocketFilter, prog: prog, want: "outside of the allowed memory range", kind: KindMemAccess},
	})
}

func TestStackPointerSubtraction(t *testing.T) {
	prog := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Mov64Reg(r1, r10), ebpf.Sub64Imm(r1, 8), ebpf.StxDW(r1, r0, 0), ebpf.Exit())
	}
	runUnsound(t, []unsoundCase{
		{name: "fp -= 8", typ: progs.TypeSocketFilter, prog: prog, want: "R1 subtraction from stack pointer prohibited", kind: KindPointerArith},
	})
}

func TestReleaseNullCheckByRegister(t *testing.T) {
	prog := func(a *ebpf.Assembler) {
		// The key is unknown, so the element may be missing.
		a.Emit(ebpf.CallImm(hKtime), ebpf.StxW(r10, r0, -4), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4),
			ebpf.CallImm(hMapLookup))
		a.Emit(ebpf.Mov64Imm(r1, 0))
		a.Jump(ebpf.JeqReg(r0, r1, 0), "out")
		a.Emit(ebpf.LdxW(r0, r0, 0))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	runUnsound(t, []unsoundCase{
		{name: "7.0 needs the immediate", typ: progs.TypeSocketFilter, kernel: "7.0", prog: prog, want: "map_value_or_null", kind: KindMemAccess},
		{name: "7.1 accepts a zero register", typ: progs.TypeSocketFilter, kernel: "7.1", prog: prog},
	})
}

func TestReleaseLoopDetection(t *testing.T) {
	// The counter lives on the stack and stays within the range it had when
	// the loop was entered. Older kernels take that for a loop that never
	// ends.
	prog := func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(hKtime), ebpf.And64Imm(r0, 0xff), ebpf.StxDW(r10, r0, -8), ebpf.Mov64Imm(r0, 0))
		a.Label("loop")
		a.Emit(ebpf.LdxDW(r0, r10, -8))
		a.Jump(ebpf.JgtImm(r0, 10, 0), "out")
		a.Emit(ebpf.Add64Imm(r0, 1), ebpf.StxDW(r10, r0, -8), ebpf.Mov64Imm(r0, 0))
		a.Jump(ebpf.JA(0), "loop")
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
	runUnsound(t, []unsoundCase{
		{name: "6.6 sees a loop", typ: progs.TypeXDP, kernel: "6.6", prog: prog, want: "infinite loop detected", kind: KindLoop},
		{name: "6.12 follows the counter", typ: progs.TypeXDP, kernel: "6.12", prog: prog},
	})
}
