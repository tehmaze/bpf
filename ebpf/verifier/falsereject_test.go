package verifier

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

const hCsumDiff = 28

// csumDiffNullMem calls csum_diff with the given value as its first argument,
// a pointer that may be NULL, and a zero size.
func csumDiffNullMem(v int32) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(
			ebpf.Mov64Imm(r1, v), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 0),
			ebpf.Mov64Imm(r4, 0), ebpf.Mov64Imm(r5, 0), ebpf.CallImm(hCsumDiff),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
}

// arrayLookupKey looks up a key that a store of the given kind leaves on the
// stack and reads the value without a null check.
func arrayLookupKey(store ebpf.Instruction) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(
			store,
			ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -8),
			ebpf.CallImm(hMapLookup),
			ebpf.LdxW(r1, r0, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
}

func TestFalseRejects(t *testing.T) {
	const nullMap = "R0 invalid mem access 'map_value_or_null'"
	runUnsound(t, []unsoundCase{
		{
			name: "scalar for a nullable pointer on 6.1", typ: progs.TypeSocketFilter, kernel: "6.1",
			prog: csumDiffNullMem(42),
		},
		{
			name: "scalar for a nullable pointer on 6.12", typ: progs.TypeSocketFilter, kernel: "6.12",
			prog: csumDiffNullMem(42), want: "R1 type=scalar expected=", kind: KindHelper,
		},
		{
			name: "scalar for a nullable pointer on 6.19", typ: progs.TypeSocketFilter, kernel: "6.19",
			prog: csumDiffNullMem(42),
		},
		{
			name: "NULL for a nullable pointer", typ: progs.TypeSocketFilter, kernel: "6.12",
			prog: csumDiffNullMem(0),
		},
		{
			name: "array lookup with a constant key is not null on 6.18", typ: progs.TypeSocketFilter, kernel: "6.18",
			prog: arrayLookupKey(ebpf.StW(r10, -8, 1)),
		},
		{
			name: "array lookup with a constant key may be null on 6.12", typ: progs.TypeSocketFilter, kernel: "6.12",
			prog: arrayLookupKey(ebpf.StW(r10, -8, 1)), want: nullMap, kind: KindMemAccess,
		},
		{
			name: "array lookup with a key past the end", typ: progs.TypeSocketFilter, kernel: "6.18",
			prog: arrayLookupKey(ebpf.StW(r10, -8, 4)), want: nullMap, kind: KindMemAccess,
		},
		{
			name: "array lookup with a key stored wider than the key size", typ: progs.TypeSocketFilter, kernel: "6.18",
			prog: arrayLookupKey(ebpf.StDW(r10, -8, 1)), want: nullMap, kind: KindMemAccess,
		},
		{
			name: "array lookup with a key stored narrower than the key size", typ: progs.TypeSocketFilter, kernel: "6.18",
			prog: arrayLookupKey(ebpf.StB(r10, -8, 1)), want: nullMap, kind: KindMemAccess,
		},
		{
			name: "uninitialised stack read on 6.1", typ: progs.TypeSocketFilter, kernel: "6.1",
			prog: func(a *ebpf.Assembler) {
				a.Emit(ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -8), ebpf.LdxDW(r0, r2, 0), ebpf.Exit())
			},
		},
		{
			name: "lookup in a map of maps is left open", typ: progs.TypeSocketFilter,
			maps: []MapSpec{{Name: "outer", Type: maps.TypeArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 1,
				Inner: &MapSpec{Name: "inner", Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}}},
			prog: func(a *ebpf.Assembler) {
				lookup(a, 0)
				a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
			},
			want: "not implemented", kind: KindOther,
		},
		{
			name: "tail call result may be returned", typ: progs.TypeSchedCLS, kernel: "6.1",
			prog: func(a *ebpf.Assembler) {
				a.Emit(ebpf.LdMapFD(r2, 4), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(hTailCall), ebpf.Exit())
			},
		},
	})
}

func TestMalformedInstructionInDeadCode(t *testing.T) {
	dead := func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r0, 0))
		a.Jump(ebpf.JneImm(r0, 0, 0), "bad")
		a.Emit(ebpf.Exit())
		a.Label("bad")
		a.Emit(ebpf.Mov64Imm(r10, 1), ebpf.Exit())
	}
	live := func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r0, r1, 0))
		a.Jump(ebpf.JneImm(r0, 0, 0), "bad")
		a.Emit(ebpf.Exit())
		a.Label("bad")
		a.Emit(ebpf.Mov64Imm(r10, 1), ebpf.Exit())
	}
	runUnsound(t, []unsoundCase{
		{
			name: "write to r10 that no path reaches is left open", typ: progs.TypeSocketFilter,
			prog: dead, want: "malformed instruction", kind: KindOther,
		},
		{
			name: "write to r10 that a path reaches", typ: progs.TypeSocketFilter,
			prog: live, want: "write to r10", kind: KindStructure,
		},
	})
}

// signExtendingFill is a program in which the zero-extended copy of a spilled
// scalar is refined by a comparison and the sign-extended copy must stay
// unaffected.
func signExtendingFill(a *ebpf.Assembler) {
	a.Emit(
		ebpf.StDW(r10, -8, 0),
		ebpf.LdMapFD(r1, 1), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -8),
		ebpf.CallImm(hMapLookup))
	a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
	a.Emit(
		ebpf.LdxW(r7, r0, 0),
		ebpf.LdImm64(r2, 0x80000000),
		ebpf.And64Reg(r7, r2),
		ebpf.Mov64Reg(r6, r7),
		ebpf.StxW(r10, r7, -8),
		ebpf.LdxsW(r4, r10, -8),
		ebpf.LdxW(r5, r10, -8))
	a.Jump(ebpf.JneReg(r5, r2, 0), "out")
	a.Emit(
		ebpf.Rsh64Imm(r4, 63),
		ebpf.Add64Reg(r0, r4),
		ebpf.LdxB(r0, r0, 7))
	a.Label("out")
	a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
}

func TestSignExtendingFillDropsLink(t *testing.T) {
	runUnsound(t, []unsoundCase{
		{
			name: "7.2 rejects", typ: progs.TypeSocketFilter, kernel: "7.2",
			prog: signExtendingFill, want: "invalid access to map value", kind: KindMemAccess,
		},
		{
			name: "7.1 is left open", typ: progs.TypeSocketFilter, kernel: "7.1",
			prog: signExtendingFill, want: "not implemented", kind: KindOther,
		},
	})
}
