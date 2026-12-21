package ebpf

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// TestMapAccessFlags runs unverified programs on an array that is read-only
// or write-only for programs. The oracle test TestOracleMapAccessFlagsProgram
// compares more of them with kernels.
func TestMapAccessFlags(t *testing.T) {
	look := func(use ...Instruction) []Instruction {
		p := []Instruction{StW(R10, -4, 0), LdMapFD(R1, 0), Mov64Reg(R2, R10), Add64Imm(R2, -4), CallImm(HelperMapLookupElem), JneImm(R0, 0, 1), Exit()}
		return append(append(p, use...), Mov64Imm(R0, 0), Exit())
	}
	direct := func(use Instruction) []Instruction {
		return []Instruction{LdMapValue(R1, 0, 0), use, Mov64Imm(R0, 0), Exit()}
	}
	for _, tc := range []struct {
		name          string
		insns         []Instruction
		rdonly, wonly error // the error of a run with the flag
	}{
		{"load", look(LdxDW(R1, R0, 0)), nil, bpf.ErrOutOfBounds},
		{"store", look(StDW(R0, 0, 1)), bpf.ErrOutOfBounds, nil},
		{"atomic", look(Mov64Imm(R1, 1), AtomicAdd64(R0, R1, 0)), bpf.ErrOutOfBounds, bpf.ErrOutOfBounds},
		{"direct load", direct(LdxDW(R2, R1, 0)), nil, bpf.ErrOutOfBounds},
		{"direct store", direct(StDW(R1, 0, 1)), bpf.ErrOutOfBounds, nil},
		{"update", []Instruction{StW(R10, -4, 0), StDW(R10, -16, 5), LdMapFD(R1, 0), Mov64Reg(R2, R10), Add64Imm(R2, -4),
			Mov64Reg(R3, R10), Add64Imm(R3, -16), Mov64Imm(R4, 0), CallImm(HelperMapUpdateElem), Exit()}, bpf.ErrInvalidProgram, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for flags, want := range map[uint32]error{0: nil, maps.FlagRdonlyProg: tc.rdonly, maps.FlagWronlyProg: tc.wonly} {
				m, err := maps.New(maps.Spec{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1, Flags: flags})
				if err != nil {
					t.Fatal(err)
				}
				vm, err := New(tc.insns, WithMaps(m))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := vm.RunRaw(nil, nil); !errors.Is(err, want) {
					t.Errorf("flags %#x: %v, want %v", flags, err, want)
				}
			}
		})
	}
}
