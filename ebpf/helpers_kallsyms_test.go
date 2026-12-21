package ebpf

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
)

// kallsymsProgram looks up the first size bytes of "init_task\0" and returns
// the helper's result, or the 8 bytes it stored when stored is set.
func kallsymsProgram(size, flags int32, stored bool) []Instruction {
	insns := []Instruction{
		LdImm64(R1, 0x7361745f74696e69), // "init_tas"
		StxDW(R10, R1, -16),
		Mov64Imm(R1, 'k'),
		StxDW(R10, R1, -8),
		Mov64Imm(R1, -1),
		StxDW(R10, R1, -24),
		Mov64Reg(R1, R10),
		Add64Imm(R1, -16),
		Mov64Imm(R2, size),
		Mov64Imm(R3, flags),
		Mov64Reg(R4, R10),
		Add64Imm(R4, -24),
		CallImm(HelperKallsymsLookupName),
	}
	if stored {
		insns = append(insns, LdxDW(R0, R10, -24))
	}
	return append(insns, Exit())
}

func TestKallsymsLookupName(t *testing.T) {
	const addr = 0xffffffff82a10000
	table := map[string]uint64{"init_task": addr}
	for _, tc := range []struct {
		name        string
		table       map[string]uint64
		size, flags int32
		want        uint64
		stored      uint64
	}{
		{"found", table, 10, 0, 0, addr},
		{"bytes after the NUL", table, 16, 0, 0, addr},
		{"unknown", map[string]uint64{}, 10, 0, negErrno(eNOENT), 0},
		{"flags", table, 10, 1, negErrno(eINVAL), 0},
		{"no NUL", table, 9, 0, negErrno(eINVAL), 0},
		{"one byte", table, 1, 0, negErrno(eINVAL), 0},
		{"empty", table, 0, 0, negErrno(eINVAL), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for stored, want := range map[bool]uint64{false: tc.want, true: tc.stored} {
				vm, err := New(kallsymsProgram(tc.size, tc.flags, stored), WithKsyms(tc.table))
				if err != nil {
					t.Fatal(err)
				}
				if got, err := vm.RunRaw(nil, nil); err != nil || got != want {
					t.Errorf("stored %v: got %#x, %v, want %#x", stored, got, err, want)
				}
			}
		})
	}
}

// TestKallsymsNeedsTable checks that a run without WithKsyms fails and does
// not report the symbol as missing.
func TestKallsymsNeedsTable(t *testing.T) {
	vm, err := New(kallsymsProgram(10, 0, false))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vm.RunRaw(nil, nil); !errors.Is(err, ErrUnresolvedKsym) {
		t.Errorf("run without a table = %v, want ErrUnresolvedKsym", err)
	}
}

// TestSyscallHelpersLeftOut checks that the helpers the package documents as
// left out are refused.
func TestSyscallHelpersLeftOut(t *testing.T) {
	for _, id := range []int32{166, 167, 168} {
		if _, err := New([]Instruction{CallImm(id), Exit()}); !errors.Is(err, bpf.ErrUnknownHelper) {
			t.Errorf("helper %d: New = %v, want ErrUnknownHelper", id, err)
		}
	}
}
