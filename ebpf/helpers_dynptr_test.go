package ebpf

import (
	"bytes"
	"testing"

	"github.com/tehmaze/bpf/ebpf/maps"
)

const dynptrSlot = -16 // the dynptr lives at fp-16 in these programs

// dynptrFromMap makes a local dynptr of size bytes over the value of map 0
// with flags, at fp-16. The map value stays in r6.
func dynptrFromMap(size, flags int32) []Instruction {
	return []Instruction{
		LdMapValue(R6, 0, 0),
		Mov64Reg(R1, R6),
		Mov64Imm(R2, size),
		Mov64Imm(R3, flags),
		Mov64Reg(R4, R10),
		Add64Imm(R4, dynptrSlot),
		CallImm(HelperDynptrFromMem),
	}
}

// dynptrRun runs insns with map 0 holding 64 bytes 0x10, 0x11, ... and
// returns r0 and the map value afterwards.
func dynptrRun(t *testing.T, insns []Instruction, extra ...maps.Map) (uint64, []byte) {
	t.Helper()
	m := maps.NewArray(64, 1)
	val := make([]byte, 64)
	for i := range val {
		val[i] = byte(0x10 + i)
	}
	if err := m.Set(0, val); err != nil {
		t.Fatal(err)
	}
	vm := newTestVM(t, insns, append([]maps.Map{m}, extra...)...)
	ret, err := vm.Run(nil)
	if err != nil {
		t.Fatal(err)
	}
	return ret, append([]byte(nil), m.Get(0)...)
}

func TestDynptrFromMem(t *testing.T) {
	tests := []struct {
		name        string
		size, flags int32
		want        int64
	}{
		{"whole value", 64, 0, 0},
		{"empty", 0, 0, 0},
		{"flags are refused", 64, 1, -22},
		{"size above the limit", 1 << 24, 0, -7},
		{"size limit wins over flags", 1 << 24, 1, -7},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			insns := append(dynptrFromMap(tc.size, tc.flags), Exit())
			ret, _ := dynptrRun(t, insns)
			if int64(ret) != tc.want {
				t.Errorf("returned %d, want %d", int64(ret), tc.want)
			}
		})
	}
}

func TestDynptrRead(t *testing.T) {
	tests := []struct {
		name         string
		size         int32
		flags        int32 // of from_mem
		len, offset  int32
		rflags       int32
		want         int64
		wantFirstDst byte
	}{
		{"in range", 64, 0, 8, 4, 0, 0, 0x14},
		{"to the end", 64, 0, 8, 56, 0, 0, 0x48},
		{"zero length at the end", 64, 0, 0, 64, 0, 0, 0},
		{"one past the end", 64, 0, 8, 57, 0, -7, 0},
		{"offset past the end", 64, 0, 1, 100, 0, -7, 0},
		{"smaller dynptr", 16, 0, 8, 9, 0, -7, 0},
		{"flags are refused", 64, 0, 8, 0, 1, -22, 0},
		{"invalid dynptr", 64, 1, 8, 0, 0, -22, 0},
		{"invalid dynptr, out of range", 64, 1, 8, 100, 0, -22, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			insns := append(dynptrFromMap(tc.size, tc.flags),
				StDW(R10, -32, 0),
				Mov64Reg(R1, R10),
				Add64Imm(R1, -32),
				Mov64Imm(R2, tc.len),
				Mov64Reg(R3, R10),
				Add64Imm(R3, dynptrSlot),
				Mov64Imm(R4, tc.offset),
				Mov64Imm(R5, tc.rflags),
				CallImm(HelperDynptrRead),
				Mov64Reg(R7, R0),
				LdxB(R8, R10, -32),
				StxB(R6, R8, 0), // report the first byte in the map value
				Mov64Reg(R0, R7),
				Exit(),
			)
			ret, val := dynptrRun(t, insns)
			if int64(ret) != tc.want {
				t.Errorf("returned %d, want %d", int64(ret), tc.want)
			}
			if val[0] != tc.wantFirstDst {
				t.Errorf("first byte read = %#x, want %#x", val[0], tc.wantFirstDst)
			}
		})
	}
}

func TestDynptrWrite(t *testing.T) {
	tests := []struct {
		name         string
		size, flags  int32
		offset, len  int32
		wflags       int32
		want         int64
		wantWritten  bool
		wantAtOffset int
	}{
		{"in range", 32, 0, 4, 4, 0, 0, true, 4},
		{"to the end of the dynptr", 32, 0, 28, 4, 0, 0, true, 28},
		{"past the end of the dynptr", 32, 0, 29, 4, 0, -7, false, 0},
		{"flags are refused", 32, 0, 0, 4, 2, -22, false, 0},
		{"invalid dynptr", 32, 1, 0, 4, 0, -22, false, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			insns := append(dynptrFromMap(tc.size, tc.flags),
				StW(R10, -32, 0x55667788),
				Mov64Reg(R1, R10),
				Add64Imm(R1, dynptrSlot),
				Mov64Imm(R2, tc.offset),
				Mov64Reg(R3, R10),
				Add64Imm(R3, -32),
				Mov64Imm(R4, tc.len),
				Mov64Imm(R5, tc.wflags),
				CallImm(HelperDynptrWrite),
				Exit(),
			)
			ret, val := dynptrRun(t, insns)
			if int64(ret) != tc.want {
				t.Errorf("returned %d, want %d", int64(ret), tc.want)
			}
			want := make([]byte, 64)
			for i := range want {
				want[i] = byte(0x10 + i)
			}
			if tc.wantWritten {
				copy(want[tc.wantAtOffset:], []byte{0x88, 0x77, 0x66, 0x55})
			}
			if !bytes.Equal(val, want) {
				t.Errorf("map value = %x, want %x", val, want)
			}
		})
	}
}

func TestDynptrData(t *testing.T) {
	tests := []struct {
		name        string
		size, flags int32
		offset, len int32
		wantNull    bool
	}{
		{"in range", 32, 0, 4, 8, false},
		{"to the end", 32, 0, 24, 8, false},
		{"past the end", 32, 0, 25, 8, true},
		{"offset past the end", 32, 0, 40, 1, true},
		{"invalid dynptr", 32, 1, 0, 8, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Write through the pointer that the helper returns, then
			// report whether it was NULL.
			insns := append(dynptrFromMap(tc.size, tc.flags),
				Mov64Reg(R1, R10),
				Add64Imm(R1, dynptrSlot),
				Mov64Imm(R2, tc.offset),
				Mov64Imm(R3, tc.len),
				CallImm(HelperDynptrData),
				JeqImm(R0, 0, 2),
				StB(R0, 0, 0xee),
				Mov64Imm(R0, 1),
				Exit(),
			)
			// The JEQ above skips the store and the mov, leaving r0 = 0.
			ret, val := dynptrRun(t, insns)
			if (ret == 0) != tc.wantNull {
				t.Errorf("NULL = %v, want %v", ret == 0, tc.wantNull)
			}
			if !tc.wantNull && val[tc.offset] != 0xee {
				t.Errorf("byte %d = %#x, want 0xee", tc.offset, val[tc.offset])
			}
			if tc.wantNull && bytes.Contains(val, []byte{0xee}) {
				t.Errorf("the map value changed: %x", val)
			}
		})
	}
}

func TestDynptrRingbuf(t *testing.T) {
	// reserve 8 bytes, write 0x1234 into them, and finish with release.
	prog := func(size, flags int32, release int32) []Instruction {
		insns := []Instruction{
			LdMapFD(R1, 1),
			Mov64Imm(R2, size),
			Mov64Imm(R3, flags),
			Mov64Reg(R4, R10),
			Add64Imm(R4, dynptrSlot),
			CallImm(HelperRingbufReserveDynptr),
			Mov64Reg(R7, R0),
			JneImm(R7, 0, 9),
			StDW(R10, -32, 0x1234),
			Mov64Reg(R1, R10),
			Add64Imm(R1, dynptrSlot),
			Mov64Imm(R2, 0),
			Mov64Reg(R3, R10),
			Add64Imm(R3, -32),
			Mov64Imm(R4, 8),
			Mov64Imm(R5, 0),
			CallImm(HelperDynptrWrite),
		}
		// Whether or not the reservation worked, release (a no-op for an
		// invalid dynptr) and return r7.
		insns = append(insns,
			Mov64Reg(R1, R10),
			Add64Imm(R1, dynptrSlot),
			Mov64Imm(R2, 0),
			CallImm(release),
			Mov64Reg(R0, R7),
			Exit(),
		)
		return insns
	}
	// JneImm above jumps over the write (9 instructions) to the release.
	tests := []struct {
		name string
		prog []Instruction
		ret  int64
		recs [][]byte
	}{
		{"submit", prog(8, 0, HelperRingbufSubmitDynptr), 0, [][]byte{rbU64(0x1234)}},
		{"discard", prog(8, 0, HelperRingbufDiscardDynptr), 0, nil},
		{"flags are refused", prog(8, 1, HelperRingbufSubmitDynptr), -22, nil},
		{"larger than the ring", prog(5000, 0, HelperRingbufSubmitDynptr), -22, nil},
		{"larger than a dynptr", prog(1<<24, 0, HelperRingbufSubmitDynptr), -7, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rb := newTestRing(t, 4096)
			ret, _ := dynptrRun(t, tc.prog, rb)
			if int64(ret) != tc.ret {
				t.Errorf("returned %d, want %d", int64(ret), tc.ret)
			}
			got := records(rb)
			if len(got) != len(tc.recs) {
				t.Fatalf("records %v, want %v", got, tc.recs)
			}
			for i := range got {
				if !bytes.Equal(got[i], tc.recs[i]) {
					t.Errorf("record %d = %v, want %v", i, got[i], tc.recs[i])
				}
			}
		})
	}
}

func TestDynptrReleaseOfLocalFails(t *testing.T) {
	insns := append(dynptrFromMap(8, 0),
		Mov64Reg(R1, R10),
		Add64Imm(R1, dynptrSlot),
		Mov64Imm(R2, 0),
		CallImm(HelperRingbufSubmitDynptr),
		Exit(),
	)
	m := maps.NewArray(64, 1)
	vm := newTestVM(t, insns, m)
	if _, err := vm.Run(nil); err == nil {
		t.Fatal("submitting a local dynptr as a ring buffer record succeeded")
	}
}
