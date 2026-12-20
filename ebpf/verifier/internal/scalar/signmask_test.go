package scalar

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
)

func TestALUMaskOfSignBits(t *testing.T) {
	// A value that an arithmetic shift left as all zeros or all ones.
	signs := signedRange(-1, 0)
	r := ALU(ebpf.ALUAnd, signs, sconst(-134), true)
	if r.SMin != -134 || r.SMax != 0 {
		t.Errorf("sign & -134 = [%d, %d], want [-134, 0] (%v)", r.SMin, r.SMax, r)
	}
	r = ALU(ebpf.ALUOr, signs, sconst(134), true)
	if r.SMin != -1 || r.SMax != 134 {
		t.Errorf("sign | 134 = [%d, %d], want [-1, 134] (%v)", r.SMin, r.SMax, r)
	}
	r = ALU(ebpf.ALUAnd, signedRange32(-1, 0), sconst(-134), false)
	if r.S32Min != -134 || r.S32Max != 0 {
		t.Errorf("32-bit sign & -134 = [%d, %d], want [-134, 0] (%v)", r.S32Min, r.S32Max, r)
	}
	// A wider range gives nothing.
	r = ALU(ebpf.ALUAnd, signedRange(-2, 0), sconst(-134), true)
	if r.SMin == -134 {
		t.Errorf("a range wider than the sign bits was narrowed: %v", r)
	}
}
