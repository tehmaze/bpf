package fields

import "testing"

func TestReserved(t *testing.T) {
	for _, c := range []struct {
		name    string
		op, src uint8
		off     int16
		want    Set
		msg     string
	}{
		{"exit", 0x95, 0, 0, Dst | Src | Imm, "BPF_EXIT uses reserved fields"},
		{"goto", 0x05, 0, 0, Dst | Src | Imm, "BPF_JA uses reserved fields"},
		{"gotol", 0x06, 0, 0, Dst | Src | Off, "BPF_JA uses reserved fields"},
		{"gotox", 0x0d, 0, 0, Src | Off | Imm, "BPF_JA|BPF_X uses reserved fields"},
		{"may_goto", 0xe5, 0, 0, Dst | Src | Imm, "BPF_JCOND uses reserved fields"},
		{"helper call", 0x85, 0, 0, Dst | Off, "BPF_CALL uses reserved fields"},
		{"kfunc call", 0x85, 2, 0, Dst, "BPF_CALL uses reserved fields"},
		{"jump on a number", 0x15, 0, 0, Src, "BPF_JMP/JMP32 uses reserved fields"},
		{"jump on a register", 0x1d, 0, 0, Imm, "BPF_JMP/JMP32 uses reserved fields"},
		{"32-bit jump on a register", 0x1e, 0, 0, Imm, "BPF_JMP/JMP32 uses reserved fields"},
		{"add a number", 0x07, 0, 0, Src | Off, "BPF_ALU uses reserved fields"},
		{"add a register", 0x0f, 0, 0, Imm | Off, "BPF_ALU uses reserved fields"},
		{"divide by a number", 0x37, 0, 1, Src, "BPF_ALU uses reserved fields"},
		{"divide by a register", 0x3f, 0, 1, Imm, "BPF_ALU uses reserved fields"},
		{"negate", 0x87, 0, 0, Src | Off | Imm, "BPF_NEG uses reserved fields"},
		{"swap bytes", 0xdc, 0, 0, Src | Off, "BPF_END uses reserved fields"},
		{"move a number", 0xb7, 0, 0, Src | Off, "BPF_MOV uses reserved fields"},
		{"move a register", 0xbf, 0, 8, Imm, "BPF_MOV uses reserved fields"},
		{"move a word with offset 1", 0xbc, 0, 1, Imm, "BPF_MOV uses reserved fields"},
		{"address space cast", 0xbf, 0, 1, 0, "BPF_MOV uses reserved fields"},
		{"load", 0x79, 0, 0, Imm, "BPF_LDX uses reserved fields"},
		{"store a register", 0x7b, 0, 0, Imm, "BPF_STX uses reserved fields"},
		{"atomic", 0xdb, 0, 0, 0, "BPF_STX uses reserved fields"},
		{"store a number", 0x7a, 0, 0, Src, "BPF_ST uses reserved fields"},
		{"load a number", 0x18, 0, 0, Off, "BPF_LD_IMM64 uses reserved fields"},
		{"packet load", 0x20, 0, 0, Dst | Src | Off, "BPF_LD_[ABS|IND] uses reserved fields"},
		{"indexed packet load", 0x40, 0, 0, Dst | Off, "BPF_LD_[ABS|IND] uses reserved fields"},
	} {
		if got := Reserved(c.op, c.src, c.off); got != c.want {
			t.Errorf("%s: Reserved = %04b, want %04b", c.name, got, c.want)
		}
		if got := Message(c.op); got != c.msg {
			t.Errorf("%s: Message = %q, want %q", c.name, got, c.msg)
		}
	}
}

func TestUsed(t *testing.T) {
	if got := Used(0x95, 0, 1, 5, 0); got != Src {
		t.Errorf("exit with a source and an offset: Used = %04b, want the source", got)
	}
	if got := Used(0x07, 3, 0, 0, 9); got != 0 {
		t.Errorf("add a number: Used = %04b, want none", got)
	}
}
