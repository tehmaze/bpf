package ebpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
)

func TestDecodeNibbleOrder(t *testing.T) {
	// r1 = r2 is 0xbf with dst=1, src=2.
	le := []byte{0xbf, 0x21, 0, 0, 0, 0, 0, 0}
	be := []byte{0xbf, 0x12, 0, 0, 0, 0, 0, 0}
	want := Instruction{Op: 0xbf, Dst: R1, Src: R2}
	for _, tc := range []struct {
		name  string
		in    []byte
		order binary.ByteOrder
	}{{"little", le, binary.LittleEndian}, {"big", be, binary.BigEndian}} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Decode(tc.in, tc.order)
			if err != nil {
				t.Fatal(err)
			}
			if len(p) != 1 || p[0] != want {
				t.Fatalf("got %+v, want %+v", p, want)
			}
			if p[0].String() != "r1 = r2" {
				t.Errorf("String() = %q", p[0].String())
			}
			out, err := Encode(p, tc.order)
			if err != nil || !bytes.Equal(out, tc.in) {
				t.Errorf("Encode = %x, %v; want %x", out, err, tc.in)
			}
		})
	}
}

func TestDecodeFieldOrder(t *testing.T) {
	// if r10 s> -2 goto -3 : op 0x65, dst 10, off -3, imm -2
	le := []byte{0x65, 0x0a, 0xfd, 0xff, 0xfe, 0xff, 0xff, 0xff}
	be := []byte{0x65, 0xa0, 0xff, 0xfd, 0xff, 0xff, 0xff, 0xfe}
	for _, tc := range []struct {
		in    []byte
		order binary.ByteOrder
	}{{le, binary.LittleEndian}, {be, binary.BigEndian}} {
		p, err := Decode(tc.in, tc.order)
		if err != nil {
			t.Fatal(err)
		}
		want := Instruction{Op: 0x65, Dst: RFP, Off: -3, Imm: -2}
		if p[0] != want {
			t.Errorf("got %+v, want %+v", p[0], want)
		}
		if got := p[0].String(); got != "if r10 s> -0x2 goto -0x3" {
			t.Errorf("String() = %q", got)
		}
	}
}

func TestLdImm64(t *testing.T) {
	le := []byte{0x18, 0x01, 0, 0, 0x88, 0x77, 0x66, 0x55, 0, 0, 0, 0, 0x44, 0x33, 0x22, 0x11}
	be := []byte{0x18, 0x10, 0, 0, 0x55, 0x66, 0x77, 0x88, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44}
	for _, tc := range []struct {
		in    []byte
		order binary.ByteOrder
	}{{le, binary.LittleEndian}, {be, binary.BigEndian}} {
		p, err := Decode(tc.in, tc.order)
		if err != nil {
			t.Fatal(err)
		}
		if len(p) != 1 || p[0].Imm64 != 0x1122334455667788 || p[0].Dst != R1 || p[0].Slots() != 2 {
			t.Fatalf("got %+v", p)
		}
		if got := p[0].String(); got != "r1 = 0x1122334455667788 ll" {
			t.Errorf("String() = %q", got)
		}
		out, err := Encode(p, tc.order)
		if err != nil || !bytes.Equal(out, tc.in) {
			t.Errorf("Encode = %x, %v", out, err)
		}
	}
}

func TestLdImm64Errors(t *testing.T) {
	first := []byte{0x18, 0x01, 0, 0, 1, 0, 0, 0}
	cat := func(second ...byte) []byte {
		return append(append([]byte{}, 0xb7, 0, 0, 0, 0, 0, 0, 0), append(first, second...)...)
	}
	for _, tc := range []struct {
		name string
		in   []byte
		pc   int
	}{
		{"truncated", cat(), 1},
		{"second op", cat(1, 0, 0, 0, 0, 0, 0, 0), 1},
		{"second regs", cat(0, 1, 0, 0, 0, 0, 0, 0), 1},
		{"second off", cat(0, 0, 1, 0, 0, 0, 0, 0), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Decode(tc.in, binary.LittleEndian)
			var ie *bpf.InstructionError
			if !errors.As(err, &ie) || ie.PC != tc.pc || !errors.Is(err, bpf.ErrInvalidInstruction) {
				t.Fatalf("err = %v, want InstructionError{PC:%d} wrapping ErrInvalidInstruction", err, tc.pc)
			}
		})
	}
	if _, err := Decode(make([]byte, 7), binary.LittleEndian); !errors.Is(err, bpf.ErrShortBuffer) {
		t.Errorf("odd length: err = %v, want ErrShortBuffer", err)
	}
	if p, err := Decode(nil, binary.LittleEndian); err != nil || len(p) != 0 {
		t.Errorf("empty: %v, %v", p, err)
	}
}

func TestEncodeBadRegister(t *testing.T) {
	_, err := Encode([]Instruction{{Op: OpExit}, {Op: 0xbf, Dst: 16}}, binary.LittleEndian)
	var ie *bpf.InstructionError
	if !errors.As(err, &ie) || ie.PC != 1 || !errors.Is(err, bpf.ErrInvalidInstruction) {
		t.Fatalf("err = %v", err)
	}
}

func TestString(t *testing.T) {
	// Expected text verified against llvm-mc --disassemble --print-imm-hex
	// (LLVM 23, -mcpu=v4), which shares llvm-objdump's instruction printer.
	atomic := func(sz Opcode, op AtomicOp) Instruction {
		return Instruction{Op: Opcode(ClassSTX) | Opcode(ModeATOMIC) | sz, Dst: R1, Src: R2, Off: 4, Imm: int32(op)}
	}
	dw, w := Opcode(SizeDW), Opcode(SizeW)
	tests := []struct {
		ins  Instruction
		want string
	}{
		{Instruction{Op: 0xb7, Dst: R0}, "r0 = 0x0"},
		{Instruction{Op: 0xb7, Dst: R1, Imm: -5}, "r1 = -0x5"},
		{Instruction{Op: 0xb4, Dst: R1, Imm: -1}, "w1 = -0x1"},
		{Instruction{Op: 0x0c, Dst: R1, Src: R2}, "w1 += w2"},
		{Instruction{Op: 0x07, Dst: R1, Imm: -1}, "r1 += -0x1"},
		{Instruction{Op: 0x87, Dst: R1}, "r1 = -r1"},
		{Instruction{Op: 0x84, Dst: R1}, "w1 = -w1"},
		{Instruction{Op: 0x3f, Dst: R1, Src: R2, Off: 1}, "r1 s/= r2"},
		{Instruction{Op: 0x9c, Dst: R1, Src: R2, Off: 1}, "w1 s%= w2"},
		{Instruction{Op: 0x9f, Dst: R1, Src: R2}, "r1 %= r2"},
		{Instruction{Op: 0xc7, Dst: R1, Imm: 3}, "r1 s>>= 0x3"},
		{Instruction{Op: 0xbf, Dst: R1, Src: R2, Off: 8}, "r1 = (s8)r2"},
		{Instruction{Op: 0xbf, Dst: R1, Src: R2, Off: 32}, "r1 = (s32)r2"},
		{Instruction{Op: 0xbc, Dst: R1, Src: R2, Off: 16}, "w1 = (s16)w2"},
		{Instruction{Op: 0xd4, Dst: R1, Imm: 16}, "r1 = le16 r1"},
		{Instruction{Op: 0xdc, Dst: R1, Imm: 64}, "r1 = be64 r1"},
		{Instruction{Op: 0xd7, Dst: R1, Imm: 32}, "r1 = bswap32 r1"},
		{Instruction{Op: 0x15, Dst: R1, Off: 2, Imm: 5}, "if r1 == 0x5 goto +0x2"},
		{Instruction{Op: 0x25, Dst: R1, Off: 3, Imm: 5}, "if r1 > 0x5 goto +0x3"},
		{Instruction{Op: 0xce, Dst: R1, Src: R2, Off: -2}, "if w1 s< w2 goto -0x2"},
		{Instruction{Op: 0x45, Dst: R1, Src: R2, Off: 2}, "if r1 & 0x0 goto +0x2"},
		{Instruction{Op: 0x05, Off: 3}, "goto +0x3"},
		{Instruction{Op: 0x05, Off: -3}, "goto -0x3"},
		{Instruction{Op: OpGotol, Imm: 5}, "gotol +0x5"},
		{Instruction{Op: OpGotol, Imm: -5, Off: 7}, "gotol -0x5"},
		{Instruction{Op: OpCall, Imm: 7}, "call 0x7"},
		{Instruction{Op: OpCall, Src: CallPseudo, Imm: -1}, "call -0x1"},
		{Instruction{Op: OpCall, Src: CallKfunc, Imm: 0x1234}, "call 0x1234"},
		{Instruction{Op: OpExit}, "exit"},
		{Instruction{Op: 0x61, Dst: R0, Src: R1, Off: 4}, "w0 = *(u32 *)(r1 + 0x4)"},
		{Instruction{Op: 0x79, Dst: R0, Src: RFP, Off: -8}, "r0 = *(u64 *)(r10 - 0x8)"},
		{Instruction{Op: 0x71, Dst: R3, Src: R1}, "w3 = *(u8 *)(r1 + 0x0)"},
		{Instruction{Op: 0x91, Dst: R1, Src: R2, Off: 4}, "r1 = *(s8 *)(r2 + 0x4)"},
		{Instruction{Op: 0x89, Dst: R1, Src: R2, Off: 4}, "r1 = *(s16 *)(r2 + 0x4)"},
		{Instruction{Op: 0x81, Dst: R1, Src: R2, Off: 4}, "r1 = *(s32 *)(r2 + 0x4)"},
		{Instruction{Op: 0x63, Dst: R1, Src: R2, Off: 4}, "*(u32 *)(r1 + 0x4) = w2"},
		{Instruction{Op: 0x7b, Dst: RFP, Src: R2, Off: -8}, "*(u64 *)(r10 - 0x8) = r2"},
		{Instruction{Op: 0x62, Dst: R1, Off: 4, Imm: -1}, "*(u32 *)(r1 + 0x4) = -0x1"},
		{Instruction{Op: 0x72, Dst: R1, Off: 4, Imm: 5}, "*(u8 *)(r1 + 0x4) = 0x5"},
		{Instruction{Op: 0x20, Imm: 0x10}, "r0 = *(u32 *)skb[0x10]"},
		{Instruction{Op: 0x28, Imm: -4}, "r0 = *(u16 *)skb[-0x4]"},
		{Instruction{Op: 0x50, Src: R6, Imm: 9}, "r0 = *(u8 *)skb[r6]"},
		{Instruction{Op: OpLdImm64, Dst: R1, Imm64: 0xffffffffffffffff}, "r1 = -0x1 ll"},
		{Instruction{Op: OpLdImm64, Dst: R1, Imm64: 1 << 63}, "r1 = -0x8000000000000000 ll"},
		{Instruction{Op: OpLdImm64, Dst: R1, Imm64: 0xffffffff00000005}, "r1 = -0xfffffffb ll"},
		{Instruction{Op: OpLdImm64, Dst: R1, Src: PseudoMapFD, Imm: 5, Imm64: 5}, "ld_pseudo\tr1, 0x1, 0x5"},
		{Instruction{Op: OpLdImm64, Dst: R1, Src: PseudoMapIdxValue, Imm: 0x55667788}, "ld_pseudo\tr1, 0x6, 0x55667788"},
		{atomic(dw, AtomicAdd), "lock *(u64 *)(r1 + 0x4) += r2"},
		{atomic(w, AtomicOr), "lock *(u32 *)(r1 + 0x4) |= w2"},
		{atomic(dw, AtomicAnd), "lock *(u64 *)(r1 + 0x4) &= r2"},
		{atomic(w, AtomicXor), "lock *(u32 *)(r1 + 0x4) ^= w2"},
		{atomic(dw, AtomicAdd|AtomicFetch), "r2 = atomic_fetch_add((u64 *)(r1 + 0x4), r2)"},
		{atomic(w, AtomicOr|AtomicFetch), "w2 = atomic_fetch_or((u32 *)(r1 + 0x4), w2)"},
		{atomic(dw, AtomicAnd|AtomicFetch), "r2 = atomic_fetch_and((u64 *)(r1 + 0x4), r2)"},
		{atomic(w, AtomicXor|AtomicFetch), "w2 = atomic_fetch_xor((u32 *)(r1 + 0x4), w2)"},
		{atomic(dw, AtomicXchg), "r2 = xchg_64(r1 + 0x4, r2)"},
		{atomic(w, AtomicXchg), "w2 = xchg32_32(r1 + 0x4, w2)"},
		{atomic(dw, AtomicCmpXchg), "r0 = cmpxchg_64(r1 + 0x4, r0, r2)"},
		{atomic(w, AtomicCmpXchg), "w0 = cmpxchg32_32(r1 + 0x4, w0, w2)"},
	}
	for _, tc := range tests {
		if got := tc.ins.String(); got != tc.want {
			t.Errorf("%+v: String() = %q, want %q", tc.ins, got, tc.want)
		}
	}
}

func TestStringInvalid(t *testing.T) {
	for _, ins := range []Instruction{
		{Op: 0xdf, Dst: R1, Imm: 16}, // ALU64 END with X
		{Op: 0xd4, Dst: R1, Imm: 8},  // bad width
		{Op: 0xe3},                   // STX with undefined mode
		{Op: 0xcb, Dst: R1, Src: R2}, // atomic with 16-bit size
	} {
		if s := ins.String(); s == "" || s[0] != '<' {
			t.Errorf("%+v: String() = %q, want <invalid ...>", ins, s)
		}
	}
}

func TestOpcodeAccessors(t *testing.T) {
	o := Opcode(0xdb) // STX | DW | ATOMIC
	if o.Class() != ClassSTX || o.Size() != SizeDW || o.Mode() != ModeATOMIC || !o.IsLoadStore() {
		t.Errorf("0xdb: %v %v %v", o.Class(), o.Size(), o.Mode())
	}
	o = 0x3d // JMP | X | JGE
	if o.Class() != ClassJMP || o.Source() != SourceX || o.JumpOp() != JumpGE || !o.IsJump() {
		t.Errorf("0x3d accessors wrong")
	}
	if Opcode(0xbc).ALUOp() != ALUMov || !Opcode(0xbc).IsALU() || SizeH.Bytes() != 2 {
		t.Errorf("alu accessors wrong")
	}
}

func FuzzRoundTrip(f *testing.F) {
	f.Add([]byte{0xb7, 0, 0, 0, 0, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0}, true)
	f.Add([]byte{0x18, 0x01, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0, 5, 6, 7, 8}, false)
	f.Add([]byte{0xbf, 0xf1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, true)
	f.Fuzz(func(t *testing.T, b []byte, little bool) {
		var order binary.ByteOrder = binary.BigEndian
		if little {
			order = binary.LittleEndian
		}
		p, err := Decode(b, order)
		if err != nil {
			return
		}
		out, err := Encode(p, order)
		if err != nil {
			t.Fatalf("Encode of decoded program: %v", err)
		}
		if !bytes.Equal(out, b) {
			t.Fatalf("round trip differs:\n in  %x\n out %x", b, out)
		}
		for _, ins := range p {
			_ = ins.String() // must not panic
		}
	})
}
