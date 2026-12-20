package ciliumebpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
)

const clangDir = "../testdata/clang"

// cmpInstruction compares the parts of a cilium instruction that matter for
// the encoding, ignoring metadata.
func cmpInstruction(a, b asm.Instruction) bool {
	return a.OpCode == b.OpCode && a.Dst == b.Dst && a.Src == b.Src &&
		a.Offset == b.Offset && a.Constant == b.Constant
}

func byteOrder(t *testing.T, name string) binary.ByteOrder {
	t.Helper()
	switch {
	case strings.Contains(name, ".bpfel."):
		return binary.LittleEndian
	case strings.Contains(name, ".bpfeb."):
		return binary.BigEndian
	}
	t.Fatalf("%s: cannot tell the byte order", name)
	return nil
}

// roundTrip checks both directions for raw bytecode b: ours -> cilium must
// match what cilium reads from the bytes, and cilium -> ours must match what
// we decode.
func roundTrip(t *testing.T, b []byte, order binary.ByteOrder) {
	t.Helper()

	ours, err := ebpf.Decode(b, order)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	theirs, err := asm.AppendInstructions(nil, bytes.NewReader(b), order, "linux")
	if err != nil {
		t.Fatalf("cilium Unmarshal: %v", err)
	}

	// ours -> cilium.
	conv, err := ToInstructions(ours)
	if err != nil {
		t.Fatalf("ToInstructions: %v", err)
	}
	if len(conv) != len(theirs) {
		t.Fatalf("ToInstructions: %d instructions, cilium reads %d", len(conv), len(theirs))
	}
	for i := range conv {
		if !cmpInstruction(conv[i], theirs[i]) {
			t.Fatalf("ToInstructions: instruction %d is %+v, cilium reads %+v", i, conv[i], theirs[i])
		}
	}

	// cilium -> ours.
	back, err := FromInstructions(theirs)
	if err != nil {
		t.Fatalf("FromInstructions: %v", err)
	}
	if len(back) != len(ours) {
		t.Fatalf("FromInstructions: %d instructions, Decode gives %d", len(back), len(ours))
	}
	for i := range back {
		if back[i] != ours[i] {
			t.Fatalf("FromInstructions: instruction %d is %+v, Decode gives %+v", i, back[i], ours[i])
		}
	}

	// Marshalling must reproduce the bytes. cilium refuses Linux helper
	// calls on other operating systems, which the checks above cover.
	var buf bytes.Buffer
	if err := conv.Marshal(&buf, order); err != nil {
		if runtime.GOOS != "linux" && errors.Is(err, cebpf.ErrNotSupported) {
			return
		}
		t.Fatalf("cilium Marshal: %v", err)
	}
	if !bytes.Equal(buf.Bytes(), b) {
		t.Fatalf("cilium Marshal of the converted program differs from the input\n got % x\nwant % x", buf.Bytes(), b)
	}
}

func TestClangFixtures(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(clangDir, "*.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatalf("no fixtures in %s", clangDir)
	}
	for _, file := range files {
		name := filepath.Base(file)
		t.Run(strings.TrimSuffix(name, ".bin"), func(t *testing.T) {
			b, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			roundTrip(t, b, byteOrder(t, name))
		})
	}
}

// slot builds one raw little-endian instruction slot.
func slot(op byte, dst, src byte, off int16, imm int32) []byte {
	b := make([]byte, 8)
	b[0] = op
	b[1] = dst | src<<4
	binary.LittleEndian.PutUint16(b[2:], uint16(off))
	binary.LittleEndian.PutUint32(b[4:], uint32(imm))
	return b
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// TestEncodings covers encodings that clang does not emit.
func TestEncodings(t *testing.T) {
	ldimm := func(dst, src byte, v uint64) []byte {
		return cat(slot(0x18, dst, src, 0, int32(uint32(v))), slot(0, 0, 0, 0, int32(uint32(v>>32))))
	}
	tests := []struct {
		name string
		code []byte
	}{
		{"gotol", slot(0x06, 0, 0, 0, -3)},
		{"gotol forward", slot(0x06, 0, 0, 0, 0x12345)},
		{"call helper", slot(0x85, 0, 0, 0, 7)},
		{"call pseudo", slot(0x85, 0, 1, 0, -12)},
		{"call kfunc", slot(0x85, 0, 2, 0, 0x1234)},
		{"call kfunc with btf fd offset", slot(0x85, 0, 2, 3, 0x1234)},
		{"ldimm64 plain", ldimm(1, 0, 0xfedcba9876543210)},
		{"ldimm64 negative", ldimm(1, 0, ^uint64(0))},
		{"ldimm64 map fd", ldimm(1, 1, 5)},
		{"ldimm64 map value", ldimm(2, 2, 7|16<<32)},
		{"ldimm64 btf id", ldimm(3, 3, 0x2a)},
		{"ldimm64 func", ldimm(4, 4, 9)},
		{"ldimm64 map idx", ldimm(5, 5, 2)},
		{"ldimm64 map idx value", ldimm(6, 6, 2|8<<32)},
		{"ldimm64 unknown source", ldimm(6, 9, 1)},
		{"may_goto", slot(0xe5, 0, 0, 4, 0)},
		{"may_goto src", slot(0xe5, 0, 1, -4, 0)},
		{"gotox", slot(0x0d, 3, 0, 0, 0)},
		{"sdiv64 reg", slot(0x3f, 1, 2, 1, 0)},
		{"sdiv64 imm", slot(0x37, 1, 0, 1, 10)},
		{"sdiv32 reg", slot(0x3c, 1, 2, 1, 0)},
		{"smod64 reg", slot(0x9f, 1, 2, 1, 0)},
		{"smod32 imm", slot(0x94, 1, 0, 1, 10)},
		{"div64 reg", slot(0x3f, 1, 2, 0, 0)},
		{"mov64 movsx8", slot(0xbf, 1, 2, 8, 0)},
		{"mov64 movsx16", slot(0xbf, 1, 2, 16, 0)},
		{"mov64 movsx32", slot(0xbf, 1, 2, 32, 0)},
		{"mov32 movsx8", slot(0xbc, 1, 2, 8, 0)},
		{"mov32 movsx16", slot(0xbc, 1, 2, 16, 0)},
		{"mov64 imm", slot(0xb7, 1, 0, 0, -1)},
		{"ldxsw", slot(0x81|0x18, 1, 2, -8, 0)},
		{"ldxsb", slot(0x81|0x10, 1, 2, 8, 0)},
		{"ldxsh", slot(0x81|0x08, 1, 2, 2, 0)},
		{"jmp32 movsx", slot(0xbe, 1, 2, 8, 0)},
		{"bswap", slot(0xd7, 1, 0, 0, 32)},
		{"be16", slot(0xdc, 1, 0, 0, 16)},
		{"atomic add64", slot(0xdb, 1, 2, 4, 0x00)},
		{"atomic fetch add32", slot(0xc3, 1, 2, 4, 0x01)},
		{"atomic fetch or64", slot(0xdb, 1, 2, 4, 0x41)},
		{"atomic and64", slot(0xdb, 1, 2, 4, 0x50)},
		{"atomic fetch xor32", slot(0xc3, 1, 2, 4, 0xa1)},
		{"atomic xchg64", slot(0xdb, 1, 2, 4, 0xe1)},
		{"atomic cmpxchg64", slot(0xdb, 1, 2, 4, 0xf1)},
		{"load acquire", slot(0xd3, 1, 2, 4, 0x100)},
		{"store release", slot(0xd3, 1, 2, 4, 0x110)},
		{"exit", slot(0x95, 0, 0, 0, 0)},
		{"unknown opcode", slot(0x00, 1, 2, 3, 4)},
		{"ld abs", slot(0x20, 0, 0, 0, 14)},
		{"ld ind", slot(0x40, 0, 3, 0, 2)},
		{"st imm", slot(0x7a, 10, 0, -8, 0x7fffffff)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			roundTrip(t, tt.code, binary.LittleEndian)
		})
	}

	t.Run("negative helper placeholder", func(t *testing.T) {
		// cilium reads a negative helper constant as is but cannot marshal
		// it, so only the conversion is checked.
		ours := []ebpf.Instruction{{Op: ebpf.OpCall, Imm: -1}}
		conv, err := ToInstructions(ours)
		if err != nil || conv[0].Constant != -1 {
			t.Fatalf("ToInstructions = %+v, %v", conv, err)
		}
		back, err := FromInstructions(conv)
		if err != nil || back[0] != ours[0] {
			t.Fatalf("FromInstructions = %+v, %v", back, err)
		}
	})

	t.Run("big endian", func(t *testing.T) {
		b := []byte{
			0x18, 0x12, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44,
			0x00, 0x00, 0x00, 0x00, 0x55, 0x66, 0x77, 0x88,
			0x3f, 0x12, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
			0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		}
		roundTrip(t, b, binary.BigEndian)
	})
}

func TestFromInstructionsReferences(t *testing.T) {
	insns := asm.Instructions{
		asm.Mov.Imm(asm.R1, 1).WithSymbol("main"),
		asm.LoadMapPtr(asm.R2, 0).WithReference("counters"),
		asm.LoadMapValue(asm.R3, 0, 0).WithReference(".data"),
		asm.Call.Label("helper"),
		asm.JEq.Imm(asm.R0, 0, "out"),
		asm.LoadImm(asm.R4, 0, asm.DWord).WithReference("helper"),
		asm.Mov.Imm(asm.R0, 1),
		asm.Return().WithSymbol("out"),
		asm.Mov.Imm(asm.R0, 2).WithSymbol("helper"),
		asm.Return(),
	}
	// asm.LoadMapValue has its offset in the upper half.
	insns[2].Constant = 16 << 32
	insns[2].Src = asm.PseudoMapValue
	insns[5].Src, insns[5].Constant = asm.PseudoFunc, -1

	got, err := FromInstructions(insns, MapIndex(func(name string) (int, bool) {
		idx, ok := map[string]int{"counters": 3, ".data": 4}[name]
		return idx, ok
	}))
	if err != nil {
		t.Fatal(err)
	}

	// Raw slots: 0 mov, 1-2 map ptr, 3-4 map value, 5 call, 6 jeq,
	// 7-8 func ptr, 9 mov, 10 exit(out), 11 mov(helper), 12 exit.
	want := map[int]ebpf.Instruction{
		1: {Op: ebpf.OpLdImm64, Dst: ebpf.R2, Src: ebpf.PseudoMapFD, Imm: 3, Imm64: 3},
		3: {Op: ebpf.OpLdImm64, Dst: ebpf.R3, Src: ebpf.PseudoMapValue, Imm: 4, Imm64: 16<<32 | 4},
	}
	if len(got) != 10 {
		t.Fatalf("got %d instructions", len(got))
	}
	if got[1] != want[1] {
		t.Errorf("map ptr = %+v, want %+v", got[1], want[1])
	}
	if got[2] != want[3] {
		t.Errorf("map value = %+v, want %+v", got[2], want[3])
	}
	if c := got[3]; c.Op != ebpf.OpCall || c.Src != ebpf.CallPseudo || c.Imm != 11-5-1 {
		t.Errorf("call = %+v, want imm %d", c, 11-5-1)
	}
	if j := got[4]; j.Off != 10-6-1 {
		t.Errorf("jeq offset = %d, want %d", j.Off, 10-6-1)
	}
	if f := got[5]; f.Imm != 11-7-1 || f.Imm64 != 11-7-1 {
		t.Errorf("func ptr = %+v, want imm %d", f, 11-7-1)
	}

	t.Run("agrees with cilium marshal", func(t *testing.T) {
		// cilium resolves function references relative to the first slot of
		// the instruction, for function pointers as for calls. The map
		// loads are left out: marshalling keeps their placeholder.
		var buf bytes.Buffer
		if err := insns.Marshal(&buf, binary.LittleEndian); err != nil {
			t.Fatal(err)
		}
		raw, err := ebpf.Decode(buf.Bytes(), binary.LittleEndian)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range []int{3, 4, 5} {
			if raw[i].Imm != got[i].Imm || raw[i].Off != got[i].Off || raw[i].Imm64 != got[i].Imm64 {
				t.Errorf("instruction %d: cilium marshals %+v, converted %+v", i, raw[i], got[i])
			}
		}
	})

	t.Run("no MapIndex", func(t *testing.T) {
		_, err := FromInstructions(insns)
		if !errors.Is(err, ErrUnresolved) {
			t.Fatalf("err = %v, want ErrUnresolved", err)
		}
		var ie *bpf.InstructionError
		if !errors.As(err, &ie) || ie.PC != 1 {
			t.Fatalf("err = %v, want an InstructionError at slot 1", err)
		}
	})

	t.Run("unknown map", func(t *testing.T) {
		_, err := FromInstructions(insns, MapIndex(func(string) (int, bool) { return 0, false }))
		if !errors.Is(err, ErrUnresolved) {
			t.Fatalf("err = %v, want ErrUnresolved", err)
		}
	})

	t.Run("unknown function", func(t *testing.T) {
		_, err := FromInstructions(asm.Instructions{asm.Call.Label("nowhere"), asm.Return()})
		if !errors.Is(err, ErrUnresolved) {
			t.Fatalf("err = %v, want ErrUnresolved", err)
		}
	})
}

func TestConversionErrors(t *testing.T) {
	t.Run("to atomic immediate", func(t *testing.T) {
		_, err := ToInstructions([]ebpf.Instruction{{Op: 0xdb, Dst: 1, Src: 2, Imm: 0x200}})
		if !errors.Is(err, ErrUnconvertible) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("to helper", func(t *testing.T) {
		_, err := ToInstructions([]ebpf.Instruction{{Op: ebpf.OpCall, Imm: 1 << 28}})
		if !errors.Is(err, ErrUnconvertible) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("to register", func(t *testing.T) {
		_, err := ToInstructions([]ebpf.Instruction{{Op: ebpf.OpExit, Dst: 16}})
		if !errors.Is(err, ErrUnconvertible) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("from constant", func(t *testing.T) {
		_, err := FromInstructions(asm.Instructions{{OpCode: 0xb7, Dst: asm.R1, Constant: 1 << 40}})
		if !errors.Is(err, ErrUnconvertible) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("from sdiv with offset", func(t *testing.T) {
		ins := asm.Instruction{OpCode: asm.OpCode(0x3f).SetALUOp(asm.SDiv), Dst: asm.R1, Src: asm.R2, Offset: 1}
		_, err := FromInstructions(asm.Instructions{ins})
		if !errors.Is(err, ErrUnconvertible) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("from windows helper", func(t *testing.T) {
		_, err := FromInstructions(asm.Instructions{{OpCode: 0x85, Constant: 1 << 28}})
		if !errors.Is(err, ErrUnconvertible) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("from cilium dsl", func(t *testing.T) {
		insns := asm.Instructions{
			asm.Mov.Imm(asm.R0, 1),
			asm.FnMapLookupElem.Call(),
			asm.SDiv.Reg(asm.R1, asm.R2),
			asm.MovSX16.Reg(asm.R1, asm.R2),
			asm.AddAtomic.Mem(asm.R1, asm.R2, asm.DWord, 4),
			asm.Return(),
		}
		got, err := FromInstructions(insns)
		if err != nil {
			t.Fatal(err)
		}
		if got[1].Imm != 1 || got[2].Off != 1 || got[3].Off != 16 || got[4].Imm != 0 {
			t.Fatalf("got %+v", got)
		}
		if got[2].Op != 0x3f {
			t.Fatalf("sdiv opcode %#x", uint8(got[2].Op))
		}
		back, err := ToInstructions(got)
		if err != nil {
			t.Fatal(err)
		}
		for i := range back {
			if !cmpInstruction(back[i], insns[i]) && i != 4 {
				t.Errorf("instruction %d: %+v != %+v", i, back[i], insns[i])
			}
		}
		if back[4].OpCode != insns[4].OpCode {
			t.Errorf("atomic opcode %v != %v", back[4].OpCode, insns[4].OpCode)
		}
	})
}
