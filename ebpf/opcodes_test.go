package ebpf_test

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
)

// readOpcodeGolden returns the lines of a golden file split into at most three
// fields on single spaces.
func readOpcodeGolden(t *testing.T, name string) [][3]string {
	t.Helper()
	f, err := os.Open("testdata/opcodes/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out [][3]string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.SplitN(sc.Text(), " ", 3)
		if len(p) != 3 {
			t.Fatalf("%s: malformed line %q", name, sc.Text())
		}
		out = append(out, [3]string{p[0], p[1], p[2]})
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestOpcodesMatchLLVM checks every named opcode against the byte that
// llvm-mc emits for its mnemonic (testdata/opcodes/gen.sh). Every constant
// must appear in the golden file and the golden file must hold nothing else.
// There are no exceptions: LLVM assembles every form.
func TestOpcodesMatchLLVM(t *testing.T) {
	golden := readOpcodeGolden(t, "llvm.golden")
	byName := map[string][3]string{}
	for _, g := range golden {
		if _, dup := byName[g[0]]; dup {
			t.Errorf("%s appears twice in llvm.golden", g[0])
		}
		byName[g[0]] = g
	}
	for _, c := range generatedOpcodes {
		g, ok := byName[c.Name]
		if !ok {
			t.Errorf("%s is not in llvm.golden", c.Name)
			continue
		}
		delete(byName, c.Name)
		want, err := strconv.ParseUint(strings.TrimPrefix(g[1], "0x"), 16, 8)
		if err != nil {
			t.Errorf("%s: bad golden byte %q", c.Name, g[1])
			continue
		}
		if uint8(c.Op) != uint8(want) {
			t.Errorf("%s = %#02x, LLVM emits %#02x for %q", c.Name, uint8(c.Op), want, g[2])
		}
		if g[2] != c.Asm {
			t.Errorf("%s: golden mnemonic %q differs from generator %q (rerun go generate)", c.Name, g[2], c.Asm)
		}
	}
	for name := range byName {
		t.Errorf("llvm.golden has %s, which is not a generated constant", name)
	}
}

var numRE = regexp.MustCompile(`(^|[^A-Za-z0-9_])(0x[0-9a-fA-F]+|[0-9]+)`)

// family blanks the numbers of an instruction text so that "r1 += 5" and
// "r1 += 0x5" compare equal.
func family(s string) string { return numRE.ReplaceAllString(s, "${1}N") }

// sample builds an Instruction with Op and the operand fields its form uses.
func sample(op ebpf.Opcode) ebpf.Instruction {
	ins := ebpf.Instruction{Op: op}
	switch op.Class() {
	case ebpf.ClassLD:
		switch op.Mode() {
		case ebpf.ModeIMM:
			ins.Dst, ins.Imm, ins.Imm64 = ebpf.R1, 5, 5
		case ebpf.ModeABS:
			ins.Imm = 5
		case ebpf.ModeIND:
			ins.Src = ebpf.R2
		}
	case ebpf.ClassLDX:
		ins.Dst, ins.Src = ebpf.R1, ebpf.R2
	case ebpf.ClassST:
		ins.Dst, ins.Imm = ebpf.R1, 5
	case ebpf.ClassSTX:
		ins.Dst, ins.Src = ebpf.R1, ebpf.R2
		if op.Mode() == ebpf.ModeATOMIC && (op.Size() == ebpf.SizeB || op.Size() == ebpf.SizeH) {
			ins.Imm = int32(ebpf.AtomicLoadAcq) // the only form of these sizes shown
		}
	case ebpf.ClassALU, ebpf.ClassALU64:
		ins.Dst = ebpf.R1
		switch {
		case op.ALUOp() == ebpf.ALUEnd && op.Class() == ebpf.ClassALU64:
			ins.Imm = 64
		case op.ALUOp() == ebpf.ALUEnd:
			ins.Imm = 16
		case op.ALUOp() == ebpf.ALUNeg:
		case op.Source() == ebpf.SourceX:
			ins.Src = ebpf.R2
		default:
			ins.Imm = 5
		}
	case ebpf.ClassJMP, ebpf.ClassJMP32:
		switch op {
		case ebpf.OpGotol, ebpf.OpCall:
			ins.Imm = 1
		case ebpf.OpJA, ebpf.OpMayGoto:
			ins.Off = 1
		case ebpf.OpGotox:
			ins.Dst = ebpf.R1
		case ebpf.OpExit:
		default:
			ins.Dst, ins.Off = ebpf.R1, 1
			if op.Source() == ebpf.SourceX {
				ins.Src = ebpf.R2
			} else {
				ins.Imm = 5
			}
		}
	}
	return ins
}

// TestOpcodeString ties the constant names to the disassembler: the text of a
// sample instruction must be the mnemonic family LLVM assembled.
func TestOpcodeString(t *testing.T) {
	for _, c := range generatedOpcodes {
		got := sample(c.Op).String()
		if family(got) != family(c.Asm) {
			t.Errorf("%s: String() = %q, want the family of %q", c.Name, got, c.Asm)
		}
	}
}

// TestBuildersMatchLLVM checks the encoding and the text of every builder
// that llvm-mc can assemble against builders.golden.
func TestBuildersMatchLLVM(t *testing.T) {
	byName := map[string][3]string{}
	for _, g := range readOpcodeGolden(t, "builders.golden") {
		byName[g[0]] = g
	}
	for _, b := range generatedBuilders {
		if !b.LLVM {
			continue
		}
		g, ok := byName[b.Name]
		if !ok {
			t.Errorf("%s is not in builders.golden", b.Name)
			continue
		}
		delete(byName, b.Name)
		want, err := hex.DecodeString(g[1])
		if err != nil {
			t.Errorf("%s: bad golden hex %q", b.Name, g[1])
			continue
		}
		got, err := ebpf.Encode([]ebpf.Instruction{b.Ins}, binary.LittleEndian)
		if err != nil {
			t.Errorf("%s: %v", b.Name, err)
			continue
		}
		if string(got) != string(want) {
			t.Errorf("%s encodes to %x, LLVM emits %x for %q", b.Name, got, want, b.Asm)
		}
		if s := b.Ins.String(); s != g[2] {
			t.Errorf("%s: String() = %q, llvm-objdump prints %q", b.Name, s, g[2])
		}
		back, err := ebpf.Decode(got, binary.LittleEndian)
		if err != nil || len(back) != 1 || back[0] != b.Ins {
			t.Errorf("%s: Decode(Encode) = %+v, %v; want %+v", b.Name, back, err, b.Ins)
		}
	}
	for name := range byName {
		t.Errorf("builders.golden has %s, which is not a builder", name)
	}
}

// TestBuildersWithoutLLVM covers the forms that llvm-mc cannot assemble: the
// bpf-to-bpf call has no assembler syntax, and the map pseudo loads are
// produced from relocations by the linker, not written in assembly. The
// expected bytes follow the kernel's encoding (include/uapi/linux/bpf.h) and
// the way [ebpf.Decode] reads them.
func TestBuildersWithoutLLVM(t *testing.T) {
	tests := []struct {
		name string
		ins  ebpf.Instruction
		hex  string
	}{
		{"CallRel", ebpf.CallRel(-5), "85100000fbffffff"},
		{"LdMapFD", ebpf.LdMapFD(ebpf.R3, 2), "1813000002000000" + "0000000000000000"},
		{"LdMapValue", ebpf.LdMapValue(ebpf.R3, 2, 16), "1823000002000000" + "0000000010000000"},
	}
	for _, tc := range tests {
		want, err := hex.DecodeString(tc.hex)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ebpf.Encode([]ebpf.Instruction{tc.ins}, binary.LittleEndian)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("%s encodes to %x, want %x", tc.name, got, want)
		}
		back, err := ebpf.Decode(want, binary.LittleEndian)
		if err != nil || len(back) != 1 || back[0] != tc.ins {
			t.Errorf("%s: Decode = %+v, %v; want %+v", tc.name, back, err, tc.ins)
		}
	}
}

// TestLdIndImm checks that LdInd keeps its immediate, which LLVM's assembler
// cannot express (it only encodes zero).
func TestLdIndImm(t *testing.T) {
	ins := ebpf.LdIndH(ebpf.R7, 14)
	if ins.Op != ebpf.OpLdIndH || ins.Src != ebpf.R7 || ins.Imm != 14 {
		t.Errorf("LdIndH = %+v", ins)
	}
}
