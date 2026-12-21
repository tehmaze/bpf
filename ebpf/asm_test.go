package ebpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/tehmaze/bpf/internal/testenv"
)

// asmFixture assembles a with opts and compares the little-endian encoding
// with the bytes llvm-mc produced from testdata/asm/<name>.s.
func asmFixture(t *testing.T, name string, a *Assembler, opts ...AssembleOption) []Instruction {
	t.Helper()
	want, err := os.ReadFile(filepath.Join("testdata", "asm", name+".bin"))
	if err != nil {
		t.Fatal(err)
	}
	prog, err := a.Assemble(opts...)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Encode(prog, binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		dec, _ := Decode(want, binary.LittleEndian)
		t.Fatalf("%s: encoding differs from llvm-mc\n got: %v\nwant: %v", name, prog, dec)
	}
	if err := Validate(prog); err != nil {
		t.Fatalf("%s: Verify: %v", name, err)
	}
	return prog
}

type condForm struct {
	text string
	imm  func(Register, int32, int16) Instruction
	reg  func(Register, Register, int16) Instruction
	imm3 func(Register, int32, int16) Instruction // 32-bit forms
	reg3 func(Register, Register, int16) Instruction
}

var condForms = []condForm{
	{"==", JeqImm, JeqReg, Jeq32Imm, Jeq32Reg},
	{"!=", JneImm, JneReg, Jne32Imm, Jne32Reg},
	{">", JgtImm, JgtReg, Jgt32Imm, Jgt32Reg},
	{">=", JgeImm, JgeReg, Jge32Imm, Jge32Reg},
	{"<", JltImm, JltReg, Jlt32Imm, Jlt32Reg},
	{"<=", JleImm, JleReg, Jle32Imm, Jle32Reg},
	{"s>", JsgtImm, JsgtReg, Jsgt32Imm, Jsgt32Reg},
	{"s>=", JsgeImm, JsgeReg, Jsge32Imm, Jsge32Reg},
	{"s<", JsltImm, JsltReg, Jslt32Imm, Jslt32Reg},
	{"s<=", JsleImm, JsleReg, Jsle32Imm, Jsle32Reg},
	{"&", JsetImm, JsetReg, Jset32Imm, Jset32Reg},
}

func TestAssembleLLVM(t *testing.T) {
	progs := map[string]struct {
		build func(a *Assembler)

		// mem and want, if run is set, check the interpreter too.
		mem  []byte
		want uint64
		run  bool
	}{
		"loop_sum": {
			build: func(a *Assembler) {
				a.Emit(Mov64Imm(R0, 0), Mov64Reg(R3, R1), Add64Reg(R3, R2))
				a.Label("loop")
				a.Jump(JgeReg(R1, R3, 0), "done")
				a.Emit(LdxB(R4, R1, 0), Add64Reg(R0, R4), Add64Imm(R1, 1))
				a.Jump(JA(0), "loop")
				a.Label("done")
				a.Emit(Exit())
			},
			mem: []byte{1, 2, 3, 4}, want: 10, run: true,
		},
		"fwd_imm64": {
			build: func(a *Assembler) {
				a.Emit(Mov64Imm(R0, 0))
				a.Jump(JeqImm(R1, 0, 0), "skip")
				a.Emit(LdImm64(R2, 0x1122334455667788), LdImm64(R3, math.MaxUint64))
				a.Jump(JgtReg(R2, R3, 0), "skip")
				a.Emit(Mov64Imm(R0, 1))
				a.Label("skip")
				a.Emit(LdImm64(R4, 0x0102030405060708))
				a.Jump(JneImm(R4, 0, 0), "out")
				a.Emit(Mov64Imm(R0, 2))
				a.Label("out")
				a.Emit(Exit())
			},
			// r1 is the (nonzero) mem pointer: the first jump is not taken,
			// r2 > r3 is false, so r0 = 1.
			mem: []byte{0}, want: 1, run: true,
		},
		"cond64": {build: func(a *Assembler) { asmConds(a, false) }},
		"cond32": {build: func(a *Assembler) { asmConds(a, true) }},
		"ja": {
			build: func(a *Assembler) {
				a.Emit(Mov64Imm(R0, 0))
				a.Jump(JA(0), "b")
				a.Label("a")
				a.Emit(Add64Imm(R0, 1))
				a.Jump(JA(0), "c")
				a.Label("b")
				a.Emit(Add64Imm(R0, 10))
				a.Jump(JA(0), "a")
				a.Label("c")
				a.Emit(Add64Imm(R0, 100))
				a.Jump(JltImm(R0, 111, 0), "a")
				a.Jump(JA(0), "d")
				a.Label("d")
				a.Emit(Exit())
			},
			want: 111, run: true,
		},
		"call_local": {
			build: func(a *Assembler) {
				a.Emit(Mov64Reg(R6, R2), Mov64Imm(R1, 20))
				a.Call("double")
				a.Emit(Mov64Reg(R7, R0), Mov64Reg(R1, R6))
				a.Call("double")
				a.Emit(Add64Reg(R0, R7), Exit())
				a.Label("double")
				a.Emit(Mov64Reg(R0, R1), Add64Reg(R0, R0), Exit())
			},
			mem: make([]byte, 5), want: 50, run: true,
		},
		"call_back": {
			build: func(a *Assembler) {
				a.Jump(JA(0), "main")
				a.Label("inc")
				a.Emit(Add64Imm(R0, 1), Exit())
				a.Label("twice")
				a.Call("inc")
				a.Call("inc")
				a.Emit(Exit())
				a.Label("main")
				a.Emit(Mov64Imm(R0, 40))
				a.Call("twice")
				a.Emit(Exit())
			},
			want: 42, run: true,
		},
		"gotol": {
			build: func(a *Assembler) {
				a.Emit(Mov64Imm(R0, 0))
				a.Jump(Gotol(0), "mid")
				a.Label("back")
				a.Emit(Add64Imm(R0, 2))
				a.Jump(Gotol(0), "end")
				a.Label("mid")
				a.Emit(Add64Imm(R0, 1), LdImm64(R1, 0x1122334455667788))
				a.Jump(Gotol(0), "back")
				a.Label("end")
				a.Emit(Exit())
			},
			want: 3, run: true,
		},
		"nested": {
			build: func(a *Assembler) {
				a.Emit(Mov64Imm(R0, 0), Mov64Imm(R6, 0))
				a.Label("outer")
				a.Jump(JsgeImm(R6, 4, 0), "done")
				a.Emit(Mov64Imm(R7, 0))
				a.Label("inner")
				a.Jump(Jge32Imm(R7, 3, 0), "next")
				a.Emit(LdImm64(R8, 0x0000000100000001), Add64Reg(R0, R8), Add64Imm(R7, 1))
				a.Jump(JneImm(R7, 100, 0), "inner")
				a.Label("next")
				a.Emit(Add64Imm(R6, 1))
				a.Jump(JA(0), "outer")
				a.Label("done")
				a.Emit(Exit())
			},
			want: 12 * 0x100000001, run: true,
		},
	}
	for name, p := range progs {
		t.Run(name, func(t *testing.T) {
			var a Assembler
			p.build(&a)
			prog := asmFixture(t, name, &a)
			if p.run {
				got, err := run(t, prog, p.mem)
				if err != nil || got != p.want {
					t.Fatalf("run = %#x, %v; want %#x", got, err, p.want)
				}
			}
		})
	}
}

// asmConds builds testdata/asm/cond64.s and cond32.s.
func asmConds(a *Assembler, w bool) {
	if w {
		a.Emit(Mov32Imm(R1, 5), Mov32Imm(R2, 7))
	} else {
		a.Emit(Mov64Imm(R1, 5), Mov64Imm(R2, 7))
	}
	for _, f := range condForms {
		if w {
			a.Jump(f.imm3(R1, 5, 0), "end")
			a.Jump(f.reg3(R1, R2, 0), "end")
		} else {
			a.Jump(f.imm(R1, 5, 0), "end")
			a.Jump(f.reg(R1, R2, 0), "end")
		}
	}
	a.Label("end")
	a.Emit(Exit())
}

// llvm-mc aborts on a branch that does not fit 16 bits instead of relaxing
// it, so longjump.s holds the promoted form written out by hand; the
// Assembler must produce exactly that from the short-form source.
func TestAssembleLongJumpLLVM(t *testing.T) {
	var a Assembler
	a.Emit(Mov64Imm(R1, 5))
	a.Jump(JeqImm(R1, 5, 0), "far")
	a.Jump(JsetImm(R1, 2, 0), "far")
	a.Jump(Jslt32Imm(R1, 3, 0), "far")
	a.Jump(JA(0), "far")
	for range 32768 {
		a.Emit(Add64Imm(R0, 1))
	}
	a.Label("far")
	a.Emit(Exit())

	if _, err := a.Assemble(); !errors.Is(err, ErrJumpRange) {
		t.Fatalf("without WithLongJumps: %v", err)
	}
	prog := asmFixture(t, "longjump", &a, WithLongJumps())
	if got, err := run(t, prog, nil); err != nil || got != 0 {
		t.Fatalf("run = %d, %v", got, err)
	}
}

func asmCollect(err error) []*AsmError {
	var out []*AsmError
	var walk func(error)
	walk = func(e error) {
		if e == nil {
			return
		}
		if j, ok := e.(interface{ Unwrap() []error }); ok {
			for _, x := range j.Unwrap() {
				walk(x)
			}
			return
		}
		var ae *AsmError
		if errors.As(e, &ae) {
			out = append(out, ae)
		}
	}
	walk(err)
	return out
}

func TestAssembleErrors(t *testing.T) {
	filler := func(a *Assembler, n int) {
		for range n {
			a.Emit(Mov64Imm(R5, 0))
		}
	}
	tests := []struct {
		name  string
		build func(a *Assembler)
		opts  []AssembleOption
		want  []AsmError // Index, Label and sentinel, in order
	}{
		{"undefined", func(a *Assembler) {
			a.Emit(Mov64Imm(R0, 0))
			a.Jump(JA(0), "nowhere")
			a.Call("fn")
			a.Emit(Exit())
		}, nil, []AsmError{{1, "nowhere", ErrUndefinedLabel}, {2, "fn", ErrUndefinedLabel}}},
		{"duplicate", func(a *Assembler) {
			a.Label("x")
			a.Emit(Mov64Imm(R0, 0))
			a.Emit(Mov64Imm(R0, 1))
			a.Label("x")
			a.Emit(Exit())
		}, nil, []AsmError{{2, "x", ErrDuplicateLabel}}},
		{"not a jump", func(a *Assembler) {
			a.Label("x")
			a.Jump(Add64Imm(R0, 1), "x")
			a.Jump(Exit(), "x")
			a.Jump(CallImm(1), "x")
			a.Jump(CallRel(0), "x")
			a.Jump(LdImm64(R0, 1), "x")
			a.Emit(Exit())
		}, nil, []AsmError{{0, "x", ErrNotJump}, {1, "x", ErrNotJump}, {2, "x", ErrNotJump}, {3, "x", ErrNotJump}, {4, "x", ErrNotJump}}},
		{"label at end", func(a *Assembler) {
			a.Jump(JA(0), "end")
			a.Emit(Exit())
			a.Label("end")
		}, nil, []AsmError{{0, "end", ErrUndefinedLabel}}},
		{"label at end unused", func(a *Assembler) {
			a.Emit(Exit())
			a.Label("end")
		}, nil, nil},
		{"unused strict", func(a *Assembler) {
			a.Label("a")
			a.Emit(Exit())
			a.Label("b")
			a.Emit(Exit())
			a.Jump(JA(0), "a")
			a.Label("c")
		}, []AssembleOption{WithStrictLabels()}, []AsmError{{1, "b", ErrUnusedLabel}, {3, "c", ErrUnusedLabel}}},
		{"unused lenient", func(a *Assembler) {
			a.Label("a")
			a.Emit(Exit())
		}, nil, nil},
		{"range forward and backward", func(a *Assembler) {
			a.Label("top")
			a.Jump(JeqImm(R1, 0, 0), "end") // 0
			filler(a, 32768)
			a.Jump(JeqImm(R1, 0, 0), "top") // 32769
			a.Jump(JA(0), "top")            // 32770
			a.Label("end")
			a.Emit(Exit())
		}, nil, []AsmError{{0, "end", ErrJumpRange}, {32769, "top", ErrJumpRange}, {32770, "top", ErrJumpRange}}},
		{"mixed collected", func(a *Assembler) {
			a.Label("a")
			a.Label("a")
			a.Jump(JA(0), "zz")
			a.Emit(Exit())
		}, nil, []AsmError{{0, "a", ErrDuplicateLabel}, {0, "zz", ErrUndefinedLabel}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var a Assembler
			tc.build(&a)
			prog, err := a.Assemble(tc.opts...)
			if tc.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if prog != nil {
				t.Error("program returned with an error")
			}
			got := asmCollect(err)
			if len(got) != len(tc.want) {
				t.Fatalf("errors = %v; want %d", err, len(tc.want))
			}
			for i, w := range tc.want {
				g := got[i]
				if g.Index != w.Index || g.Label != w.Label || !errors.Is(g, w.Err) || !errors.Is(err, w.Err) {
					t.Errorf("error %d = %v (index %d label %q); want index %d label %q %v", i, g, g.Index, g.Label, w.Index, w.Label, w.Err)
				}
			}
		})
	}
}

func TestAssembleZeroAndIdempotent(t *testing.T) {
	var a Assembler
	if p, err := a.Assemble(); err != nil || len(p) != 0 {
		t.Fatalf("empty: %v, %v", p, err)
	}
	a.Emit(Mov64Imm(R0, 1))
	a.Jump(JeqImm(R0, 1, 0), "x")
	a.Emit(Mov64Imm(R0, 2))
	a.Label("x")
	a.Emit(Exit())
	if a.Len() != 4 {
		t.Fatalf("Len = %d", a.Len())
	}
	p1, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	p2, err := a.Assemble()
	if err != nil || !reflect.DeepEqual(p1, p2) {
		t.Fatalf("second Assemble differs: %v %v", p2, err)
	}
	if a.Len() != 4 || a.items[1].insn.Off != 0 {
		t.Fatal("Assemble mutated the assembler")
	}
	p1[0] = Exit()
	if p3, _ := a.Assemble(); !reflect.DeepEqual(p2, p3) {
		t.Fatal("result aliases assembler state")
	}
	if got, err := run(t, p2, nil); err != nil || got != 1 {
		t.Fatalf("run = %d, %v", got, err)
	}
}

// Promotion must keep the meaning of every condition, signed or not, in 64
// and 32-bit forms and with immediates and registers.
func TestAssemblePromotionSemantics(t *testing.T) {
	vals := []uint64{0, 1, 0x7fffffff, 0x80000000, 0xffffffff, math.MaxUint64, 1 << 63}
	imms := []int32{0, -1, math.MaxInt32, math.MinInt32}
	// build assembles a program that loads its operands from mem (r2 from
	// mem[0:8], r3 from mem[8:16]) and returns 1 if j is taken, 0 if not,
	// with fill instructions between the jump and its target. Each program
	// is built and verified once and then run for every operand pair.
	build := func(fill int, j Instruction, opts ...AssembleOption) *VM {
		var a Assembler
		a.Emit(LdxDW(R2, R1, 0), LdxDW(R3, R1, 8))
		a.Jump(j, "taken")
		a.Emit(Mov64Imm(R0, 0))
		a.Jump(JA(0), "end")
		for range fill {
			a.Emit(Mov64Imm(R5, 0))
		}
		a.Label("taken")
		a.Emit(Mov64Imm(R0, 1))
		a.Label("end")
		a.Emit(Exit())
		prog, err := a.Assemble(opts...)
		if err != nil {
			t.Fatal(err)
		}
		vm, err := New(prog)
		if err != nil {
			t.Fatal(err)
		}
		return vm
	}
	mem := make([]byte, 16)
	compare := func(name string, j Instruction, pairs [][2]uint64) {
		t.Helper()
		short, long := build(5, j), build(33000, j, WithLongJumps())
		for _, p := range pairs {
			binary.LittleEndian.PutUint64(mem[0:], p[0])
			binary.LittleEndian.PutUint64(mem[8:], p[1])
			a, errA := short.Run(mem)
			b, errB := long.Run(mem)
			if errA != nil || errB != nil || a != b {
				t.Fatalf("%s %#x %#x: short %d (%v), long %d (%v)", name, p[0], p[1], a, errA, b, errB)
			}
		}
	}
	var regPairs, immPairs [][2]uint64
	for _, d := range vals {
		immPairs = append(immPairs, [2]uint64{d, 0})
		for _, s := range vals {
			regPairs = append(regPairs, [2]uint64{d, s})
		}
	}
	for _, f := range condForms {
		for _, w := range []bool{false, true} {
			reg, imm := f.reg, f.imm
			if w {
				reg, imm = f.reg3, f.imm3
			}
			compare(fmt.Sprintf("%s w=%v reg", f.text, w), reg(R2, R3, 0), regPairs)
			for _, im := range imms {
				compare(fmt.Sprintf("%s w=%v imm %d", f.text, w, im), imm(R2, im, 0), immPairs)
			}
		}
	}
}

func TestAssemblePromotedShapes(t *testing.T) {
	var a Assembler
	a.Jump(JeqImm(R1, 1, 0), "far")
	a.Jump(JsetReg(R1, R2, 0), "far")
	a.Jump(JA(0), "far")
	for range 40000 {
		a.Emit(Mov64Imm(R5, 0))
	}
	a.Label("far")
	a.Emit(Exit())
	p, err := a.Assemble(WithLongJumps())
	if err != nil {
		t.Fatal(err)
	}
	// slots: jne+gotol (0,1), jset+ja+gotol (2,3,4), gotol (5), filler 6.., exit.
	far := 6 + 40000
	want := []Instruction{
		JneImm(R1, 1, 1), Gotol(int32(far - 2)),
		JsetReg(R1, R2, 1), JA(1), Gotol(int32(far - 5)),
		Gotol(int32(far - 6)),
	}
	if !reflect.DeepEqual(p[:6], want) {
		t.Fatalf("got %v\nwant %v", p[:6], want)
	}
	if len(p) != 6+40000+1 {
		t.Fatalf("len = %d", len(p))
	}
}

// A jump that fits only until another jump is promoted must be promoted in
// the next round, and a backward conditional jump promotes too.
func TestAssembleRelaxationCascade(t *testing.T) {
	build := func(a *Assembler) {
		a.Emit(Mov64Imm(R0, 5), Mov64Imm(R6, 0))
		a.Label("top")
		for range 20000 {
			a.Emit(Mov64Imm(R5, 0))
		}
		a.Jump(JeqImm(R0, 0, 0), "end") // A: exactly 32767 slots
		a.Emit(Add64Imm(R6, 1))
		for range 12766 {
			a.Emit(Mov64Imm(R5, 0))
		}
		a.Jump(JltImm(R6, 3, 0), "top") // B: backward, out of range
		for range 19998 {
			a.Emit(Mov64Imm(R5, 0))
		}
		a.Emit(Mov64Reg(R0, R6))
		a.Label("end")
		a.Emit(Exit())
	}
	var a Assembler
	build(&a)
	_, err := a.Assemble()
	got := asmCollect(err)
	if len(got) != 1 || got[0].Label != "top" || !errors.Is(err, ErrJumpRange) {
		t.Fatalf("without option: %v", err)
	}
	p, err := a.Assemble(WithLongJumps())
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != a.Len()+2 {
		t.Fatalf("len = %d, want %d: both jumps promoted", len(p), a.Len()+2)
	}
	if v, err := run(t, p, nil); err != nil || v != 3 {
		t.Fatalf("run = %d, %v", v, err)
	}
}

// The distance limits are exact: 32767 forward and -32768 backward fit.
func TestAssembleRangeEdges(t *testing.T) {
	for _, tc := range []struct {
		fill int
		ok   bool
	}{{32766, true}, {32767, true}, {32768, false}} {
		var a Assembler
		a.Jump(JeqImm(R1, 0, 0), "end")
		for range tc.fill {
			a.Emit(Mov64Imm(R5, 0))
		}
		a.Label("end")
		a.Emit(Exit())
		p, err := a.Assemble()
		if (err == nil) != tc.ok {
			t.Errorf("fill %d: err = %v", tc.fill, err)
		}
		if err == nil && p[0].Off != int16(tc.fill) {
			t.Errorf("fill %d: off = %d", tc.fill, p[0].Off)
		}
	}
	// Backward: jump at slot n targets slot 0, offset -(n+1).
	for _, tc := range []struct {
		fill int
		ok   bool
	}{{32767, true}, {32768, false}} {
		var a Assembler
		a.Label("top")
		for range tc.fill {
			a.Emit(Mov64Imm(R5, 0))
		}
		a.Jump(JA(0), "top")
		a.Emit(Exit())
		p, err := a.Assemble()
		if (err == nil) != tc.ok {
			t.Errorf("back fill %d: err = %v", tc.fill, err)
		}
		if err == nil && int(p[tc.fill].Off) != -(tc.fill+1) {
			t.Errorf("back fill %d: off = %d", tc.fill, p[tc.fill].Off)
		}
	}
}

func TestAssembleLongBackwardLoop(t *testing.T) {
	var a Assembler
	a.Emit(Mov64Imm(R6, 0))
	a.Label("top")
	for range 33000 {
		a.Emit(Mov64Imm(R5, 0))
	}
	a.Emit(Add64Imm(R6, 1))
	a.Jump(JsetImm(R6, -4, 0), "out") // leave early once r6 >= 4 (never here)
	a.Jump(JltImm(R6, 3, 0), "top")
	a.Label("out")
	a.Emit(Mov64Reg(R0, R6), Exit())
	p, err := a.Assemble(WithLongJumps())
	if err != nil {
		t.Fatal(err)
	}
	if v, err := run(t, p, nil); err != nil || v != 3 {
		t.Fatalf("run = %d, %v", v, err)
	}
}

// asmFuzzProgram decodes data into a program: the first byte holds options,
// the rest is a stream of operations. Every label is followed by a marker
// instruction, and jumps only name defined labels.
type asmFuzzJump struct {
	kind  string // "cond", "ja", "gotol", "call"
	label int
}

func asmFuzzBuild(data []byte) (a *Assembler, jumps []asmFuzzJump, markers []int64, opts []AssembleOption, long bool) {
	a = new(Assembler)
	if len(data) == 0 {
		a.Emit(Exit())
		return a, nil, nil, nil, false
	}
	if data[0]&1 != 0 {
		long = true
		opts = append(opts, WithLongJumps())
	}
	if data[0]&2 != 0 {
		opts = append(opts, WithStrictLabels())
	}
	data = data[1:]
	// Pass 1: decode into ops, count labels.
	type opr struct {
		code byte
		arg  byte
		arg2 byte
	}
	var ops []opr
	nl := 0
	fill := 0
	for len(data) >= 3 && len(ops) < 400 {
		o := opr{data[0] % 9, data[1], data[2]}
		data = data[3:]
		if o.code == 2 {
			nl++
		}
		if o.code == 8 {
			if fill += int(o.arg)*150 + int(o.arg2); fill > 200000 {
				o.code = 0
			}
		}
		ops = append(ops, o)
	}
	// Labels are defined exactly once, in order, as L0..L(nl-1); when the
	// program has none, jumps are dropped.
	nextLabel := 0
	marker := int64(0)
	name := func(i int) string { return "L" + string(rune('A'+i%26)) + string(rune('a'+i/26%26)) }
	for _, o := range ops {
		switch o.code {
		case 0:
			a.Emit(Mov64Imm(R5, int32(o.arg)))
		case 1:
			a.Emit(LdImm64(R5, uint64(o.arg)<<32|uint64(o.arg2)))
		case 2:
			a.Label(name(nextLabel))
			nextLabel++
			marker++
			if o.arg&1 != 0 {
				a.Emit(LdImm64(R0, uint64(marker)))
			} else {
				a.Emit(Mov64Imm(R0, int32(marker)))
			}
			markers = append(markers, marker)
		case 3, 4, 5, 6:
			if nl == 0 {
				continue
			}
			// A plain instruction before every jump keeps a short original
			// jump from looking like the head of a promoted sequence.
			a.Emit(Mov64Imm(R5, 7))
			l := int(o.arg) % nl
			switch o.code {
			case 3:
				f := condForms[int(o.arg2)%len(condForms)]
				var ins Instruction
				switch (o.arg2 / 16) % 4 {
				case 0:
					ins = f.imm(R1, int32(o.arg), 0)
				case 1:
					ins = f.reg(R1, R2, 0)
				case 2:
					ins = f.imm3(R1, int32(o.arg), 0)
				default:
					ins = f.reg3(R1, R2, 0)
				}
				a.Jump(ins, name(l))
				jumps = append(jumps, asmFuzzJump{"cond", l})
			case 4:
				a.Jump(JA(0), name(l))
				jumps = append(jumps, asmFuzzJump{"ja", l})
			case 5:
				a.Jump(Gotol(0), name(l))
				jumps = append(jumps, asmFuzzJump{"gotol", l})
			case 6:
				a.Call(name(l))
				jumps = append(jumps, asmFuzzJump{"call", l})
			}
		case 7:
			a.Emit(Mov64Imm(R5, 1), Mov32Reg(R4, R5))
		case 8:
			for range int(o.arg)*150 + int(o.arg2) {
				a.Emit(Mov64Imm(R5, 0))
			}
		}
	}
	// Labels defined by ops but skipped (none: case 2 always runs). Jump
	// targets referencing labels beyond nextLabel cannot happen as nl counts
	// all of them, but a jump may precede its label: that is the point.
	a.Emit(Exit())
	return a, jumps, markers, opts, long
}

// asmCheckTargets recomputes where each jump of the assembled program lands
// and compares it with the marker the label was bound to.
func asmCheckTargets(t testing.TB, prog []Instruction, jumps []asmFuzzJump, markers []int64) {
	t.Helper()
	slot := make([]int, len(prog)+1)
	at := map[int]int{} // slot -> instruction index
	for i, in := range prog {
		slot[i+1] = slot[i] + in.Slots()
		at[slot[i]] = i
	}
	markerAt := func(i int) int64 {
		in := prog[i]
		switch {
		case in.Op == OpLdImm64 && in.Dst == R0:
			return int64(in.Imm64)
		case in.Op == OpMov64Imm && in.Dst == R0:
			return int64(in.Imm)
		}
		return -1
	}
	k := 0
	check := func(i int, rel int64, kind string) {
		if k >= len(jumps) {
			t.Fatalf("more jumps in output than emitted (instruction %d)", i)
		}
		j := jumps[k]
		k++
		if j.kind != kind && (j.kind != "ja" || kind != "gotol") {
			t.Fatalf("jump %d: kind %s, want %s", k-1, kind, j.kind)
		}
		ts := int64(slot[i]) + 1 + rel
		ti, ok := at[int(ts)]
		if !ok {
			t.Fatalf("jump %d at instruction %d lands on slot %d, not an instruction start", k-1, i, ts)
		}
		if got := markerAt(ti); got != markers[j.label] {
			t.Fatalf("jump %d at instruction %d lands on marker %d, want label %d (marker %d)", k-1, i, got, j.label, markers[j.label])
		}
	}
	for i := 0; i < len(prog); i++ {
		in := prog[i]
		switch {
		case in.Op == OpCall && in.Src == CallPseudo:
			check(i, int64(in.Imm), "call")
		case in.Op == OpGotol:
			check(i, int64(in.Imm), "gotol")
		case in.Op == OpJA:
			check(i, int64(in.Off), "ja")
		case isCond(in.Op) && in.Off == 1 && i+1 < len(prog) && prog[i+1].Op == OpGotol:
			// promoted conditional: the gotol is the logical jump.
			i++
			check(i, int64(prog[i].Imm), "cond")
		case in.Op.JumpOp() == JumpSET && in.Off == 1 && i+2 < len(prog) && prog[i+1] == JA(1) && prog[i+2].Op == OpGotol:
			i += 2
			check(i, int64(prog[i].Imm), "cond")
		case isCond(in.Op):
			check(i, int64(in.Off), "cond")
		}
	}
	if k != len(jumps) {
		t.Fatalf("found %d jumps in output, emitted %d", k, len(jumps))
	}
}

func asmFuzzOne(t testing.TB, data []byte) {
	a, jumps, markers, opts, long := asmFuzzBuild(data)
	prog, err := a.Assemble(opts...)
	if err != nil {
		ok := false
		for _, e := range asmCollect(err) {
			ok = errors.Is(e, ErrJumpRange) && !long || errors.Is(e, ErrUnusedLabel)
			if !ok {
				t.Fatalf("unexpected error %v", e)
			}
		}
		if !ok {
			t.Fatalf("error without AsmError: %v", err)
		}
		return
	}
	if err := Validate(prog); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	asmCheckTargets(t, prog, jumps, markers)
	again, err := a.Assemble(opts...)
	if err != nil || !reflect.DeepEqual(prog, again) {
		t.Fatal("Assemble is not idempotent")
	}
}

func FuzzAssemble(f *testing.F) {
	f.Add([]byte{1, 2, 0, 0, 3, 1, 0, 2, 0, 0, 4, 0, 0})
	f.Add([]byte{1, 2, 1, 0, 8, 255, 255, 3, 0, 0, 2, 1, 0, 3, 0, 5, 6, 0, 0})
	f.Add([]byte{1, 2, 0, 0, 3, 7, 0x35, 8, 220, 0, 5, 0, 0, 2, 0, 0, 4, 0, 0, 6, 0, 0})
	f.Add([]byte{0, 8, 200, 0, 2, 0, 0, 4, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) { asmFuzzOne(t, data) })
}

func TestAssembleFuzzSeeds(t *testing.T) {
	testenv.SkipUnderRace(t)
	// A deterministic pass of the generator with a plain PRNG, so the
	// property is checked even when the fuzzer is not running.
	x := uint32(12345)
	next := func() byte { x = x*1664525 + 1013904223; return byte(x >> 24) }
	for range 300 {
		data := make([]byte, 1+3*(1+int(next())%60))
		for i := range data {
			data[i] = next()
		}
		asmFuzzOne(t, data)
	}
}
