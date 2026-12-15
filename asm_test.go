package bpf_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
)

// asmPrograms are the testdata/asm/*.bpf programs written with the Assembler.
// Each must assemble to exactly what the kernel's bpf_asm makes of the .bpf
// source (testdata/asm/NAME.dd).
var asmPrograms = map[string]func(a *bpf.Assembler){
	"ipv4": func(a *bpf.Assembler) {
		a.Emit(bpf.LoadAbsolute{Off: 12, Size: 2})
		a.JumpIf(bpf.JumpEqual, 0x800, "ipv4", "drop")
		a.Label("ipv4")
		a.Emit(bpf.LoadAbsolute{Off: 26, Size: 4})
		a.JumpIf(bpf.JumpEqual, 0x0a000001, "accept", "drop")
		a.Label("accept")
		a.Emit(bpf.RetConstant{Val: 262144})
		a.Label("drop")
		a.Emit(bpf.RetConstant{Val: 0})
	},
	"fallthrough": func(a *bpf.Assembler) {
		a.Emit(bpf.LoadAbsolute{Off: 12, Size: 2})
		a.JumpIf(bpf.JumpEqual, 0x800, "ipv4", "")
		a.Emit(bpf.RetConstant{Val: 0})
		a.Label("ipv4")
		a.Emit(bpf.LoadAbsolute{Off: 23, Size: 1})
		a.JumpIf(bpf.JumpNotEqual, 6, "drop", "")
		a.JumpIf(bpf.JumpLessThan, 10, "drop", "")
		a.JumpIf(bpf.JumpLessOrEqual, 20, "drop", "")
		a.JumpIf(bpf.JumpGreaterThan, 30, "big", "")
		a.Emit(bpf.RetConstant{Val: 1})
		a.Label("big")
		a.JumpIf(bpf.JumpGreaterOrEqual, 40, "huge", "")
		a.Emit(bpf.RetConstant{Val: 2})
		a.Label("huge")
		a.Emit(bpf.RetConstant{Val: 3})
		a.Label("drop")
		a.Emit(bpf.RetConstant{Val: 0})
	},
	"chain": func(a *bpf.Assembler) {
		a.Emit(bpf.LoadAbsolute{Off: 12, Size: 2})
		a.JumpIf(bpf.JumpNotEqual, 0x800, "drop", "")
		a.Emit(bpf.LoadAbsolute{Off: 23, Size: 1})
		a.JumpIf(bpf.JumpNotEqual, 6, "drop", "")
		a.Emit(bpf.LoadAbsolute{Off: 20, Size: 2})
		a.JumpIf(bpf.JumpBitsSet, 0x1fff, "drop", "")
		a.Emit(bpf.LoadMemShift{Off: 14}, bpf.LoadIndirect{Off: 16, Size: 2})
		a.JumpIf(bpf.JumpEqual, 80, "accept", "")
		a.JumpIf(bpf.JumpEqual, 443, "accept", "")
		a.Emit(bpf.LoadIndirect{Off: 14, Size: 2})
		a.JumpIf(bpf.JumpEqual, 80, "accept", "")
		a.JumpIf(bpf.JumpEqual, 443, "accept", "")
		a.Label("drop")
		a.Emit(bpf.RetConstant{Val: 0})
		a.Label("accept")
		a.Emit(bpf.RetConstant{Val: 262144})
	},
	"jset": func(a *bpf.Assembler) {
		a.Emit(bpf.LoadAbsolute{Off: 0, Size: 4})
		a.JumpIf(bpf.JumpBitsSet, 0xff000000, "hi", "nohi")
		a.Label("hi")
		a.Emit(bpf.LoadAbsolute{Off: 4, Size: 4})
		a.JumpIf(bpf.JumpBitsSet, 1, "odd", "")
		a.Emit(bpf.RetConstant{Val: 1})
		a.Label("odd")
		a.Emit(bpf.RetConstant{Val: 2})
		a.Label("nohi")
		a.Emit(bpf.LoadAbsolute{Off: 8, Size: 4})
		a.JumpIf(bpf.JumpBitsSet, 0xf0, "mid", "low")
		a.Label("mid")
		a.Emit(bpf.RetConstant{Val: 3})
		a.Label("low")
		a.Emit(bpf.RetConstant{Val: 4})
	},
	"xcompare": func(a *bpf.Assembler) {
		a.Emit(bpf.LoadConstant{Dst: bpf.RegX, Val: 5}, bpf.LoadAbsolute{Off: 0, Size: 4})
		a.JumpIfX(bpf.JumpEqual, "eq", "ne")
		a.Label("eq")
		a.Emit(bpf.RetConstant{Val: 1})
		a.Label("ne")
		a.JumpIfX(bpf.JumpGreaterThan, "gt", "notgt")
		a.Label("gt")
		a.Emit(bpf.RetConstant{Val: 2})
		a.Label("notgt")
		a.JumpIfX(bpf.JumpGreaterOrEqual, "ge", "lt")
		a.Label("ge")
		a.Emit(bpf.RetConstant{Val: 3})
		a.Label("lt")
		a.Emit(bpf.LoadConstant{Dst: bpf.RegX, Val: 8})
		a.JumpIfX(bpf.JumpBitsSet, "bit", "nobit")
		a.Label("bit")
		a.Emit(bpf.RetConstant{Val: 4})
		a.Label("nobit")
		a.JumpIfX(bpf.JumpNotEqual, "other", "")
		a.Emit(bpf.RetConstant{Val: 5})
		a.Label("other")
		a.JumpIfX(bpf.JumpLessThan, "less", "")
		a.Emit(bpf.RetConstant{Val: 6})
		a.Label("less")
		a.JumpIfX(bpf.JumpLessOrEqual, "lessq", "")
		a.Emit(bpf.RetConstant{Val: 7})
		a.Label("lessq")
		a.Emit(bpf.RetConstant{Val: 8})
	},
	"ldst": func(a *bpf.Assembler) {
		a.Emit(
			bpf.LoadConstant{Dst: bpf.RegA, Val: 7},
			bpf.StoreScratch{Src: bpf.RegA, N: 0},
			bpf.LoadConstant{Dst: bpf.RegX, Val: 3},
			bpf.StoreScratch{Src: bpf.RegX, N: 1},
			bpf.LoadConstant{Dst: bpf.RegA, Val: 9},
			bpf.StoreScratch{Src: bpf.RegA, N: 2},
			bpf.LoadConstant{Dst: bpf.RegX, Val: 4},
			bpf.StoreScratch{Src: bpf.RegX, N: 3},
			bpf.LoadScratch{Dst: bpf.RegA, N: 0},
			bpf.LoadScratch{Dst: bpf.RegX, N: 1},
			bpf.ALUOpX{Op: bpf.ALUOpAdd},
			bpf.LoadIndirect{Off: 2, Size: 1},
			bpf.LoadIndirect{Off: 2, Size: 2},
			bpf.LoadIndirect{Off: 2, Size: 4},
			bpf.LoadAbsolute{Off: 5, Size: 1},
			bpf.LoadAbsolute{Off: 6, Size: 2},
			bpf.LoadAbsolute{Off: 8, Size: 4},
			bpf.LoadMemShift{Off: 2},
			bpf.LoadExtension{Num: bpf.ExtLen},
			bpf.RawInstruction{Op: 0x81}, // ldx len
			bpf.LoadScratch{Dst: bpf.RegA, N: 2},
			bpf.LoadScratch{Dst: bpf.RegX, N: 3},
			bpf.ALUOpX{Op: bpf.ALUOpSub},
			bpf.RetA{},
		)
	},
	"ret": func(a *bpf.Assembler) {
		a.Emit(bpf.LoadAbsolute{Off: 0, Size: 4})
		a.JumpIf(bpf.JumpEqual, 1, "one", "other")
		a.Label("one")
		a.Emit(bpf.RetConstant{Val: 0xffffffff})
		a.Label("other")
		a.JumpIf(bpf.JumpEqual, 2, "two", "three")
		a.Label("two")
		a.Emit(bpf.LoadConstant{Dst: bpf.RegX, Val: 77}, bpf.TXA{})
		a.Emit(bpf.RetA{})
		a.Label("three")
		a.Emit(bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xffff}, bpf.RetA{})
	},
	"ancillary": func(a *bpf.Assembler) {
		a.Emit(bpf.LoadExtension{Num: bpf.ExtProto})
		a.JumpIf(bpf.JumpEqual, 0x800, "ip", "other")
		a.Label("ip")
		a.Emit(bpf.LoadExtension{Num: bpf.ExtType})
		a.JumpIf(bpf.JumpEqual, 0, "host", "other")
		a.Label("host")
		a.Emit(bpf.LoadExtension{Num: bpf.ExtVLANTagPresent})
		a.JumpIf(bpf.JumpEqual, 0, "other", "tagged")
		a.Label("tagged")
		a.Emit(bpf.LoadExtension{Num: bpf.ExtVLANTag}, bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xfff})
		a.JumpIf(bpf.JumpEqual, 100, "ok", "other")
		a.Label("ok")
		a.Emit(bpf.LoadExtension{Num: bpf.ExtInterfaceIndex})
		a.JumpIf(bpf.JumpGreaterThan, 0, "ok2", "other")
		a.Label("ok2")
		a.Emit(bpf.LoadExtension{Num: bpf.ExtMark}, bpf.RetA{})
		a.Label("other")
		a.Emit(
			bpf.LoadExtension{Num: bpf.ExtCPUID},
			bpf.RawInstruction{Op: 0x28, K: 0xfffff000 + uint32(bpf.ExtProto)}, // ldh #proto
			bpf.RawInstruction{Op: 0x30, K: 0xfffff000 + uint32(bpf.ExtQueue)}, // ldb #queue
			bpf.RetA{},
		)
	},
	"jumps": func(a *bpf.Assembler) {
		a.Emit(bpf.LoadAbsolute{Off: 0, Size: 4})
		a.Jump("skip")
		a.Emit(bpf.RetConstant{Val: 1})
		a.Label("skip")
		a.Jump("mid")
		a.Emit(bpf.RetConstant{Val: 2})
		a.Label("mid")
		a.JumpIf(bpf.JumpEqual, 7, "seven", "end")
		a.Label("seven")
		a.Jump("end")
		a.Emit(bpf.RetConstant{Val: 3})
		a.Label("end")
		a.Emit(bpf.RetConstant{Val: 4})
	},
	"alu": func(a *bpf.Assembler) {
		a.Emit(
			bpf.LoadConstant{Dst: bpf.RegX, Val: 3},
			bpf.LoadAbsolute{Off: 0, Size: 4},
			bpf.ALUOpConstant{Op: bpf.ALUOpAdd, Val: 1},
			bpf.ALUOpX{Op: bpf.ALUOpSub},
			bpf.ALUOpConstant{Op: bpf.ALUOpMul, Val: 6},
			bpf.ALUOpConstant{Op: bpf.ALUOpDiv, Val: 2},
			bpf.ALUOpConstant{Op: bpf.ALUOpMod, Val: 7},
			bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xff},
			bpf.ALUOpConstant{Op: bpf.ALUOpOr, Val: 0x100},
			bpf.ALUOpX{Op: bpf.ALUOpXor},
			bpf.ALUOpConstant{Op: bpf.ALUOpShiftLeft, Val: 4},
			bpf.ALUOpConstant{Op: bpf.ALUOpShiftRight, Val: 2},
			bpf.NegateA{},
			bpf.TAX{},
			bpf.TXA{},
			bpf.ALUOpX{Op: bpf.ALUOpAdd},
			bpf.ALUOpX{Op: bpf.ALUOpDiv},
		)
		a.JumpIf(bpf.JumpGreaterThan, 1000, "big", "")
		a.Emit(bpf.RetA{})
		a.Label("big")
		a.Emit(bpf.RetConstant{Val: 0xffffffff})
	},
}

// TestAssemblerMatchesBPFAsm compares the Assembler with the Linux kernel's
// bpf_asm (see testdata/asm/gen.sh) over the same programs.
func TestAssemblerMatchesBPFAsm(t *testing.T) {
	files, err := filepath.Glob("testdata/asm/*.bpf")
	if err != nil || len(files) == 0 {
		t.Fatalf("no testdata/asm programs: %v", err)
	}
	if len(files) != len(asmPrograms) {
		t.Errorf("%d .bpf files, %d Go programs", len(files), len(asmPrograms))
	}
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".bpf")
		t.Run(name, func(t *testing.T) {
			build, ok := asmPrograms[name]
			if !ok {
				t.Fatalf("no Go program for %s", f)
			}
			dd, err := os.ReadFile("testdata/asm/" + name + ".dd")
			if err != nil {
				t.Fatal(err)
			}
			want, err := bpf.ParseDD(bytes.NewReader(dd))
			if err != nil {
				t.Fatal(err)
			}
			var a bpf.Assembler
			build(&a)
			got, err := a.Assemble(bpf.WithStrictLabels())
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, want) {
				t.Errorf("assembled differently from bpf_asm\n got: %v\nwant: %v", got, want)
			}
			if string(bpf.Encode(got, binary.LittleEndian)) != string(bpf.Encode(want, binary.LittleEndian)) {
				t.Error("encoded bytes differ")
			}
			if _, err := bpf.NewRaw(got); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestAssemblerErrors(t *testing.T) {
	ret := bpf.RetConstant{Val: 1}
	tests := []struct {
		name  string
		build func(a *bpf.Assembler)
		opts  []bpf.AssembleOption
		want  []error
		label string
		index int
	}{
		{"undefined", func(a *bpf.Assembler) {
			a.Jump("nowhere")
			a.Emit(ret)
		}, nil, []error{bpf.ErrUndefinedLabel}, "nowhere", 0},
		{"duplicate", func(a *bpf.Assembler) {
			a.Label("x")
			a.Emit(ret)
			a.Label("x")
			a.Emit(ret)
		}, nil, []error{bpf.ErrDuplicateLabel}, "x", 1},
		{"backward", func(a *bpf.Assembler) {
			a.Label("top")
			a.Emit(bpf.LoadConstant{Dst: bpf.RegA, Val: 1})
			a.JumpIf(bpf.JumpEqual, 1, "top", "end")
			a.Label("end")
			a.Emit(ret)
		}, nil, []error{bpf.ErrJumpRange}, "top", 1},
		{"self", func(a *bpf.Assembler) {
			a.Label("me")
			a.Jump("me")
			a.Emit(ret)
		}, nil, []error{bpf.ErrJumpRange}, "me", 0},
		{"label after end", func(a *bpf.Assembler) {
			a.Jump("end")
			a.Emit(ret)
			a.Label("end")
		}, nil, []error{bpf.ErrJumpRange}, "end", 0},
		{"fall off end", func(a *bpf.Assembler) {
			a.Emit(bpf.LoadConstant{Dst: bpf.RegA, Val: 1})
			a.Jump("")
		}, nil, []error{bpf.ErrJumpRange}, "", 1},
		{"unused strict", func(a *bpf.Assembler) {
			a.Label("never")
			a.Emit(ret)
		}, []bpf.AssembleOption{bpf.WithStrictLabels()}, []error{bpf.ErrUnusedLabel}, "never", 0},
		{"empty name", func(a *bpf.Assembler) {
			a.Label("")
			a.Emit(ret)
		}, nil, []error{bpf.ErrUndefinedLabel}, "", 0},
		{"jump via Emit", func(a *bpf.Assembler) {
			a.Emit(bpf.Jump{Skip: 0}, ret)
		}, nil, []error{bpf.ErrInvalidInstruction}, "", 0},
		{"raw jump via Emit", func(a *bpf.Assembler) {
			a.Emit(bpf.RawInstruction{Op: 0x15}, ret)
		}, nil, []error{bpf.ErrInvalidInstruction}, "", 0},
		{"unknown condition", func(a *bpf.Assembler) {
			a.JumpIf(bpf.JumpTest(99), 1, "", "")
			a.Emit(ret)
		}, nil, []error{bpf.ErrInvalidInstruction}, "", 0},
		{"nil instruction", func(a *bpf.Assembler) {
			a.Emit(nil, ret)
		}, nil, []error{bpf.ErrInvalidInstruction}, "", 0},
		{"empty program", func(a *bpf.Assembler) {}, nil, []error{bpf.ErrInvalidProgram}, "", -1},
		{"no terminator", func(a *bpf.Assembler) {
			a.Emit(bpf.LoadConstant{Dst: bpf.RegA, Val: 1})
		}, nil, []error{bpf.ErrInvalidProgram}, "", -1},
		{"too long", func(a *bpf.Assembler) {
			for range bpf.MaxInstructions {
				a.Emit(bpf.LoadConstant{Dst: bpf.RegA, Val: 1})
			}
			a.Emit(ret)
		}, nil, []error{bpf.ErrInvalidProgram}, "", -1},
		{"several at once", func(a *bpf.Assembler) {
			a.Jump("a")
			a.Jump("b")
			a.Label("c")
			a.Label("c")
			a.Emit(ret)
		}, nil, []error{bpf.ErrUndefinedLabel, bpf.ErrDuplicateLabel}, "", -2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var a bpf.Assembler
			tc.build(&a)
			prog, err := a.Assemble(tc.opts...)
			if err == nil {
				t.Fatalf("no error, program %v", prog)
			}
			if prog != nil {
				t.Errorf("program returned with an error: %v", prog)
			}
			for _, w := range tc.want {
				if !errors.Is(err, w) {
					t.Errorf("error %v is not %v", err, w)
				}
			}
			if tc.index == -2 {
				var ae *bpf.AsmError
				if !errors.As(err, &ae) || !strings.Contains(err.Error(), `"a"`) || !strings.Contains(err.Error(), `"b"`) {
					t.Errorf("want every error reported, got %v", err)
				}
				return
			}
			if tc.index == -1 {
				return
			}
			var ae *bpf.AsmError
			if !errors.As(err, &ae) {
				t.Fatalf("not an *AsmError: %v", err)
			}
			if ae.Index != tc.index || ae.Label != tc.label {
				t.Errorf("AsmError{Index: %d, Label: %q}, want {%d, %q}", ae.Index, ae.Label, tc.index, tc.label)
			}
		})
	}
}

func TestAssemblerIdempotent(t *testing.T) {
	var a bpf.Assembler
	asmPrograms["chain"](&a)
	first, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	n := a.Len()
	second, err := a.Assemble()
	if err != nil || !slices.Equal(first, second) {
		t.Errorf("second Assemble differs: %v", err)
	}
	if a.Len() != n {
		t.Error("Assemble changed Len")
	}
	// The Assembler stays usable: add to it and assemble again.
	a.Label("more")
	a.Emit(bpf.RetConstant{Val: 9})
	third, err := a.Assemble()
	if err != nil || len(third) != len(first)+1 {
		t.Errorf("after Emit: len %d, %v", len(third), err)
	}
	// A failed Assemble reports the same on repeat and does not poison it.
	var b bpf.Assembler
	b.Jump("x")
	b.Emit(bpf.RetConstant{})
	_, e1 := b.Assemble()
	_, e2 := b.Assemble()
	if e1 == nil || e2 == nil || e1.Error() != e2.Error() {
		t.Errorf("errors differ: %v / %v", e1, e2)
	}
}

// condHolds is the reference meaning of a JumpTest.
func condHolds(c bpf.JumpTest, a, v uint32) bool {
	switch c {
	case bpf.JumpEqual:
		return a == v
	case bpf.JumpNotEqual:
		return a != v
	case bpf.JumpGreaterThan:
		return a > v
	case bpf.JumpLessThan:
		return a < v
	case bpf.JumpGreaterOrEqual:
		return a >= v
	case bpf.JumpLessOrEqual:
		return a <= v
	case bpf.JumpBitsSet:
		return a&v != 0
	case bpf.JumpBitsNotSet:
		return a&v == 0
	}
	panic("unknown condition")
}

// TestAssemblerConditions runs every JumpTest, with a constant and with X,
// and with a near or a far (trampolined) target on each side, on the VM. The
// verdict is 1 if the true label was taken and 2 for the false label.
func TestAssemblerConditions(t *testing.T) {
	conds := []bpf.JumpTest{
		bpf.JumpEqual, bpf.JumpNotEqual, bpf.JumpGreaterThan, bpf.JumpLessThan,
		bpf.JumpGreaterOrEqual, bpf.JumpLessOrEqual, bpf.JumpBitsSet, bpf.JumpBitsNotSet,
	}
	const val = 0x0f0
	inputs := []uint32{0, 1, 0x0ef, 0x0f0, 0x0f1, 0x100, 0xf0f0f0f0, 0xffffffff}
	for _, c := range conds {
		for _, useX := range []bool{false, true} {
			for _, far := range []string{"none", "true", "false"} {
				name := fmt.Sprintf("%v/x=%v/far=%s", c, useX, far)
				t.Run(name, func(t *testing.T) {
					var a bpf.Assembler
					a.Emit(bpf.LoadConstant{Dst: bpf.RegX, Val: val}, bpf.LoadAbsolute{Off: 0, Size: 4})
					pad := func() {
						for range 300 {
							a.Emit(bpf.LoadConstant{Dst: bpf.RegA, Val: 0})
						}
					}
					// The padding is never executed, it is only distance.
					if useX {
						a.JumpIfX(c, "T", "F")
					} else {
						a.JumpIf(c, val, "T", "F")
					}
					switch far {
					case "true":
						// T is behind padding and F is right here.
						a.Label("F")
						a.Emit(bpf.RetConstant{Val: 2})
						pad()
						a.Label("T")
						a.Emit(bpf.RetConstant{Val: 1})
					case "false":
						a.Label("T")
						a.Emit(bpf.RetConstant{Val: 1})
						pad()
						a.Label("F")
						a.Emit(bpf.RetConstant{Val: 2})
					default:
						a.Label("T")
						a.Emit(bpf.RetConstant{Val: 1})
						a.Label("F")
						a.Emit(bpf.RetConstant{Val: 2})
					}
					prog, err := a.Assemble(bpf.WithStrictLabels())
					if err != nil {
						t.Fatal(err)
					}
					wantTramp := far == "true" || far == "false"
					if gotTramp := len(prog) > a.Len(); gotTramp != wantTramp {
						t.Errorf("len %d vs %d emitted: trampoline = %v, want %v", len(prog), a.Len(), gotTramp, wantTramp)
					}
					vm, err := bpf.NewRaw(prog)
					if err != nil {
						t.Fatal(err)
					}
					for _, in := range inputs {
						pkt := binary.BigEndian.AppendUint32(nil, in)
						got, err := vm.Run(pkt)
						if err != nil {
							t.Fatal(err)
						}
						want := uint32(2)
						if condHolds(c, in, val) {
							want = 1
						}
						if got != want {
							t.Errorf("A=%#x: verdict %d, want %d", in, got, want)
						}
					}
				})
			}
		}
	}
}

// TestAssemblerBothFar has both targets of one jump out of reach, on every
// condition, with the negated ones swapping the labels.
func TestAssemblerBothFar(t *testing.T) {
	for _, c := range []bpf.JumpTest{bpf.JumpEqual, bpf.JumpNotEqual, bpf.JumpLessThan, bpf.JumpBitsNotSet} {
		var a bpf.Assembler
		a.Emit(bpf.LoadAbsolute{Off: 0, Size: 4})
		a.JumpIf(c, 5, "T", "F")
		for range 300 {
			a.Emit(bpf.LoadConstant{Dst: bpf.RegA, Val: 0})
		}
		a.Label("T")
		a.Emit(bpf.RetConstant{Val: 1})
		for range 300 {
			a.Emit(bpf.LoadConstant{Dst: bpf.RegA, Val: 0})
		}
		a.Label("F")
		a.Emit(bpf.RetConstant{Val: 2})
		prog, err := a.Assemble()
		if err != nil {
			t.Fatal(err)
		}
		if len(prog) != a.Len()+2 {
			t.Errorf("%v: len %d, want %d", c, len(prog), a.Len()+2)
		}
		vm, err := bpf.NewRaw(prog)
		if err != nil {
			t.Fatal(err)
		}
		for _, in := range []uint32{0, 4, 5, 6, 7} {
			got, _ := vm.Run(binary.BigEndian.AppendUint32(nil, in))
			want := uint32(2)
			if condHolds(c, in, 5) {
				want = 1
			}
			if got != want {
				t.Errorf("%v A=%d: verdict %d, want %d", c, in, got, want)
			}
		}
	}
}

// TestAssemblerSwapsNegated checks that JumpNotEqual and friends encode the
// way x/net/bpf encodes a JumpIf, by swapping the two sides.
func TestAssemblerSwapsNegated(t *testing.T) {
	for _, tc := range []struct {
		cond bpf.JumpTest
		op   uint16
	}{
		{bpf.JumpNotEqual, 0x15}, {bpf.JumpLessThan, 0x35}, {bpf.JumpLessOrEqual, 0x25}, {bpf.JumpBitsNotSet, 0x45},
	} {
		var a bpf.Assembler
		a.JumpIf(tc.cond, 7, "T", "F")
		a.Emit(bpf.RetConstant{Val: 0}) // skip 0: the false label comes first
		a.Label("F")
		a.Emit(bpf.RetConstant{Val: 1}) // pc 2: false label, skip 1
		a.Label("T")
		a.Emit(bpf.RetConstant{Val: 2}) // pc 3... true label, after F
		prog, err := a.Assemble()
		if err != nil {
			t.Fatal(err)
		}
		// Reference: x/net with the skips filled in by hand.
		ref, err := bpf.Assemble([]bpf.Instruction{
			bpf.JumpIf{Cond: tc.cond, Val: 7, SkipTrue: 2, SkipFalse: 1},
			bpf.RetConstant{Val: 0}, bpf.RetConstant{Val: 1}, bpf.RetConstant{Val: 2},
		})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(prog, ref) {
			t.Errorf("%v: got %v, want %v", tc.cond, prog, ref)
		}
		if prog[0].Op != tc.op || prog[0].Jt != 1 || prog[0].Jf != 2 {
			t.Errorf("%v: %+v, want op %#x jt=1 jf=2", tc.cond, prog[0], tc.op)
		}
	}
}

// TestAssemblerLongJumps runs a program whose jumps all exceed 255
// instructions: a dispatcher on the first byte over many handlers.
func TestAssemblerLongJumps(t *testing.T) {
	var a bpf.Assembler
	a.Emit(bpf.LoadAbsolute{Off: 0, Size: 1})
	const handlers = 40
	for i := range handlers {
		a.JumpIf(bpf.JumpEqual, uint32(i), fmt.Sprintf("h%d", i), "")
	}
	a.Emit(bpf.RetConstant{Val: 1000})
	for i := range handlers {
		a.Label(fmt.Sprintf("h%d", i))
		// Each handler is 20 instructions of straight-line code.
		for range 19 {
			a.Emit(bpf.LoadAbsolute{Off: 1, Size: 1})
		}
		a.Emit(bpf.RetConstant{Val: uint32(100 + i)})
	}
	prog, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	if len(prog) <= a.Len() {
		t.Fatalf("no trampoline was needed, len %d", len(prog))
	}
	vm, err := bpf.NewRaw(prog)
	if err != nil {
		t.Fatal(err)
	}
	for in := range 60 {
		want := uint32(1000)
		if in < handlers {
			want = uint32(100 + in)
		}
		got, err := vm.Run([]byte{byte(in), 0})
		if err != nil || got != want {
			t.Errorf("input %d: got %d, %v; want %d", in, got, err, want)
		}
	}
	// A far unconditional jump has a 32-bit offset and needs no trampoline.
	var b bpf.Assembler
	b.Jump("end")
	for range 5000 {
		b.Emit(bpf.LoadAbsolute{Off: 0, Size: 1})
	}
	b.Label("end")
	b.Emit(bpf.RetConstant{Val: 1})
	if _, err := b.Assemble(); !errors.Is(err, bpf.ErrInvalidProgram) {
		t.Errorf("over 4096 instructions: %v", err)
	}
	var c bpf.Assembler
	c.Jump("end")
	for range 3000 {
		c.Emit(bpf.LoadAbsolute{Off: 0, Size: 1})
	}
	c.Label("end")
	c.Emit(bpf.RetConstant{Val: 7})
	prog, err = c.Assemble()
	if err != nil || len(prog) != 3002 || prog[0].K != 3000 {
		t.Fatalf("far JA: len %d, %v", len(prog), err)
	}
	vm, _ = bpf.NewRaw(prog)
	if got, _ := vm.Run([]byte{0}); got != 7 {
		t.Errorf("far JA verdict %d", got)
	}
}

// TestAssemblerSeccompShape checks that the output of a seccomp-shaped
// program passes ValidateSeccomp.
func TestAssemblerSeccompShape(t *testing.T) {
	var a bpf.Assembler
	a.Emit(bpf.LoadAbsolute{Off: 0, Size: 4})
	a.JumpIf(bpf.JumpEqual, 59, "kill", "")
	a.JumpIf(bpf.JumpGreaterOrEqual, 0x40000000, "kill", "ok")
	a.Label("ok")
	a.Emit(bpf.RetConstant{Val: bpf.SeccompRetAllow})
	a.Label("kill")
	a.Emit(bpf.RetConstant{Val: bpf.SeccompRetKillProcess})
	prog, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	if err := bpf.ValidateSeccomp(prog); err != nil {
		t.Error(err)
	}
}

// fuzzProgram builds a random forward program from seed: n items, each a
// plain instruction, a conditional jump or a JA (preceded by a marker),
// every one jumping to a random later item or falling through. It returns
// the assembler and, per item, its kind and targets (-1 is fall through).
type fuzzItem struct {
	kind   int // 0 plain, 1 cond, 2 ja
	cond   bpf.JumpTest
	t, f   int // logical targets, item indexes
	sT, sF string
}

func buildFuzz(seed uint64, n int) (*bpf.Assembler, []fuzzItem) {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	conds := []bpf.JumpTest{
		bpf.JumpEqual, bpf.JumpNotEqual, bpf.JumpGreaterThan, bpf.JumpLessThan,
		bpf.JumpGreaterOrEqual, bpf.JumpLessOrEqual, bpf.JumpBitsSet, bpf.JumpBitsNotSet,
	}
	items := make([]fuzzItem, n)
	need := map[int]bool{}
	pick := func(i int) (int, string) {
		if rng.IntN(4) == 0 {
			return i + 1, "" // fall through
		}
		var j int
		switch rng.IntN(3) {
		case 0:
			j = i + 1 + rng.IntN(min(8, n-i))
		case 1:
			j = n - rng.IntN(min(4, n-i))
		default:
			j = i + 1 + rng.IntN(n-i)
		}
		if j <= i {
			j = i + 1
		}
		need[j] = true
		return j, fmt.Sprintf("L%d", j)
	}
	for i := 0; i < n; i++ {
		it := &items[i]
		switch rng.IntN(5) {
		case 0:
			it.kind = 2
			it.t, it.sT = pick(i)
		case 1, 2, 3:
			it.kind = 1
			it.cond = conds[rng.IntN(len(conds))]
			it.t, it.sT = pick(i)
			it.f, it.sF = pick(i)
		}
	}
	a := new(bpf.Assembler)
	for i, it := range items {
		if need[i] {
			a.Label(fmt.Sprintf("L%d", i))
		}
		switch it.kind {
		case 0:
			a.Emit(bpf.LoadConstant{Dst: bpf.RegA, Val: uint32(i)})
		case 1:
			a.JumpIf(it.cond, uint32(i), it.sT, it.sF)
		case 2:
			a.Emit(bpf.LoadConstant{Dst: bpf.RegA, Val: uint32(i)}) // marker
			a.Jump(it.sT)
		}
	}
	if need[n] {
		a.Label(fmt.Sprintf("L%d", n))
	}
	a.Emit(bpf.RetConstant{Val: uint32(n)})
	return a, items
}

// checkFuzz verifies that every branch of prog lands on the instruction of
// the item it was assembled to jump to.
func checkFuzz(t testing.TB, prog []bpf.RawInstruction, items []fuzzItem) {
	n := len(items)
	start := make([]int, n+1)
	isStart := map[int]bool{}
	p := 0
	for i := 0; i <= n; i++ {
		// An item begins at the next instruction that carries its marker.
		for ; p < len(prog); p++ {
			in := prog[p]
			marker := in.K == uint32(i) && (in.Op == 0x00 || in.Op&7 == 5 && in.Op != 0x05 || i == n && in.Op == 0x06)
			if marker {
				break
			}
		}
		if p >= len(prog) {
			t.Fatalf("item %d has no instruction", i)
		}
		start[i] = p
		isStart[p] = true
		p++
	}
	// land follows a branch to position q, through a trampoline if q is not
	// the start of an item.
	land := func(q int) int {
		if !isStart[q] {
			ja := prog[q]
			if ja.Op != 0x05 {
				t.Fatalf("branch lands on %+v at %d, neither an item nor a trampoline", ja, q)
			}
			q += 1 + int(ja.K)
		}
		return q
	}
	for i, it := range items {
		pc := start[i]
		switch it.kind {
		case 1:
			in := prog[pc]
			jt, jf := in.Jt, in.Jf
			// The negated conditions have swapped sides.
			switch it.cond {
			case bpf.JumpNotEqual, bpf.JumpLessThan, bpf.JumpLessOrEqual, bpf.JumpBitsNotSet:
				jt, jf = jf, jt
			}
			if got, want := land(pc+1+int(jt)), start[it.t]; got != want {
				t.Fatalf("item %d: true branch lands on %d, want %d", i, got, want)
			}
			if got, want := land(pc+1+int(jf)), start[it.f]; got != want {
				t.Fatalf("item %d: false branch lands on %d, want %d", i, got, want)
			}
		case 2:
			ja := prog[pc+1]
			if ja.Op != 0x05 {
				t.Fatalf("item %d: marker not followed by JA", i)
			}
			if got, want := pc+2+int(ja.K), start[it.t]; got != want {
				t.Fatalf("item %d: JA lands on %d, want %d", i, got, want)
			}
		}
	}
}

func FuzzAssemble(f *testing.F) {
	for _, s := range []struct {
		seed uint64
		n    uint16
	}{{1, 10}, {2, 100}, {3, 600}, {4, 1200}, {5, 2}, {6, 1300}} {
		f.Add(s.seed, s.n)
	}
	f.Fuzz(func(t *testing.T, seed uint64, n uint16) {
		size := int(n)%1300 + 1
		a, items := buildFuzz(seed, size)
		prog, err := a.Assemble()
		if err != nil {
			if errors.Is(err, bpf.ErrInvalidProgram) && size > 1000 {
				return // trampolines pushed it over the limit
			}
			t.Fatal(err)
		}
		if err := bpf.Validate(prog); err != nil {
			t.Fatal(err)
		}
		checkFuzz(t, prog, items)
		again, err := a.Assemble()
		if err != nil || !slices.Equal(prog, again) {
			t.Fatalf("not idempotent: %v", err)
		}
	})
}
