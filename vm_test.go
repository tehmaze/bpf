package bpf

import (
	"errors"
	"sync"
	"testing"
)

func mustRun(t *testing.T, prog []Instruction, pkt []byte) uint32 {
	t.Helper()
	vm, err := New(prog)
	if err != nil {
		t.Fatal(err)
	}
	got, err := vm.Run(pkt)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

var pkt16 = []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff, 0x45}

func TestRunLoads(t *testing.T) {
	for _, tc := range []struct {
		name string
		prog []Instruction
		pkt  []byte
		want uint32
	}{
		{"abs byte", []Instruction{LoadAbsolute{Off: 8, Size: 1}, RetA{}}, pkt16, 0xf9},
		{"abs half", []Instruction{LoadAbsolute{Off: 0, Size: 2}, RetA{}}, pkt16, 0x0102},
		{"abs word", []Instruction{LoadAbsolute{Off: 8, Size: 4}, RetA{}}, pkt16, 0xf9fafbfc},
		{"abs last byte", []Instruction{LoadAbsolute{Off: 15, Size: 1}, RetA{}}, pkt16, 0x45},
		{"abs word at end", []Instruction{LoadAbsolute{Off: 12, Size: 4}, RetA{}}, pkt16, 0xfdfeff45},
		{"abs word oob by one", []Instruction{LoadAbsolute{Off: 13, Size: 4}, RetConstant{Val: 7}}, pkt16, 0},
		{"abs byte oob", []Instruction{LoadAbsolute{Off: 16, Size: 1}, RetConstant{Val: 7}}, pkt16, 0},
		{"abs on empty", []Instruction{LoadAbsolute{Off: 0, Size: 1}, RetConstant{Val: 7}}, nil, 0},
		{"abs huge offset", []Instruction{LoadAbsolute{Off: 0x7fffffff, Size: 1}, RetConstant{Val: 7}}, pkt16, 0},
		{"abs negative offset", []Instruction{LoadAbsolute{Off: 0xffff0000, Size: 1}, RetConstant{Val: 7}}, pkt16, 0},
		{"abs network-relative offset unsupported", []Instruction{LoadAbsolute{Off: 0xfff00000, Size: 1}, RetConstant{Val: 7}}, pkt16, 0},
		{"abs link-layer offset", []Instruction{LoadAbsolute{Off: 0xffe00003, Size: 1}, RetA{}}, pkt16, 4},
		{"ind", []Instruction{LoadConstant{Dst: RegX, Val: 4}, LoadIndirect{Off: 2, Size: 2}, RetA{}}, pkt16, 0x0708},
		{"ind oob", []Instruction{LoadConstant{Dst: RegX, Val: 14}, LoadIndirect{Off: 1, Size: 2}, RetConstant{Val: 7}}, pkt16, 0},
		{"ind wraps like int32", []Instruction{LoadConstant{Dst: RegX, Val: 0xffffffff}, LoadIndirect{Off: 2, Size: 1}, RetA{}}, pkt16, 2},
		{"ind negative", []Instruction{LoadConstant{Dst: RegX, Val: 0xfffffff0}, LoadIndirect{Off: 0, Size: 1}, RetConstant{Val: 7}}, pkt16, 0},
		{"msh", []Instruction{LoadMemShift{Off: 15}, TXA{}, RetA{}}, pkt16, 20},
		{"msh keeps A", []Instruction{LoadConstant{Dst: RegA, Val: 9}, LoadMemShift{Off: 15}, RetA{}}, pkt16, 9},
		{"msh oob", []Instruction{LoadMemShift{Off: 16}, RetConstant{Val: 7}}, pkt16, 0},
		{"len", []Instruction{LoadExtension{Num: ExtLen}, RetA{}}, pkt16, 16},
		{"len empty", []Instruction{LoadExtension{Num: ExtLen}, RetA{}}, nil, 0},
		{"ldx len", []Instruction{LoadConstant{Dst: RegX, Val: 0}, TXA{}, RetA{}}, pkt16, 0},
		{"imm", []Instruction{LoadConstant{Dst: RegA, Val: 0xdeadbeef}, RetA{}}, nil, 0xdeadbeef},
		{"immx", []Instruction{LoadConstant{Dst: RegX, Val: 5}, TXA{}, RetA{}}, nil, 5},
		{"ret const", []Instruction{RetConstant{Val: 0xffffffff}}, nil, 0xffffffff},
		{"tax txa", []Instruction{LoadConstant{Dst: RegA, Val: 3}, TAX{}, LoadConstant{Dst: RegA, Val: 0}, TXA{}, RetA{}}, nil, 3},
		{"registers start at zero", []Instruction{TXA{}, RetA{}}, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := mustRun(t, tc.prog, tc.pkt); got != tc.want {
				t.Errorf("got %#x, want %#x", got, tc.want)
			}
		})
	}
}

func TestRunLdxLen(t *testing.T) {
	vm, err := NewRaw([]RawInstruction{{Op: clsLDX | sizeW | modeLEN}, {Op: clsMISC | miscTXA}, {Op: clsRET | retA}})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := vm.Run(pkt16); got != 16 {
		t.Errorf("got %d, want 16", got)
	}
	if got, _ := vm.RunPacket(pkt16[:4], 1500); got != 1500 {
		t.Errorf("RunPacket got %d, want 1500", got)
	}
}

func TestRunALU(t *testing.T) {
	const a0 = 0xf0f0_1234
	for _, tc := range []struct {
		name string
		op   ALUOp
		val  uint32
		want uint32
	}{
		{"add", ALUOpAdd, 0x10, a0 + 0x10},
		{"add wraps", ALUOpAdd, 0xffffffff, a0 - 1},
		{"sub", ALUOpSub, 0x34, a0 - 0x34},
		{"sub wraps", ALUOpSub, 0xffffffff, a0 + 1},
		{"mul", ALUOpMul, 3, uint32(a0 * 3 & 0xffffffff)},
		{"div unsigned", ALUOpDiv, 2, a0 / 2},
		{"mod unsigned", ALUOpMod, 1000, a0 % 1000},
		{"or", ALUOpOr, 0x0f, a0 | 0x0f},
		{"and", ALUOpAnd, 0xff, 0x34},
		{"xor", ALUOpXor, 0xffff, a0 ^ 0xffff},
		{"lsh", ALUOpShiftLeft, 4, uint32(a0 << 4 & 0xffffffff)},
		{"lsh 31", ALUOpShiftLeft, 31, 0},
		{"rsh is logical", ALUOpShiftRight, 4, a0 >> 4},
		{"rsh 31", ALUOpShiftRight, 31, 1},
	} {
		t.Run(tc.name+"/k", func(t *testing.T) {
			got := mustRun(t, []Instruction{LoadConstant{Dst: RegA, Val: a0}, ALUOpConstant{Op: tc.op, Val: tc.val}, RetA{}}, nil)
			if got != tc.want {
				t.Errorf("got %#x, want %#x", got, tc.want)
			}
		})
		if tc.val >= 32 && (tc.op == ALUOpShiftLeft || tc.op == ALUOpShiftRight) {
			continue
		}
		t.Run(tc.name+"/x", func(t *testing.T) {
			got := mustRun(t, []Instruction{
				LoadConstant{Dst: RegA, Val: a0}, LoadConstant{Dst: RegX, Val: tc.val},
				ALUOpX{Op: tc.op}, RetA{},
			}, nil)
			if got != tc.want {
				t.Errorf("got %#x, want %#x", got, tc.want)
			}
		})
	}
}

func TestRunNegate(t *testing.T) {
	if got := mustRun(t, []Instruction{LoadConstant{Dst: RegA, Val: 1}, NegateA{}, RetA{}}, nil); got != 0xffffffff {
		t.Errorf("-1 = %#x", got)
	}
	if got := mustRun(t, []Instruction{NegateA{}, RetA{}}, nil); got != 0 {
		t.Errorf("-0 = %#x", got)
	}
}

// TestRunShiftByX documents the kernel's behaviour for shifts by a register:
// the count is masked to five bits (BPF_ALU32 in ___bpf_prog_run uses
// SRC & 31), so a shift by 32 is a shift by 0 and not a shift out of the
// register as in x/net's VM. Constant shifts of 32 or more are rejected by
// Validate instead.
func TestRunShiftByX(t *testing.T) {
	for _, tc := range []struct {
		op   ALUOp
		x    uint32
		want uint32
	}{
		{ALUOpShiftLeft, 32, 0x80000001},
		{ALUOpShiftLeft, 33, 0x00000002},
		{ALUOpShiftLeft, 0xffffffff, 0x80000000},
		{ALUOpShiftRight, 32, 0x80000001},
		{ALUOpShiftRight, 63, 0x00000001},
		{ALUOpShiftRight, 0x100, 0x80000001},
	} {
		got := mustRun(t, []Instruction{
			LoadConstant{Dst: RegA, Val: 0x80000001}, LoadConstant{Dst: RegX, Val: tc.x},
			ALUOpX{Op: tc.op}, RetA{},
		}, nil)
		if got != tc.want {
			t.Errorf("op %v x=%d: got %#x, want %#x", tc.op, tc.x, got, tc.want)
		}
	}
}

func TestRunDivModByZeroX(t *testing.T) {
	for _, op := range []ALUOp{ALUOpDiv, ALUOpMod} {
		got := mustRun(t, []Instruction{
			LoadConstant{Dst: RegA, Val: 5}, LoadConstant{Dst: RegX, Val: 0},
			ALUOpX{Op: op}, RetConstant{Val: 99},
		}, nil)
		if got != 0 {
			t.Errorf("op %v: got %d, want 0", op, got)
		}
		// Non-zero X proceeds normally.
		got = mustRun(t, []Instruction{
			LoadConstant{Dst: RegA, Val: 7}, LoadConstant{Dst: RegX, Val: 4},
			ALUOpX{Op: op}, RetA{},
		}, nil)
		if want := map[ALUOp]uint32{ALUOpDiv: 1, ALUOpMod: 3}[op]; got != want {
			t.Errorf("op %v: got %d, want %d", op, got, want)
		}
	}
}

func TestRunConstantDivModByZeroRejected(t *testing.T) {
	for _, op := range []ALUOp{ALUOpDiv, ALUOpMod} {
		_, err := New([]Instruction{ALUOpConstant{Op: op, Val: 0}, RetA{}})
		if !errors.Is(err, ErrInvalidInstruction) {
			t.Errorf("op %v: err = %v", op, err)
		}
	}
}

func TestRunScratch(t *testing.T) {
	prog := []Instruction{
		LoadConstant{Dst: RegA, Val: 0x11}, StoreScratch{Src: RegA, N: 0},
		LoadConstant{Dst: RegX, Val: 0x22}, StoreScratch{Src: RegX, N: 15},
		LoadConstant{Dst: RegA, Val: 0}, LoadConstant{Dst: RegX, Val: 0},
		LoadScratch{Dst: RegA, N: 15}, LoadScratch{Dst: RegX, N: 0},
		ALUOpX{Op: ALUOpShiftLeft}, // 0x22 << 0x11
		RetA{},
	}
	if got := mustRun(t, prog, nil); got != 0x22<<0x11 {
		t.Errorf("got %#x", got)
	}
}

func TestRunScratchResetsEachRun(t *testing.T) {
	// A program that reads M[0] before writing it is rejected, so reset is
	// not observable through reads. Check instead that a run does not
	// leak state into the next: each run sees A = X = 0.
	vm, err := New([]Instruction{TXA{}, ALUOpConstant{Op: ALUOpAdd, Val: 1}, TAX{}, RetA{}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if got, _ := vm.Run(nil); got != 1 {
			t.Fatalf("run %d: got %d, want 1", i, got)
		}
	}
}

func TestRunJumps(t *testing.T) {
	for _, tc := range []struct {
		cond JumpTest
		a, v uint32
		want bool
	}{
		{JumpEqual, 5, 5, true}, {JumpEqual, 5, 6, false},
		{JumpNotEqual, 5, 6, true}, {JumpNotEqual, 5, 5, false},
		{JumpGreaterThan, 6, 5, true}, {JumpGreaterThan, 5, 5, false},
		{JumpGreaterThan, 0x80000000, 1, true}, // unsigned
		{JumpLessThan, 5, 6, true}, {JumpLessThan, 5, 5, false},
		{JumpGreaterOrEqual, 5, 5, true}, {JumpGreaterOrEqual, 4, 5, false},
		{JumpLessOrEqual, 5, 5, true}, {JumpLessOrEqual, 6, 5, false},
		{JumpBitsSet, 0b1010, 0b0010, true}, {JumpBitsSet, 0b1010, 0b0101, false},
		{JumpBitsNotSet, 0b1010, 0b0101, true}, {JumpBitsNotSet, 0b1010, 0b0010, false},
	} {
		check := func(t *testing.T, ins Instruction) {
			t.Helper()
			got := mustRun(t, []Instruction{
				LoadConstant{Dst: RegA, Val: tc.a}, LoadConstant{Dst: RegX, Val: tc.v},
				ins,
				RetConstant{Val: 1}, // false
				RetConstant{Val: 2}, // true
				RetConstant{Val: 3},
			}, nil)
			want := uint32(1)
			if tc.want {
				want = 2
			}
			if got != want {
				t.Errorf("got %d, want %d", got, want)
			}
		}
		t.Run("k", func(t *testing.T) {
			check(t, JumpIf{Cond: tc.cond, Val: tc.v, SkipTrue: 1, SkipFalse: 0})
		})
		t.Run("x", func(t *testing.T) {
			check(t, JumpIfX{Cond: tc.cond, SkipTrue: 1, SkipFalse: 0})
		})
	}
}

func TestRunJumpSkipBothWays(t *testing.T) {
	prog := []Instruction{
		LoadConstant{Dst: RegA, Val: 1},
		JumpIf{Cond: JumpEqual, Val: 1, SkipTrue: 2, SkipFalse: 1},
		RetConstant{Val: 10},
		RetConstant{Val: 20},
		RetConstant{Val: 30},
	}
	if got := mustRun(t, prog, nil); got != 30 {
		t.Errorf("true branch: got %d", got)
	}
	prog[0] = LoadConstant{Dst: RegA, Val: 2}
	if got := mustRun(t, prog, nil); got != 20 {
		t.Errorf("false branch: got %d", got)
	}
	prog = []Instruction{Jump{Skip: 2}, RetConstant{Val: 1}, RetConstant{Val: 2}, RetConstant{Val: 3}}
	if got := mustRun(t, prog, nil); got != 3 {
		t.Errorf("ja: got %d", got)
	}
}

func TestOOBStopsProgram(t *testing.T) {
	// The program must stop at the failing load rather than continue with
	// A = 0: the following instruction would return 5.
	prog := []Instruction{LoadAbsolute{Off: 100, Size: 4}, RetConstant{Val: 5}}
	if got := mustRun(t, prog, pkt16); got != 0 {
		t.Errorf("got %d", got)
	}
}

func TestNewRejectsExtensions(t *testing.T) {
	for _, ext := range []Extension{ExtProto, ExtType, ExtMark, ExtVLANTag, ExtRand, ExtCPUID, ExtPayloadOffset, ExtVLANProto} {
		_, err := New([]Instruction{LoadExtension{Num: ext}, RetA{}})
		var ie *InstructionError
		if !errors.Is(err, ErrInvalidInstruction) || !errors.As(err, &ie) || ie.PC != 0 {
			t.Errorf("ext %d: err = %v", ext, err)
		}
	}
	_, err := New([]Instruction{LoadExtension{Num: 1234}, RetA{}})
	if !errors.Is(err, ErrInvalidInstruction) {
		t.Errorf("unknown ext: err = %v", err)
	}
}

func TestNewErrors(t *testing.T) {
	if _, err := New(nil); !errors.Is(err, ErrInvalidProgram) {
		t.Errorf("empty: %v", err)
	}
	if _, err := New([]Instruction{LoadConstant{Dst: RegA}}); !errors.Is(err, ErrInvalidProgram) {
		t.Errorf("no ret: %v", err)
	}
	if _, err := New([]Instruction{StoreScratch{Src: RegA, N: 16}, RetA{}}); err == nil {
		t.Error("bad scratch accepted")
	}
	if _, err := NewRaw([]RawInstruction{{Op: 0xffff}}); !errors.Is(err, ErrInvalidInstruction) {
		t.Errorf("raw: %v", err)
	}
}

func TestNewAcceptsOptions(t *testing.T) {
	called := false
	_, err := New([]Instruction{RetConstant{Val: 1}}, func(*config) { called = true })
	if err != nil || !called {
		t.Errorf("err = %v, called = %v", err, called)
	}
}

func TestRunConcurrent(t *testing.T) {
	vm, err := New([]Instruction{
		LoadAbsolute{Off: 0, Size: 1}, StoreScratch{Src: RegA, N: 3},
		LoadScratch{Dst: RegX, N: 3}, ALUOpX{Op: ALUOpAdd}, RetA{},
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pkt := []byte{byte(g + 1)}
			for i := 0; i < 1000; i++ {
				if got, _ := vm.Run(pkt); got != uint32(2*(g+1)) {
					t.Errorf("goroutine %d: got %d", g, got)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestRunZeroAllocs(t *testing.T) {
	vm, err := NewRaw(tcpPort80)
	if err != nil {
		t.Fatal(err)
	}
	if n := testing.AllocsPerRun(100, func() { _, _ = vm.Run(benchPacket) }); n != 0 {
		t.Errorf("allocs per run = %v, want 0", n)
	}
}
