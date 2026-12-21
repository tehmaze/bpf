package ebpf

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
)

// helperXDPBuffLen is bpf_xdp_get_buff_len, introduced in Linux 5.18.
const helperXDPBuffLen = 188

// helperKtimeGetNS is bpf_ktime_get_ns, present on every target.
const helperKtimeGetNS = 5

func reachOptions(t *testing.T, v string) []Option {
	t.Helper()
	set := NewHelperSet()
	set.Register(helperXDPBuffLen, func(*Call) (uint64, error) { return 7, nil })
	set.Register(helperKtimeGetNS, func(*Call) (uint64, error) { return 1, nil })
	return []Option{WithHelpers(set), WithKernel(mustVersion(t, v))}
}

func TestKernelGateSkipsDeadCode(t *testing.T) {
	gated := callH(helperXDPBuffLen)
	// skipIf returns "if r1 <cond> imm skip the call", with r1 set by setup.
	skipIf := func(setup []Instruction, cond Instruction) []Instruction {
		return prog(movK(R0, 0), setup, cond, gated, exit())
	}
	// gateIf is the same with the call as the jump target.
	gateIf := func(setup []Instruction, cond Instruction) []Instruction {
		cond.Off = 1
		return prog(movK(R0, 0), setup, cond, exit(), gated, exit())
	}
	set := func(v int32) []Instruction { return []Instruction{movK(R1, v)} }
	eq0 := jmpK(JumpEQ, R1, 0, 1)
	cases := []struct {
		name    string
		insns   []Instruction
		refused bool
	}{
		{"jeq const taken", skipIf(set(0), eq0), false},
		{"jeq const not taken", skipIf(set(1), eq0), true},
		{"jne const not taken", gateIf(set(0), jmpK(JumpNE, R1, 0, 0)), false},
		{"jne const taken", gateIf(set(1), jmpK(JumpNE, R1, 0, 0)), true},
		{"jset const", gateIf(set(4), jmpK(JumpSET, R1, 3, 0)), false},
		{"jset const live", gateIf(set(5), jmpK(JumpSET, R1, 3, 0)), true},
		{"register operand", skipIf([]Instruction{movK(R1, 3), movK(R2, 3)}, jmpX(JumpEQ, R1, R2, 1)), false},
		{"register operand differs", skipIf([]Instruction{movK(R1, 3), movK(R2, 4)}, jmpX(JumpEQ, R1, R2, 1)), true},
		// Only the low 32 bits count in a 32-bit jump.
		{"jmp32 ignores the high half", skipIf([]Instruction{ld64(R1, 1<<32)}, jmp32K(JumpEQ, R1, 0, 1)), false},
		{"jmp64 sees the high half", skipIf([]Instruction{ld64(R1, 1<<32)}, eq0), true},
		{"jmp32 sign", gateIf([]Instruction{ld64(R1, 0xffffffff)}, jmp32K(JumpSGT, R1, 0, 0)), false},
		{"jmp32 unsigned", gateIf([]Instruction{ld64(R1, 0xffffffff)}, jmp32K(JumpGT, R1, 0, 0)), true},
		{"signed compare", gateIf(set(-1), jmpK(JumpSGT, R1, 0, 0)), false},
		{"unsigned compare", gateIf(set(-1), jmpK(JumpGT, R1, 0, 0)), true},
		{"signed less", gateIf(set(-1), jmpK(JumpSLT, R1, 0, 0)), true},
		{"signed less or equal", gateIf(set(1), jmpK(JumpSLE, R1, 0, 0)), false},
		{"unsigned less", gateIf(set(1), jmpK(JumpLT, R1, 1, 0)), false},
		{"unsigned greater or equal", gateIf(set(1), jmpK(JumpGE, R1, 1, 0)), true},
		{"mov32 zero-extends", skipIf([]Instruction{ld64(R1, ^uint64(0)), alu32K(ALUMov, R1, -1)}, jmpK(JumpEQ, R1, -1, 1)), true},
		{"register copy and add", gateIf([]Instruction{movK(R1, 0), movX(R2, R1), alu64K(ALUAdd, R2, 1)}, jmpK(JumpNE, R2, 1, 0)), false},
		{"register copy and add live", gateIf([]Instruction{movK(R1, 0), movX(R2, R1), alu64K(ALUAdd, R2, 2)}, jmpK(JumpNE, R2, 1, 0)), true},
		{"shift and mask", gateIf([]Instruction{movK(R1, 1), alu64K(ALULsh, R1, 4), alu64K(ALUAnd, R1, 0x10), alu64K(ALURsh, R1, 4)}, jmpK(JumpEQ, R1, 0, 0)), false},
		{"32-bit add wraps", gateIf([]Instruction{movK(R1, -1), alu32K(ALUAdd, R1, 1)}, jmpK(JumpNE, R1, 0, 0)), false},
		// The destination of a call or a load is unknown.
		{"after a helper call", skipIf([]Instruction{movK(R1, 0), callH(helperKtimeGetNS)}, eq0), true},
		{"after a load", skipIf([]Instruction{ldx(SizeW, R1, R10, -8)}, eq0), true},
		{"unknown context register", skipIf(nil, jmpK(JumpEQ, R2, 0, 1)), true},
		// Registers a multiplication leaves unfolded are unknown.
		{"unfolded op", skipIf([]Instruction{movK(R1, 2), alu64K(ALUMul, R1, 0)}, eq0), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := Validate(c.insns, reachOptions(t, "5.15")...)
			if c.refused {
				if !errors.Is(err, ErrUnsupportedByKernel) {
					t.Fatalf("err = %v, want ErrUnsupportedByKernel", err)
				}
			} else if err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
			// The target that has the helper accepts everything.
			if err := Validate(c.insns, reachOptions(t, "5.18")...); err != nil {
				t.Fatalf("5.18: %v", err)
			}
		})
	}
}

func TestKernelGateDeadCallRuns(t *testing.T) {
	insns := prog(movK(R0, 5), movK(R1, 0), jmpK(JumpEQ, R1, 0, 1), callH(helperXDPBuffLen), exit())
	vm, err := New(insns, reachOptions(t, "5.15")...)
	if err != nil {
		t.Fatal(err)
	}
	got, err := vm.Run(nil)
	if err != nil || got != 5 {
		t.Fatalf("Run = %d, %v; want 5", got, err)
	}
}

func TestKernelGateMergedPaths(t *testing.T) {
	merge := func(a, b int32) []Instruction {
		return prog(
			movK(R0, 0),
			ldx(SizeW, R3, R1, 0),
			jmpK(JumpEQ, R3, 0, 2),
			movK(R2, a),
			ja(1),
			movK(R2, b),
			jmpK(JumpEQ, R2, 7, 1),
			callH(helperXDPBuffLen),
			exit(),
		)
	}
	// Both paths set 7: the call is dead. Different constants: unknown.
	if err := Validate(merge(7, 7), reachOptions(t, "5.15")...); err != nil {
		t.Errorf("equal constants: %v", err)
	}
	if err := Validate(merge(7, 8), reachOptions(t, "5.15")...); !errors.Is(err, ErrUnsupportedByKernel) {
		t.Errorf("different constants: err = %v, want ErrUnsupportedByKernel", err)
	}
}

func TestKernelGateSubprograms(t *testing.T) {
	gated := callH(helperXDPBuffLen)
	cases := []struct {
		name    string
		insns   []Instruction
		refused bool
	}{
		{"called", prog(movK(R0, 0), call(1), exit(), gated, exit()), true},
		{"never called", prog(movK(R0, 0), exit(), gated, exit()), false},
		{"referenced by address", prog(movK(R0, 0), ldFunc(R1, 2), exit(), gated, exit()), true},
		{"called from dead code", prog(movK(R0, 0), jmpK(JumpEQ, R0, 0, 1), call(1), exit(), gated, exit()), false},
		{"return value is unknown after a call", prog(movK(R0, 0), call(3), jmpK(JumpEQ, R0, 0, 1), gated, exit(), exit()), true},
		{"callee-saved register survives a call", prog(movK(R6, 0), call(3), jmpK(JumpEQ, R6, 0, 1), gated, exit(), exit()), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := Validate(c.insns, reachOptions(t, "5.15")...)
			if c.refused != errors.Is(err, ErrUnsupportedByKernel) || (!c.refused && err != nil) {
				t.Fatalf("err = %v, refused want %v", err, c.refused)
			}
		})
	}
}

func TestKernelGateDeadISA(t *testing.T) {
	v419 := WithKernel(bpf.KernelVersion{Major: 4, Minor: 19})
	jmp32 := jmp32K(JumpEQ, R0, 0, 0)
	atomic := atomicOp(SizeDW, AtomicCmpXchg, R10, R1, -8)
	for _, c := range []struct {
		name string
		ins  Instruction
	}{{"jmp32", jmp32}, {"cmpxchg", atomic}, {"gotol", gotol(0)}} {
		for _, v := range []int32{0, 1} {
			insns := prog(movK(R0, 0), movK(R1, v), jmpK(JumpEQ, R1, 0, 1), c.ins, exit())
			err := Validate(insns, v419)
			if v == 0 && err != nil {
				t.Errorf("%s dead: %v", c.name, err)
			}
			if v == 1 && !errors.Is(err, ErrUnsupportedByKernel) {
				t.Errorf("%s live: err = %v, want ErrUnsupportedByKernel", c.name, err)
			}
		}
	}
}

func TestKernelGateDeadKfunc(t *testing.T) {
	kf := Instruction{Op: OpCall, Src: CallKfunc, Imm: 7}
	opt := WithKernel(bpf.KernelVersion{Major: 4, Minor: 19})
	dead := prog(movK(R0, 0), movK(R1, 0), jmpK(JumpEQ, R1, 0, 1), kf, exit())
	live := prog(movK(R0, 0), movK(R1, 1), jmpK(JumpEQ, R1, 0, 1), kf, exit())
	// Dead code is still resolved structurally: with no extern for the
	// kfunc the program is invalid, but not unsupported.
	err := Validate(dead, opt)
	if !errors.Is(err, bpf.ErrInvalidInstruction) || errors.Is(err, ErrUnsupportedByKernel) {
		t.Errorf("dead: err = %v, want only ErrInvalidInstruction", err)
	}
	if err := Validate(live, opt); !errors.Is(err, ErrUnsupportedByKernel) {
		t.Errorf("live: err = %v, want ErrUnsupportedByKernel", err)
	}
}

// TestKernelGateUnknownHelperDeadAndLive checks that a call of a helper that
// does not exist is left alone where a constant branch makes it unreachable,
// as the kernel's verifier does (libbpf poisons the calls it cannot resolve
// this way), and refused where it can run.
func TestKernelGateUnknownHelperDeadAndLive(t *testing.T) {
	dead := prog(movK(R0, 0), movK(R1, 0), jmpK(JumpEQ, R1, 0, 1), callH(9999), exit())
	live := prog(movK(R0, 0), movK(R1, 1), jmpK(JumpEQ, R1, 0, 1), callH(9999), exit())
	opt := WithKernel(mustVersion(t, "5.15"))
	if err := Validate(dead, opt); err != nil {
		t.Errorf("dead: err = %v, want nil", err)
	}
	if err := Validate(live, opt); !errors.Is(err, bpf.ErrUnknownHelper) {
		t.Errorf("live: err = %v, want ErrUnknownHelper", err)
	}
}
