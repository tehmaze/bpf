package ebpf

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

func TestVerifyRejects(t *testing.T) {
	arr := maps.NewArray(16, 1)
	hash := maps.NewHash(4, 4, 1)
	opts := []Option{WithMaps(arr, hash)}
	badInsn, badProg, badHelper := bpf.ErrInvalidInstruction, bpf.ErrInvalidProgram, bpf.ErrUnknownHelper
	mapLoad := func(src Register, idx int32, hi uint32) Instruction {
		return Instruction{Op: OpLdImm64, Dst: R1, Src: src, Imm: idx, Imm64: uint64(hi)<<32 | uint64(uint32(idx))}
	}
	cases := []struct {
		name  string
		insns []Instruction
		err   error
		pc    int
	}{
		{"empty", nil, badProg, -1},
		{"unknown opcode", prog(movK(R0, 0), Instruction{Op: 0xf0}, exit()), badInsn, 1},
		{"dst out of range", prog(movK(R0, 0), Instruction{Op: OpExit, Dst: 11}), badInsn, 1},
		{"src out of range", prog(movX(R0, 12), exit()), badInsn, 0},
		{"write r10 mov", prog(movK(R0, 0), movK(R10, 1), exit()), badInsn, 1},
		{"write r10 ldx", prog(ldx(SizeDW, R10, R1, 0), exit()), badInsn, 0},
		{"write r10 lddw", prog(movK(R0, 0), ld64(R10, 1), exit()), badInsn, 1},
		{"reserved alu offset", prog(withOff(alu64K(ALUAdd, R0, 1), 4), exit()), badInsn, 0},
		{"bad atomic op", prog(atomicOp(SizeDW, 0x70, R1, R2, 0), exit()), badInsn, 0},
		{"jump past end", prog(movK(R0, 0), ja(3), exit()), badProg, 1},
		{"jump before start", prog(jmpK(JumpEQ, R0, 0, -2), exit()), badProg, 0},
		{"jump into lddw", prog(jmpK(JumpEQ, R0, 0, 1), ld64(R0, 1), exit()), badProg, 0},
		{"call into lddw", prog(call(1), ld64(R0, 1), exit()), badProg, 0},
		{"falls off the end", prog(movK(R0, 0)), badProg, 0},
		{"ends in call", prog(movK(R0, 0), callH(HelperKtimeGetNS)), badProg, 1},
		{"unknown helper", prog(callH(4242), exit()), badHelper, 0},
		{"unknown helper late", prog(movK(R0, 0), callH(HelperKtimeGetNS), callH(-1), exit()), badHelper, 2},
		{"call with dst", prog(Instruction{Op: OpCall, Dst: 1, Imm: HelperKtimeGetNS}, exit()), badInsn, 0},
		{"call with off", prog(Instruction{Op: OpCall, Off: 1, Imm: HelperKtimeGetNS}, exit()), badInsn, 0},
		{"kfunc", prog(Instruction{Op: OpCall, Src: CallKfunc, Imm: 1}, exit()), badInsn, 0},
		{"callx reserved imm", prog(Instruction{Op: OpCall | Opcode(SourceX), Dst: R1, Imm: 5}, exit()), badInsn, 0},
		{"map index high", prog(mapLoad(PseudoMapFD, 2, 0), exit()), badInsn, 0},
		{"map index negative", prog(mapLoad(PseudoMapFD, -1, 0), exit()), badInsn, 0},
		{"map fd second imm", prog(movK(R0, 0), mapLoad(PseudoMapFD, 0, 1), exit()), badInsn, 1},
		{"map value of hash", prog(mapLoad(PseudoMapValue, 1, 0), exit()), badInsn, 0},
		{"map value offset", prog(mapLoad(PseudoMapValue, 0, 16), exit()), badInsn, 0},
		{"btf id pseudo", prog(mapLoad(PseudoBTFID, 0, 0), exit()), badInsn, 0},
		{"func pseudo", prog(mapLoad(PseudoFunc, 0, 0), exit()), badInsn, 0},
		{"too long", func() []Instruction {
			p := make([]Instruction, MaxInstructions+1)
			for i := range p {
				p[i] = movK(R0, 0)
			}
			p[len(p)-1] = exit()
			return p
		}(), badProg, MaxInstructions},
	}
	if len(cases) < 20 {
		t.Fatal("table too small")
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for what, verr := range map[string]error{
				"Verify": Validate(c.insns, opts...),
				"New":    func() error { _, err := New(c.insns, opts...); return err }(),
			} {
				if !errors.Is(verr, c.err) {
					t.Fatalf("%s: err = %v, want %v", what, verr, c.err)
				}
				if c.pc >= 0 {
					wantErrAt(t, verr, c.err, c.pc)
				}
			}
		})
	}
}

func TestVerifyAccepts(t *testing.T) {
	arr := maps.NewArray(16, 1)
	hash := maps.NewHash(4, 4, 1)
	for name, p := range map[string][]Instruction{
		"known helper":    prog(callH(HelperKtimeGetNS), exit()),
		"map fd":          prog(ldMap(R1, 1), exit()),
		"map value":       prog(ldMapValue(R1, 0, 15), exit()),
		"callx":           prog(Instruction{Op: OpCall | Opcode(SourceX), Dst: R3}, exit()),
		"loop":            prog(movK(R0, 0), ja(-2)),
		"tail and local":  prog(call(1), exit(), callH(HelperTailCall), exit()),
		"back edge cond":  prog(movK(R0, 1), jmpK(JumpNE, R0, 0, -2), exit()),
		"call to last fn": prog(call(1), exit(), exit()),
	} {
		if err := Validate(p, WithMaps(arr, hash)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Exactly MaxInstructions slots is allowed.
	p := make([]Instruction, MaxInstructions)
	for i := range p {
		p[i] = movK(R0, 0)
	}
	p[len(p)-1] = exit()
	if err := Validate(p); err != nil {
		t.Errorf("max length: %v", err)
	}
	// Map loads need a map list.
	if err := Validate(prog(ldMap(R1, 0), exit())); !errors.Is(err, bpf.ErrInvalidInstruction) {
		t.Errorf("no maps: %v", err)
	}
	// Verify against a custom helper set.
	set := NewHelperSet()
	set.Register(77, func(*Call) (uint64, error) { return 0, nil })
	if err := Validate(prog(callH(77), exit()), WithHelpers(set)); err != nil {
		t.Error(err)
	}
	if err := Validate(prog(callH(HelperKtimeGetNS), exit()), WithHelpers(set)); !errors.Is(err, bpf.ErrUnknownHelper) {
		t.Error(err)
	}
	// nil options are ignored.
	if err := Validate(prog(exit()), nil, WithHelpers(nil)); err != nil {
		t.Error(err)
	}
}
