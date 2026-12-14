package bpf

import (
	"errors"
	"strings"
	"testing"
)

func ret0() RawInstruction { return RawInstruction{Op: clsRET | srcK} }

func TestValidateAccepts(t *testing.T) {
	for name, prog := range map[string][]RawInstruction{
		"ret":         {ret0()},
		"ret a":       {{Op: clsRET | retA}},
		"jump to ret": {{Op: clsJMP | jmpJA, K: 1}, {Op: clsLD | modeIMM}, ret0()},
		"cond":        {{Op: clsJMP | jmpJEQ | srcK, Jt: 1, Jf: 0}, ret0(), ret0()},
		"store load":  {{Op: clsST, K: 15}, {Op: clsLD | modeMEM, K: 15}, ret0()},
		"shift 31":    {{Op: clsALU | aluLSH | srcK, K: 31}, ret0()},
		"div x":       {{Op: clsALU | aluDIV | srcX}, ret0()},
		"ld len":      {{Op: clsLD | sizeW | modeLEN}, {Op: clsLDX | sizeW | modeLEN}, ret0()},
		"ancillary":   {{Op: clsLD | sizeW | modeABS, K: 0xfffff000 + 4}, ret0()},
		"ancillary b": {{Op: clsLD | sizeB | modeABS, K: 0xfffff000 + 48}, ret0()},
		"ancillary h": {{Op: clsLD | sizeH | modeABS, K: 0xfffff000 + 44}, ret0()},
		"ll offset":   {{Op: clsLD | sizeB | modeABS, K: 0xffe00000}, ret0()},
		"neg":         {{Op: clsALU | aluNEG}, ret0()},
	} {
		t.Run(name, func(t *testing.T) {
			if err := Validate(prog); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestValidateRejects(t *testing.T) {
	long := make([]RawInstruction, MaxInstructions+1)
	for i := range long {
		long[i] = ret0()
	}
	for _, tc := range []struct {
		name string
		prog []RawInstruction
		pc   int // -1: no InstructionError expected
		is   error
	}{
		{"empty", nil, -1, ErrInvalidProgram},
		{"too long", long, -1, ErrInvalidProgram},
		{"max length ok is checked elsewhere", append([]RawInstruction{{Op: 0xffff}}, ret0()), 0, ErrInvalidInstruction},
		{"unknown opcode", []RawInstruction{ret0(), {Op: clsALU | 0xb0}, ret0()}, 1, ErrInvalidInstruction},
		{"bad ld size", []RawInstruction{{Op: clsLD | 0x18 | modeABS}, ret0()}, 0, ErrInvalidInstruction},
		{"st with junk bits", []RawInstruction{{Op: clsST | 0x08}, ret0()}, 0, ErrInvalidInstruction},
		{"no final ret", []RawInstruction{ret0(), {Op: clsLD | modeIMM}}, 1, ErrInvalidProgram},
		{"final jump", []RawInstruction{{Op: clsJMP | jmpJA}}, 0, ErrInvalidProgram},
		{"ja out of range", []RawInstruction{{Op: clsJMP | jmpJA, K: 1}, ret0()}, 0, ErrInvalidProgram},
		{"ja huge", []RawInstruction{{Op: clsJMP | jmpJA, K: 0xffffffff}, ret0()}, 0, ErrInvalidProgram},
		{"jt out of range", []RawInstruction{{Op: clsJMP | jmpJEQ, Jt: 1}, ret0()}, 0, ErrInvalidProgram},
		{"jf out of range", []RawInstruction{{Op: clsJMP | jmpJGT | srcX, Jf: 5}, ret0(), ret0()}, 0, ErrInvalidProgram},
		{"ld mem 16", []RawInstruction{{Op: clsLD | modeMEM, K: 16}, ret0()}, 0, ErrInvalidInstruction},
		{"ldx mem 16", []RawInstruction{{Op: clsLDX | modeMEM, K: 16}, ret0()}, 0, ErrInvalidInstruction},
		{"st 16", []RawInstruction{{Op: clsST, K: 16}, ret0()}, 0, ErrInvalidInstruction},
		{"stx 16", []RawInstruction{{Op: clsSTX, K: 99}, ret0()}, 0, ErrInvalidInstruction},
		{"div 0", []RawInstruction{{Op: clsALU | aluDIV | srcK}, ret0()}, 0, ErrInvalidInstruction},
		{"mod 0", []RawInstruction{{Op: clsLD | modeIMM}, {Op: clsALU | aluMOD | srcK}, ret0()}, 1, ErrInvalidInstruction},
		{"lsh 32", []RawInstruction{{Op: clsALU | aluLSH | srcK, K: 32}, ret0()}, 0, ErrInvalidInstruction},
		{"rsh 33", []RawInstruction{{Op: clsALU | aluRSH | srcK, K: 33}, ret0()}, 0, ErrInvalidInstruction},
		{"uninitialised scratch", []RawInstruction{{Op: clsLD | modeMEM, K: 3}, ret0()}, 0, ErrInvalidInstruction},
		{"scratch written on one path only",
			[]RawInstruction{
				{Op: clsJMP | jmpJEQ | srcK, Jt: 0, Jf: 1}, // 0
				{Op: clsST, K: 2},                          // 1
				{Op: clsLD | modeMEM, K: 2},                // 2: reached from 0 without the store
				ret0(),
			}, 2, ErrInvalidInstruction},
		{"unknown ancillary", []RawInstruction{{Op: clsLD | sizeW | modeABS, K: 0xfffff000 + 1}, ret0()}, 0, ErrInvalidInstruction},
		{"ancillary beyond max", []RawInstruction{{Op: clsLD | sizeW | modeABS, K: 0xfffff000 + 64}, ret0()}, 0, ErrInvalidInstruction},
		{"unknown ancillary byte load", []RawInstruction{{Op: clsLD | sizeB | modeABS, K: 0xfffff000 + 2}, ret0()}, 0, ErrInvalidInstruction},
		{"ancillary half load beyond max", []RawInstruction{{Op: clsLD | sizeH | modeABS, K: 0xfffff000 + 64}, ret0()}, 0, ErrInvalidInstruction},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate(tc.prog)
			if err == nil {
				t.Fatal("expected error")
			}
			if !errors.Is(err, tc.is) {
				t.Errorf("err = %v, want it to wrap %v", err, tc.is)
			}
			var ie *InstructionError
			if tc.pc < 0 {
				if errors.As(err, &ie) {
					t.Errorf("unexpected InstructionError %v", err)
				}
				return
			}
			if !errors.As(err, &ie) || ie.PC != tc.pc {
				t.Errorf("err = %v, want InstructionError at pc %d", err, tc.pc)
			}
		})
	}
}

func TestValidateMaxLength(t *testing.T) {
	prog := make([]RawInstruction, MaxInstructions)
	for i := range prog {
		prog[i] = ret0()
	}
	if err := Validate(prog); err != nil {
		t.Fatal(err)
	}
}

func TestValidateScratchBothPaths(t *testing.T) {
	prog := []RawInstruction{
		{Op: clsJMP | jmpJEQ | srcK, Jt: 1, Jf: 0}, // 0
		{Op: clsST, K: 2},                          // 1
		{Op: clsST, K: 2},                          // 2 (jump target of 0 as well)
		{Op: clsLD | modeMEM, K: 2},                // 3
		ret0(),
	}
	if err := Validate(prog); err != nil {
		t.Fatal(err)
	}
}

func TestInstructionErrorMessage(t *testing.T) {
	err := Validate([]RawInstruction{{Op: 0xffff}, ret0()})
	if !strings.HasPrefix(err.Error(), "pc 0: ") {
		t.Errorf("message = %q", err)
	}
}
