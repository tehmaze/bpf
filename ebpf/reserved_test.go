package ebpf

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
)

func TestValidateReservedFields(t *testing.T) {
	for name, in := range map[string]Instruction{
		"exit, dst":          {Op: OpExit, Dst: R1},
		"exit, src":          {Op: OpExit, Src: R1},
		"exit, imm":          {Op: OpExit, Imm: 1},
		"goto, src":          {Op: OpJA, Src: R1},
		"jump, src":          {Op: JeqImm(R0, 0, 0).Op, Src: R1},
		"jump, imm":          {Op: JeqReg(R0, R0, 0).Op, Imm: 1},
		"add, src":           {Op: Add64Imm(R0, 0).Op, Src: R1},
		"load, imm":          {Op: LdxDW(R0, R10, 0).Op, Src: R10, Off: -8, Imm: 1},
		"load a number, off": {Op: OpLdImm64, Off: 1},
	} {
		if err := Validate(prog(movK(R0, 0), in, exit())); !errors.Is(err, bpf.ErrInvalidInstruction) {
			t.Errorf("%s: err = %v, want ErrInvalidInstruction", name, err)
		}
	}
	// No kernel looks at the offset of an exit.
	if err := Validate(prog(movK(R0, 0), Instruction{Op: OpExit, Off: 1})); err != nil {
		t.Errorf("exit, off: %v", err)
	}
}
