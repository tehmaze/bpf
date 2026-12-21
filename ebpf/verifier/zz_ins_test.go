package verifier_test

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestZZIns(t *testing.T) {
	name := os.Getenv("ZZ_INS")
	if name == "" {
		t.Skip()
	}
	st, _ := selftestPrograms(os.Getenv("BPF_SELFTESTS_DIR"))
	for _, p := range st {
		if !strings.HasSuffix(p.Case, ":"+name) {
			continue
		}
		slot := 0
		for _, in := range p.Prog.Instructions {
			fmt.Printf("%d: op=%#x src=%d dst=%d off=%d imm=%d  %v\n", slot, uint8(in.Op), in.Src, in.Dst, in.Off, in.Imm, in)
			slot += in.Slots()
		}
	}
}
