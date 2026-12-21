package verifier

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// longResultCall stores 8 bytes of result through bpf_strtol or another
// helper with the same arguments: at off into a map value, or at off from
// fp-40 on the stack.
func longResultCall(t *testing.T, helper int32, inMap bool, off int32) []ebpf.Instruction {
	return build(t, func(a *ebpf.Assembler) {
		for _, slot := range []int16{-16, -8, -24, -32, -40} {
			a.Emit(ebpf.StDW(r10, slot, 0))
		}
		lookup(a, 0)
		a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
		if inMap {
			a.Emit(ebpf.Mov64Reg(r4, r0), ebpf.Add64Imm(r4, off))
		} else {
			a.Emit(ebpf.Mov64Reg(r4, r10), ebpf.Add64Imm(r4, -40+off))
		}
		a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(helper))
		a.Label("out")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	})
}

func longResultVerdict(t *testing.T, typ progs.Type, kernel string, insns []ebpf.Instruction) error {
	at := progs.AttachType(0)
	if typ == progs.TypeCgroupSysctl {
		at = progs.AttachCgroupSysctl
	}
	_, err := Verify(&Program{Instructions: insns, Type: typ, AttachType: at, GPL: true,
		Maps: []MapSpec{{Type: maps.TypeArray, KeySize: 4, ValueSize: 32, MaxEntries: 1}}}, WithKernel(kernelOf(t, kernel)))
	return err
}

// TestLongResultAlignment checks that a helper that stores an 8-byte result
// needs it aligned, in a map value as on the stack, as every kernel from 5.4
// to 7.3 does.
func TestLongResultAlignment(t *testing.T) {
	const strtol = 105
	for _, kernel := range oracleKernels[1:] {
		for _, inMap := range []bool{true, false} {
			for off, want := range map[int32]string{0: "", 8: "", 4: "misaligned", 2: "misaligned", 1: "misaligned"} {
				err := longResultVerdict(t, progs.TypeCgroupSysctl, kernel, longResultCall(t, strtol, inMap, off))
				var e *Error
				if want == "" && err != nil || want != "" && (!errors.As(err, &e) || !strings.Contains(e.Msg, want)) {
					t.Errorf("Linux %s, in a map %v, at %d: got %v, want %q", kernel, inMap, off, err, want)
				}
			}
		}
	}
}

// TestCheckMTUAlignment checks that a misaligned length argument of
// bpf_check_mtu is not judged: no oracle run has one.
func TestCheckMTUAlignment(t *testing.T) {
	const checkMTU = 163
	for off, judged := range map[int32]bool{-8: true, -4: true, -6: false} {
		insns := []ebpf.Instruction{
			ebpf.StDW(r10, -8, 0), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Reg(r3, r10), ebpf.Add64Imm(r3, off),
			ebpf.Mov64Imm(r4, 0), ebpf.Mov64Imm(r5, 0), ebpf.CallImm(checkMTU), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
		}
		_, err := Verify(&Program{Instructions: insns, Type: progs.TypeSchedCLS, GPL: true})
		if judged && err != nil || !judged && !errors.Is(err, ErrNotImplemented) {
			t.Errorf("length at fp%d: got %v, want judged %v", off, err, judged)
		}
	}
}

// TestLongResultVariableOffset checks that a result at a variable place on the
// stack is not judged, and one at a variable aligned place in a map value is
// accepted: the bounds hold and the low bits are known to be zero.
func TestLongResultVariableOffset(t *testing.T) {
	const strtol = 105
	for _, inMap := range []bool{true, false} {
		insns := build(t, func(a *ebpf.Assembler) {
			for _, slot := range []int16{-16, -8, -24, -32, -40} {
				a.Emit(ebpf.StDW(r10, slot, 0))
			}
			lookup(a, 0)
			a.Jump(ebpf.JeqImm(r0, 0, 0), "out")
			a.Emit(ebpf.LdxDW(r6, r0, 0), ebpf.And64Imm(r6, 8), ebpf.Mov64Reg(r4, r0))
			if !inMap {
				a.Emit(ebpf.Mov64Reg(r4, r10), ebpf.Add64Imm(r4, -40))
			}
			a.Emit(ebpf.Add64Reg(r4, r6), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16), ebpf.Mov64Imm(r2, 8),
				ebpf.Mov64Imm(r3, 0), ebpf.CallImm(strtol))
			a.Label("out")
			a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		})
		err := longResultVerdict(t, progs.TypeCgroupSysctl, "7.3", insns)
		if inMap && err != nil || !inMap && !errors.Is(err, ErrNotImplemented) {
			t.Errorf("in a map %v: got %v", inMap, err)
		}
	}
}
