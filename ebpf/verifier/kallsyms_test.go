package verifier

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestKallsymsLookupName checks bpf_kallsyms_lookup_name(name, size, flags,
// result) on the releases that have it, as the kernels answered
// TestOracleKallsymsVerdict of the loadcheck harness.
func TestKallsymsLookupName(t *testing.T) {
	name := []ebpf.Instruction{ebpf.StDW(r10, -16, 0x61), ebpf.StDW(r10, -8, 0)}
	args := func(size, flags, result int32) []ebpf.Instruction {
		return []ebpf.Instruction{
			ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16), ebpf.Mov64Imm(r2, size), ebpf.Mov64Imm(r3, flags),
			ebpf.Mov64Reg(r4, r10), ebpf.Add64Imm(r4, result),
		}
	}
	end := []ebpf.Instruction{ebpf.CallImm(hKallsymsLookup), ebpf.Mov64Imm(r0, 0), ebpf.Exit()}
	set := func(in ebpf.Instruction) []ebpf.Instruction { return []ebpf.Instruction{in} }
	const notMem = "R1 type=scalar expected=fp"
	for _, tc := range []struct {
		name  string
		typ   progs.Type
		insns []ebpf.Instruction
		want  string
	}{
		{"correct use", progs.TypeSyscall, concat(name, args(16, 0, -24), end), ""},
		{"size 0", progs.TypeSyscall, concat(name, args(0, 0, -24), end), ""},
		{"flags", progs.TypeSyscall, concat(name, args(16, 1, -24), end), ""},
		{"name not initialised", progs.TypeSyscall, concat(args(16, 0, -24), end), ""},
		{"result over the name", progs.TypeSyscall, concat(name, args(16, 0, -16), end), ""},
		{"size beyond the stack", progs.TypeSyscall, concat(name, args(17, 0, -24), end), "invalid indirect access to stack"},
		{"negative size", progs.TypeSyscall, concat(name, args(-1, 0, -24), end), "R2 min value is negative"},
		{"NULL name", progs.TypeSyscall, concat(name, args(16, 0, -24), set(ebpf.Mov64Imm(r1, 0)), end), notMem},
		{"NULL name of size 0", progs.TypeSyscall, concat(name, args(0, 0, -24), set(ebpf.Mov64Imm(r1, 0)), end), notMem},
		{"NULL result", progs.TypeSyscall, concat(name, args(16, 0, -24), set(ebpf.Mov64Imm(r4, 0)), end), "R4 type=scalar expected=fp"},
		{"result beyond the frame", progs.TypeSyscall, concat(name, args(16, 0, -4), end), "invalid indirect access to stack"},
		{"misaligned result", progs.TypeSyscall, concat(name, args(16, 0, -28), end), "misaligned stack access"},
		{"in a kprobe program", progs.TypeKprobe, concat(name, args(16, 0, -24), end), "program of this type cannot use helper"},
		{"in a socket filter", progs.TypeSocketFilter, concat(name, args(16, 0, -24), end), "program of this type cannot use helper"},
	} {
		for _, kernel := range oracleKernels[4:] { // from 6.1
			for _, gpl := range []bool{true, false} {
				_, err := Verify(&Program{Instructions: tc.insns, Type: tc.typ, GPL: gpl}, WithKernel(kernelOf(t, kernel)))
				if tc.want == "" && err != nil ||
					tc.want != "" && (err == nil || errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), tc.want)) {
					t.Errorf("%s on Linux %s, GPL %v: got %v, want %q", tc.name, kernel, gpl, err, tc.want)
				}
			}
		}
	}
	if _, err := Verify(&Program{Instructions: concat(name, args(16, 0, -24), end), Type: progs.TypeSyscall}, WithKernel(kernelOf(t, "5.15"))); err == nil {
		t.Error("accepted on Linux 5.15, which does not have the helper")
	}
}
