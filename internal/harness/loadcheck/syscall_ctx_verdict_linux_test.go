//go:build linux

package loadcheck

import (
	"errors"
	"fmt"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// syscallCheck compares the verdicts of the kernel and the verifier on a
// sleepable syscall program.
func syscallCheck(t *testing.T, k bpf.KernelVersion, rel, name string, insns []ebpf.Instruction, ms ...MapSpec) {
	t.Helper()
	p, res, err := LoadProgram(ProgramSpec{Type: progs.TypeSyscall, Flags: bpfFSleepable, License: "GPL", Instructions: insns, Maps: ms}, WithLogLevel(1))
	if err != nil {
		t.Fatal(err)
	}
	accepts, why := p != nil, ""
	if accepts {
		_ = p.Close()
	} else {
		why = tailLog(res.Log, 2)
		if res.Log == "" {
			t.Errorf("Linux %s refuses %s without a verifier log (%v)", rel, name, res.Errno)
			return
		}
	}
	vp := &verifier.Program{Instructions: insns, Type: progs.TypeSyscall, Flags: verifier.FlagSleepable, GPL: true}
	for _, m := range ms {
		vp.Maps = append(vp.Maps, verifier.MapSpec{Type: m.Type, KeySize: m.KeySize, ValueSize: m.ValueSize, MaxEntries: m.MaxEntries})
	}
	_, err = verifier.Verify(vp, verifier.WithKernel(k))
	verdict := "agreed"
	switch {
	case errors.Is(err, verifier.ErrNotImplemented):
		verdict = "not judged"
	case (err == nil) != accepts:
		verdict = "DISAGREE"
		t.Errorf("%s: the kernel accepts=%v, the verifier says %v", name, accepts, errOrOK(err))
	}
	t.Logf("CILH syscall %s [%s] accepts=%v, %s: %v; %s", rel, name, accepts, verdict, errOrOK(err), why)
}

// needSyscallPrograms skips kernels without syscall programs.
func needSyscallPrograms(t *testing.T) (bpf.KernelVersion, string) {
	t.Helper()
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 14}) {
		t.Skipf("Linux %s has no syscall programs", rel)
	}
	return k, rel
}

// syscallAccesses are the instructions that access size bytes at off through
// the context pointer in R6. R7 holds an unknown scalar, R8 the frame pointer.
var syscallAccesses = []struct {
	name string
	insn map[int]func(off int16) ebpf.Instruction
}{
	{"load", map[int]func(int16) ebpf.Instruction{
		1: func(o int16) ebpf.Instruction { return ebpf.LdxB(cR2, cR6, o) },
		2: func(o int16) ebpf.Instruction { return ebpf.LdxH(cR2, cR6, o) },
		4: func(o int16) ebpf.Instruction { return ebpf.LdxW(cR2, cR6, o) },
		8: func(o int16) ebpf.Instruction { return ebpf.LdxDW(cR2, cR6, o) },
	}},
	{"signed load", map[int]func(int16) ebpf.Instruction{
		1: func(o int16) ebpf.Instruction { return ebpf.LdxsB(cR2, cR6, o) },
		2: func(o int16) ebpf.Instruction { return ebpf.LdxsH(cR2, cR6, o) },
		4: func(o int16) ebpf.Instruction { return ebpf.LdxsW(cR2, cR6, o) },
	}},
	{"store", map[int]func(int16) ebpf.Instruction{
		1: func(o int16) ebpf.Instruction { return ebpf.StxB(cR6, cR7, o) },
		2: func(o int16) ebpf.Instruction { return ebpf.StxH(cR6, cR7, o) },
		4: func(o int16) ebpf.Instruction { return ebpf.StxW(cR6, cR7, o) },
		8: func(o int16) ebpf.Instruction { return ebpf.StxDW(cR6, cR7, o) },
	}},
	{"store of a constant", map[int]func(int16) ebpf.Instruction{
		1: func(o int16) ebpf.Instruction { return ebpf.StB(cR6, o, 1) },
		2: func(o int16) ebpf.Instruction { return ebpf.StH(cR6, o, 1) },
		4: func(o int16) ebpf.Instruction { return ebpf.StW(cR6, o, 1) },
		8: func(o int16) ebpf.Instruction { return ebpf.StDW(cR6, o, 1) },
	}},
	{"store of a stack pointer", map[int]func(int16) ebpf.Instruction{
		1: func(o int16) ebpf.Instruction { return ebpf.StxB(cR6, cR8, o) },
		4: func(o int16) ebpf.Instruction { return ebpf.StxW(cR6, cR8, o) },
		8: func(o int16) ebpf.Instruction { return ebpf.StxDW(cR6, cR8, o) },
	}},
	{"store of the context pointer", map[int]func(int16) ebpf.Instruction{
		4: func(o int16) ebpf.Instruction { return ebpf.StxW(cR6, cR6, o) },
		8: func(o int16) ebpf.Instruction { return ebpf.StxDW(cR6, cR6, o) },
	}},
	{"atomic add", map[int]func(int16) ebpf.Instruction{
		4: func(o int16) ebpf.Instruction { return ebpf.AtomicAdd32(cR6, cR7, o) },
		8: func(o int16) ebpf.Instruction { return ebpf.AtomicAdd64(cR6, cR7, o) },
	}},
}

// syscallProg moves the context pointer in R6 with move, then runs access.
func syscallProg(move []ebpf.Instruction, access ...ebpf.Instruction) []ebpf.Instruction {
	insns := []ebpf.Instruction{ebpf.Mov64Reg(cR6, cR1), ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.Mov64Reg(cR7, cR0), ebpf.Mov64Reg(cR8, cR10)}
	insns = append(insns, move...)
	insns = append(insns, access...)
	return append(insns, ebpf.Mov64Imm(cR0, 0), ebpf.Exit())
}

// TestOracleSyscallCtxAccess accesses the context through the pointer that
// the program was given.
func TestOracleSyscallCtxAccess(t *testing.T) {
	k, rel := needSyscallPrograms(t)
	for _, a := range syscallAccesses {
		if a.name == "signed load" && !k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 6}) {
			continue
		}
		t.Run(a.name, func(t *testing.T) {
			for size, insn := range a.insn {
				for _, off := range []int{0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 64, 100, 396, 400, 512, 1000, 4096, 32752, 32760, 32764, 32766, 32767, -1, -4, -8, -32768} {
					syscallCheck(t, k, rel, fmt.Sprintf("%s; %d bytes at %d", a.name, size, off), syscallProg(nil, insn(int16(off))))
				}
			}
		})
	}
}

// TestOracleSyscallCtxMoved accesses the context through a pointer that the
// program moved by a constant or by a variable.
func TestOracleSyscallCtxMoved(t *testing.T) {
	k, rel := needSyscallPrograms(t)
	add := func(n int32) []ebpf.Instruction { return []ebpf.Instruction{ebpf.Add64Imm(cR6, n)} }
	// upTo adds a scalar from 0 to n, and then plus.
	upTo := func(n, plus int32) []ebpf.Instruction {
		return []ebpf.Instruction{ebpf.JleImm(cR7, n, 1), ebpf.Mov64Imm(cR7, 0), ebpf.Add64Reg(cR6, cR7), ebpf.Add64Imm(cR6, plus)}
	}
	moves := []struct {
		name string
		move []ebpf.Instruction
	}{
		{"by a number that may be negative", []ebpf.Instruction{ebpf.And64Imm(cR7, 7), ebpf.Add64Imm(cR7, -4), ebpf.Add64Reg(cR6, cR7)}},
		{"by any number", []ebpf.Instruction{ebpf.Add64Reg(cR6, cR7)}},
		{"by any 32-bit number", []ebpf.Instruction{ebpf.Mov32Reg(cR7, cR7), ebpf.Add64Reg(cR6, cR7)}},
	}
	for _, n := range []int32{1, 4, 8, 4096, 65000, 65526, 65527, 65528, 65530, 65531, 65532, 65533, 65534, 65535, 65536, 1 << 20, 1 << 29, -4} {
		moves = append(moves, struct {
			name string
			move []ebpf.Instruction
		}{fmt.Sprintf("by %d", n), add(n)})
	}
	for _, n := range []int32{8, 400, 4096, 65526, 65527, 65530, 65531, 65532, 65533, 65534, 65535, 65536, 1 << 28} {
		for _, plus := range []int32{0, 4, -4} {
			moves = append(moves, struct {
				name string
				move []ebpf.Instruction
			}{fmt.Sprintf("by up to %d, then by %d", n, plus), upTo(n, plus)})
		}
	}
	for _, m := range moves {
		t.Run(m.name, func(t *testing.T) {
			for _, a := range syscallAccesses {
				if a.name == "signed load" && !k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 6}) {
					continue
				}
				for size, insn := range a.insn {
					for _, off := range []int{0, 4, -4} {
						syscallCheck(t, k, rel, fmt.Sprintf("%s; %s; %d bytes at %d", m.name, a.name, size, off), syscallProg(m.move, insn(int16(off))))
					}
				}
			}
			for _, size := range []int32{1, 8, 16, 100} {
				syscallCheck(t, k, rel, fmt.Sprintf("%s; helper writes %d bytes", m.name, size), syscallProg(m.move,
					ebpf.Mov64Reg(cR1, cR6), ebpf.Mov64Imm(cR2, size), ebpf.CallImm(ebpf.HelperGetCurrentComm)))
			}
			for _, size := range []int32{0, 1, 8} {
				syscallCheck(t, k, rel, fmt.Sprintf("%s; helper that takes no bytes writes %d", m.name, size), syscallProg(m.move,
					ebpf.Mov64Reg(cR1, cR6), ebpf.Mov64Imm(cR2, size), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperProbeReadKernel)))
				syscallCheck(t, k, rel, fmt.Sprintf("%s; helper that takes no bytes writes up to %d", m.name, size), syscallProg(m.move,
					ebpf.CallImm(ebpf.HelperKtimeGetNS), ebpf.Mov64Reg(cR1, cR6), ebpf.Mov64Reg(cR2, cR0), ebpf.JleImm(cR2, size, 1), ebpf.Mov64Imm(cR2, 0), ebpf.Mov64Imm(cR3, 0), ebpf.CallImm(ebpf.HelperProbeReadKernel)))
			}
		})
	}
}

// TestOracleSyscallCtxValue checks what the kernel knows about a value that
// was loaded from the context. The program reads its uninitialised stack when
// the value lies outside of what the load can give.
func TestOracleSyscallCtxValue(t *testing.T) {
	k, rel := needSyscallPrograms(t)
	load := syscallAccesses[0].insn
	signed := syscallAccesses[1].insn
	bad := ebpf.LdxDW(cR3, cR9, 0) // R9 was never written
	for _, size := range []int{1, 2, 4, 8} {
		for _, bits := range []int32{7, 8, 15, 16, 31, 32} {
			syscallCheck(t, k, rel, fmt.Sprintf("a load of %d bytes shifted right by %d is zero", size, bits), syscallProg(nil,
				load[size](0), ebpf.Rsh64Imm(cR2, bits), ebpf.JeqImm(cR2, 0, 1), bad))
			if signed[size] != nil && k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 6}) {
				syscallCheck(t, k, rel, fmt.Sprintf("a signed load of %d bytes shifted right by %d is zero", size, bits), syscallProg(nil,
					signed[size](0), ebpf.Rsh64Imm(cR2, bits), ebpf.JeqImm(cR2, 0, 1), bad))
				syscallCheck(t, k, rel, fmt.Sprintf("a signed load of %d bytes is below 1<<%d", size, bits), syscallProg(nil,
					signed[size](0), ebpf.Mov64Imm(cR3, 1), ebpf.Lsh64Imm(cR3, bits), ebpf.JsltReg(cR2, cR3, 1), bad))
			}
		}
	}
	syscallCheck(t, k, rel, "a constant stored and loaded is known", syscallProg(nil,
		ebpf.Mov64Imm(cR2, 1), ebpf.StxDW(cR6, cR2, 0), ebpf.LdxDW(cR2, cR6, 0), ebpf.JeqImm(cR2, 1, 1), bad))
	syscallCheck(t, k, rel, "a pointer stored and loaded is a pointer", syscallProg(nil,
		ebpf.StDW(cR10, -8, 0), ebpf.StxDW(cR6, cR10, 0), ebpf.LdxDW(cR2, cR6, 0), ebpf.LdxDW(cR3, cR2, -8)))
}

// TestOracleSyscallCtxStorePointer stores pointers of other types into the
// context.
func TestOracleSyscallCtxStorePointer(t *testing.T) {
	k, rel := needSyscallPrograms(t)
	hash := MapSpec{Name: "hash", Type: maps.TypeHash, KeySize: 4, ValueSize: 16, MaxEntries: 1}
	lookup := []ebpf.Instruction{ebpf.StW(cR10, -4, 0), ebpf.LdMapFD(cR1, 0), ebpf.Mov64Reg(cR2, cR10), ebpf.Add64Imm(cR2, -4), ebpf.CallImm(ebpf.HelperMapLookupElem)}
	for _, off := range []int16{0, 64} {
		store := ebpf.StxDW(cR6, cR0, off)
		syscallCheck(t, k, rel, fmt.Sprintf("a map value at %d", off), syscallProg(lookup, ebpf.JeqImm(cR0, 0, 1), store), hash)
		syscallCheck(t, k, rel, fmt.Sprintf("a lookup result at %d", off), syscallProg(lookup, store), hash)
		syscallCheck(t, k, rel, fmt.Sprintf("a map at %d", off), syscallProg(nil, ebpf.LdMapFD(cR0, 0), store), hash)
		syscallCheck(t, k, rel, fmt.Sprintf("a register that was never written at %d", off), syscallProg(nil, ebpf.StxDW(cR6, cR9, off)), hash)
	}
}
