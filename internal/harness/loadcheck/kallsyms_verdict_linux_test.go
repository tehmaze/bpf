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

// TestOracleKallsymsVerdict compares the verifier with the kernel on programs
// that call bpf_kallsyms_lookup_name: its arguments in a syscall program,
// and a correct call in other program types and without a GPL license. It
// fails when the two disagree and logs what the verifier does not judge.
func TestOracleKallsymsVerdict(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	if !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 16}) {
		t.Skipf("Linux %s has no bpf_kallsyms_lookup_name", rel)
	}
	const (
		r1  = ebpf.R1
		r2  = ebpf.R2
		r3  = ebpf.R3
		r4  = ebpf.R4
		r10 = ebpf.R10
	)
	// The name is the 16 bytes at fp-16, the result the 8 bytes at fp-24.
	name := []ebpf.Instruction{ebpf.StDW(r10, -16, 0x61), ebpf.StDW(r10, -8, 0)}
	result := []ebpf.Instruction{ebpf.StDW(r10, -24, 0)}
	args := func(size, flags, resultOff int32) []ebpf.Instruction {
		return []ebpf.Instruction{
			ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16), ebpf.Mov64Imm(r2, size), ebpf.Mov64Imm(r3, flags),
			ebpf.Mov64Reg(r4, r10), ebpf.Add64Imm(r4, resultOff),
		}
	}
	call := []ebpf.Instruction{ebpf.CallImm(ebpf.HelperKallsymsLookupName)}
	correct := sysJoin(name, result, args(16, 0, -24), call, sysEnd())

	type kcase struct {
		name    string
		typ     progs.Type
		license string
		insns   []ebpf.Instruction
	}
	cases := []kcase{
		{"correct use", progs.TypeSyscall, "GPL", correct},
		{"not GPL", progs.TypeSyscall, "Proprietary", correct},
		{"size 0", progs.TypeSyscall, "GPL", sysJoin(name, result, args(0, 0, -24), call, sysEnd())},
		{"size 1", progs.TypeSyscall, "GPL", sysJoin(name, result, args(1, 0, -24), call, sysEnd())},
		{"size beyond the stack", progs.TypeSyscall, "GPL", sysJoin(name, result, args(17, 0, -24), call, sysEnd())},
		{"negative size", progs.TypeSyscall, "GPL", sysJoin(name, result, args(-1, 0, -24), call, sysEnd())},
		{"flags", progs.TypeSyscall, "GPL", sysJoin(name, result, args(16, 1, -24), call, sysEnd())},
		{"name not initialised", progs.TypeSyscall, "GPL", sysJoin(result, args(16, 0, -24), call, sysEnd())},
		{"name half initialised", progs.TypeSyscall, "GPL", sysJoin(name[:1], result, args(16, 0, -24), call, sysEnd())},
		{"NULL name", progs.TypeSyscall, "GPL", sysJoin(name, result, args(16, 0, -24), []ebpf.Instruction{ebpf.Mov64Imm(r1, 0)}, call, sysEnd())},
		{"NULL name of size 0", progs.TypeSyscall, "GPL", sysJoin(name, result, args(0, 0, -24), []ebpf.Instruction{ebpf.Mov64Imm(r1, 0)}, call, sysEnd())},
		{"NULL result", progs.TypeSyscall, "GPL", sysJoin(name, result, args(16, 0, -24), []ebpf.Instruction{ebpf.Mov64Imm(r4, 0)}, call, sysEnd())},
		{"result not initialised", progs.TypeSyscall, "GPL", sysJoin(name, args(16, 0, -24), call, sysEnd())},
		{"result beyond the frame", progs.TypeSyscall, "GPL", sysJoin(name, args(16, 0, -4), call, sysEnd())},
		{"result misaligned by 4", progs.TypeSyscall, "GPL", sysJoin(name, result, []ebpf.Instruction{ebpf.StDW(r10, -32, 0)}, args(16, 0, -28), call, sysEnd())},
		{"result misaligned by 1", progs.TypeSyscall, "GPL", sysJoin(name, result, []ebpf.Instruction{ebpf.StDW(r10, -32, 0)}, args(16, 0, -25), call, sysEnd())},
		{"result over the name", progs.TypeSyscall, "GPL", sysJoin(name, args(16, 0, -16), call, sysEnd())},
		{"result read back", progs.TypeSyscall, "GPL", sysJoin(name, args(16, 0, -24), call, []ebpf.Instruction{ebpf.LdxDW(r1, r10, -24)}, sysEnd())},
	}
	for _, typ := range []progs.Type{
		progs.TypeSocketFilter, progs.TypeKprobe, progs.TypeSchedCLS, progs.TypeTracepoint, progs.TypeXDP, progs.TypePerfEvent,
		progs.TypeCgroupSKB, progs.TypeSockOps, progs.TypeSKMsg, progs.TypeRawTracepoint,
	} {
		cases = append(cases, kcase{"in " + typ.String(), typ, "GPL", correct})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			spec := ProgramSpec{Type: c.typ, License: c.license, Instructions: c.insns}
			vp := &verifier.Program{Instructions: c.insns, Type: c.typ, GPL: c.license == "GPL"}
			if c.typ == progs.TypeSyscall {
				spec.Flags, vp.Flags = bpfFSleepable, verifier.FlagSleepable
			}
			p, res, err := LoadProgram(spec, WithLogLevel(1))
			if err != nil {
				t.Fatal(err)
			}
			accepts, why := p != nil, ""
			if accepts {
				_ = p.Close()
			} else {
				why = tailLog(res.Log, 2)
			}
			_, err = verifier.Verify(vp, verifier.WithKernel(k))
			switch {
			case errors.Is(err, verifier.ErrNotImplemented):
				t.Logf("KALLSYMS %s accepts=%v, not judged: %v; %s", rel, accepts, err, why)
			case (err == nil) != accepts:
				t.Errorf("KALLSYMS %s accepts=%v, the verifier says %v; %s", rel, accepts, errOrOK(err), why)
			default:
				t.Logf("KALLSYMS %s accepts=%v, agreed: %v; %s", rel, accepts, errOrOK(err), why)
			}
		})
	}
}

// TestOracleLongResult compares the verifier with the kernel on where
// bpf_strtol, in a cgroup_sysctl program, and bpf_kallsyms_lookup_name, in a
// syscall program, may store their 8-byte result: in a map value or on the
// stack, aligned or not.
func TestOracleLongResult(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	const (
		r0  = ebpf.R0
		r1  = ebpf.R1
		r2  = ebpf.R2
		r3  = ebpf.R3
		r4  = ebpf.R4
		r6  = ebpf.R6
		r10 = ebpf.R10
	)
	for _, h := range []struct {
		name   string
		id     int32
		typ    progs.Type
		attach progs.AttachType
		since  bpf.KernelVersion
	}{
		{"strtol", sysHelperStrtol, progs.TypeCgroupSysctl, progs.AttachCgroupSysctl, bpf.KernelVersion{Major: 5, Minor: 2}},
		{"kallsyms", ebpf.HelperKallsymsLookupName, progs.TypeSyscall, 0, bpf.KernelVersion{Major: 5, Minor: 16}},
	} {
		if !k.AtLeast(h.since) {
			continue
		}
		for _, off := range []int32{0, 8, 4, 2, 1} {
			for _, where := range []string{"map", "stack"} {
				t.Run(fmt.Sprintf("%s/%s+%d", h.name, where, off), func(t *testing.T) {
					body := []ebpf.Instruction{
						ebpf.StDW(r10, -16, 0x31), ebpf.StDW(r10, -8, 0), ebpf.StDW(r10, -24, 0), ebpf.StDW(r10, -32, 0), ebpf.StDW(r10, -40, 0),
						ebpf.StW(r10, -44, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -44), ebpf.CallImm(ebpf.HelperMapLookupElem),
					}
					result := []ebpf.Instruction{ebpf.Mov64Reg(r4, r6), ebpf.Add64Imm(r4, off)}
					if where == "stack" {
						result = []ebpf.Instruction{ebpf.Mov64Reg(r4, r10), ebpf.Add64Imm(r4, -40+off)}
					}
					use := sysJoin([]ebpf.Instruction{ebpf.Mov64Reg(r6, r0), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16),
						ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 0)}, result, []ebpf.Instruction{ebpf.CallImm(h.id)})
					insns := sysJoin(body, []ebpf.Instruction{ebpf.JeqImm(r0, 0, int16(len(use)))}, use, sysEnd())
					m := MapSpec{Name: "long", Type: maps.TypeArray, KeySize: 4, ValueSize: 32, MaxEntries: 1}
					spec := ProgramSpec{Type: h.typ, AttachType: uint32(h.attach), Instructions: insns, Maps: []MapSpec{m}}
					vp := &verifier.Program{Instructions: insns, Type: h.typ, AttachType: h.attach, GPL: true,
						Maps: []verifier.MapSpec{{Type: m.Type, KeySize: 4, ValueSize: 32, MaxEntries: 1}}}
					if h.typ == progs.TypeSyscall {
						spec.Flags, vp.Flags = bpfFSleepable, verifier.FlagSleepable
					}
					p, res, err := LoadProgram(spec, WithLogLevel(1))
					if err != nil {
						t.Fatal(err)
					}
					accepts, why := p != nil, ""
					if accepts {
						_ = p.Close()
					} else {
						why = tailLog(res.Log, 2)
					}
					_, err = verifier.Verify(vp, verifier.WithKernel(k))
					switch {
					case errors.Is(err, verifier.ErrNotImplemented):
						t.Logf("LONG %s accepts=%v, not judged: %v; %s", rel, accepts, err, why)
					case (err == nil) != accepts:
						t.Errorf("LONG %s accepts=%v, the verifier says %v; %s", rel, accepts, errOrOK(err), why)
					default:
						t.Logf("LONG %s accepts=%v, agreed: %v; %s", rel, accepts, errOrOK(err), why)
					}
				})
			}
		}
	}
}
