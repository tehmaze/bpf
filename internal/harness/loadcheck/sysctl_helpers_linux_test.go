//go:build linux

package loadcheck

import (
	"errors"
	"fmt"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// The probe test of the sysctl helpers loads a table of small programs that
// call bpf_sysctl_get_name, bpf_sysctl_get_current_value,
// bpf_sysctl_get_new_value, bpf_sysctl_set_new_value, bpf_strtol and
// bpf_strtoul, and compares the kernel's verdict with ebpf/verifier's for the
// running release. The programs load only: nothing here runs them. A case
// where the verifier accepts and the kernel refuses fails the test; one
// where the verifier refuses and the kernel accepts is logged as over-strict,
// and a case the verifier does not judge is logged as not judged.

const (
	sysHelperGetName = 101
	sysHelperGetCur  = 102
	sysHelperGetNew  = 103
	sysHelperSetNew  = 104
	sysHelperStrtol  = 105
	sysHelperStrtoul = 106
)

// sysCase is one program of the table.
type sysCase struct {
	name string
	typ  progs.Type

	// fn is the function a tracing program attaches to, for typ
	// progs.TypeTracing.
	fn string

	insns []ebpf.Instruction
}

// sysBuf initialises the 16 bytes at fp-16.
func sysBuf() []ebpf.Instruction {
	return []ebpf.Instruction{ebpf.StDW(ebpf.R10, -16, 0x31), ebpf.StDW(ebpf.R10, -8, 0)}
}

// sysEnd returns 0 and exits.
func sysEnd() []ebpf.Instruction {
	return []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
}

func sysJoin(parts ...[]ebpf.Instruction) []ebpf.Instruction {
	var out []ebpf.Instruction
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// sysCall calls a sysctl helper with the context in r1, the address fp+off in
// r2, the size in r3 and flags in r4.
func sysCall(id, off, size, flags int32) []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, off), ebpf.Mov64Imm(ebpf.R3, size),
		ebpf.Mov64Imm(ebpf.R4, flags), ebpf.CallImm(id),
	}
}

// sysStrtox calls bpf_strtol or bpf_strtoul on size bytes at fp+off with the
// result at fp+res.
func sysStrtox(id, off, size, flags, res int32) []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.Mov64Reg(ebpf.R1, ebpf.R10), ebpf.Add64Imm(ebpf.R1, off), ebpf.Mov64Imm(ebpf.R2, size),
		ebpf.Mov64Imm(ebpf.R3, flags), ebpf.Mov64Reg(ebpf.R4, ebpf.R10), ebpf.Add64Imm(ebpf.R4, res),
		ebpf.CallImm(id),
	}
}

// sysctlHelperCases builds the table.
func sysctlHelperCases() []sysCase {
	var cases []sysCase
	add := func(name string, typ progs.Type, insns []ebpf.Instruction) {
		cases = append(cases, sysCase{name: name, typ: typ, insns: insns})
	}
	sc := progs.TypeCgroupSysctl

	for _, h := range []struct {
		name  string
		id    int32
		flags int32
	}{
		{"get_name", sysHelperGetName, 1},
		{"get_current_value", sysHelperGetCur, 0},
		{"get_new_value", sysHelperGetNew, 0},
	} {
		call := func(off, size int32) []ebpf.Instruction {
			return sysJoin(sysCall(h.id, off, size, h.flags), sysEnd())
		}
		p := h.name + " "
		add(p+"correct use", sc, call(-16, 16))
		add(p+"uninitialised buffer", sc, sysJoin([]ebpf.Instruction{ebpf.StDW(ebpf.R10, -16, 0)}, call(-16, 8)))
		add(p+"size 0", sc, call(-16, 0))
		add(p+"size beyond the buffer", sc, call(-16, 4096))
		add(p+"buffer crossing the frame", sc, call(-8, 16))
		add(p+"wrong flags", sc, sysJoin(sysCall(h.id, -16, 16, 0xffff), sysEnd()))
		add(p+"NULL pointer", sc, sysJoin([]ebpf.Instruction{ebpf.Mov64Imm(ebpf.R2, 0), ebpf.Mov64Imm(ebpf.R3, 8),
			ebpf.Mov64Imm(ebpf.R4, 0), ebpf.CallImm(h.id)}, sysEnd()))
		add(p+"non-constant size", sc, sysJoin([]ebpf.Instruction{ebpf.LdxW(ebpf.R3, ebpf.R1, 0), ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
			ebpf.Add64Imm(ebpf.R2, -16), ebpf.Mov64Imm(ebpf.R4, 0), ebpf.CallImm(h.id)}, sysEnd()))
		add(p+"bounded size", sc, sysJoin([]ebpf.Instruction{ebpf.LdxW(ebpf.R3, ebpf.R1, 0), ebpf.And64Imm(ebpf.R3, 7),
			ebpf.Add64Imm(ebpf.R3, 1), ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -16),
			ebpf.Mov64Imm(ebpf.R4, 0), ebpf.CallImm(h.id)}, sysEnd()))
		add(p+"stack address as context", sc, sysJoin([]ebpf.Instruction{ebpf.Mov64Reg(ebpf.R1, ebpf.R10),
			ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -16), ebpf.Mov64Imm(ebpf.R3, 8),
			ebpf.Mov64Imm(ebpf.R4, 0), ebpf.CallImm(h.id)}, sysEnd()))
		add(p+"in socket_filter", progs.TypeSocketFilter, sysJoin([]ebpf.Instruction{ebpf.StDW(ebpf.R10, -16, 0)},
			sysCall(h.id, -16, 8, 0), sysEnd()))
		add(p+"in sched_cls", progs.TypeSchedCLS, sysJoin([]ebpf.Instruction{ebpf.StDW(ebpf.R10, -16, 0)},
			sysCall(h.id, -16, 8, 0), sysEnd()))
		cases = append(cases, sysCase{name: p + "in fentry", typ: progs.TypeTracing, fn: "bpf_fentry_test1",
			insns: sysJoin([]ebpf.Instruction{ebpf.StDW(ebpf.R10, -16, 0)}, sysCall(h.id, -16, 8, 0), sysEnd())})
	}

	set := func(off, size int32) []ebpf.Instruction {
		return sysJoin(sysBuf(), sysCall(sysHelperSetNew, off, size, 0), sysEnd())
	}
	add("set_new_value correct use", sc, set(-16, 16))
	add("set_new_value short buffer", sc, set(-16, 3))
	add("set_new_value size 0", sc, set(-16, 0))
	add("set_new_value size beyond the buffer", sc, set(-16, 17))
	add("set_new_value uninitialised buffer", sc, sysJoin(sysCall(sysHelperSetNew, -16, 8, 0), sysEnd()))
	add("set_new_value half initialised buffer", sc, sysJoin([]ebpf.Instruction{ebpf.StDW(ebpf.R10, -16, 0)},
		sysCall(sysHelperSetNew, -16, 16, 0), sysEnd()))
	add("set_new_value NULL pointer", sc, sysJoin([]ebpf.Instruction{ebpf.Mov64Imm(ebpf.R2, 0), ebpf.Mov64Imm(ebpf.R3, 8),
		ebpf.CallImm(sysHelperSetNew)}, sysEnd()))
	add("set_new_value non-constant size", sc, sysJoin(sysBuf(), []ebpf.Instruction{ebpf.LdxW(ebpf.R3, ebpf.R1, 0),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10), ebpf.Add64Imm(ebpf.R2, -16), ebpf.CallImm(sysHelperSetNew)}, sysEnd()))
	add("set_new_value in socket_filter", progs.TypeSocketFilter, sysJoin(sysBuf(), sysCall(sysHelperSetNew, -16, 8, 0), sysEnd()))
	cases = append(cases, sysCase{name: "set_new_value in fentry", typ: progs.TypeTracing, fn: "bpf_fentry_test1",
		insns: sysJoin(sysBuf(), sysCall(sysHelperSetNew, -16, 8, 0), sysEnd())})

	for _, h := range []struct {
		name string
		id   int32
	}{{"strtol", sysHelperStrtol}, {"strtoul", sysHelperStrtoul}} {
		p := h.name + " "
		call := func(off, size, flags, res int32) []ebpf.Instruction {
			return sysJoin(sysBuf(), sysStrtox(h.id, off, size, flags, res), sysEnd())
		}
		add(p+"correct use", sc, call(-16, 8, 10, -24))
		add(p+"whole buffer, base 0", sc, call(-16, 16, 0, -24))
		add(p+"wrong flags", sc, call(-16, 8, 0xffff, -24))
		add(p+"size 0", sc, call(-16, 0, 10, -24))
		add(p+"size beyond the buffer", sc, call(-16, 17, 10, -24))
		add(p+"uninitialised buffer", sc, sysJoin([]ebpf.Instruction{ebpf.StDW(ebpf.R10, -16, 0)}, sysStrtox(h.id, -16, 16, 10, -24), sysEnd()))
		add(p+"non-constant size", sc, sysJoin(sysBuf(), []ebpf.Instruction{ebpf.LdxW(ebpf.R2, ebpf.R1, 0),
			ebpf.Mov64Reg(ebpf.R1, ebpf.R10), ebpf.Add64Imm(ebpf.R1, -16), ebpf.Mov64Imm(ebpf.R3, 10),
			ebpf.Mov64Reg(ebpf.R4, ebpf.R10), ebpf.Add64Imm(ebpf.R4, -24), ebpf.CallImm(h.id)}, sysEnd()))
		add(p+"bounded size", sc, sysJoin(sysBuf(), []ebpf.Instruction{ebpf.LdxW(ebpf.R2, ebpf.R1, 0), ebpf.And64Imm(ebpf.R2, 7),
			ebpf.Add64Imm(ebpf.R2, 1), ebpf.Mov64Reg(ebpf.R1, ebpf.R10), ebpf.Add64Imm(ebpf.R1, -16), ebpf.Mov64Imm(ebpf.R3, 10),
			ebpf.Mov64Reg(ebpf.R4, ebpf.R10), ebpf.Add64Imm(ebpf.R4, -24), ebpf.CallImm(h.id)}, sysEnd()))
		add(p+"NULL buffer", sc, sysJoin([]ebpf.Instruction{ebpf.Mov64Imm(ebpf.R1, 0), ebpf.Mov64Imm(ebpf.R2, 8),
			ebpf.Mov64Imm(ebpf.R3, 10), ebpf.Mov64Reg(ebpf.R4, ebpf.R10), ebpf.Add64Imm(ebpf.R4, -24), ebpf.CallImm(h.id)}, sysEnd()))
		add(p+"NULL result", sc, sysJoin(sysBuf(), []ebpf.Instruction{ebpf.Mov64Reg(ebpf.R1, ebpf.R10), ebpf.Add64Imm(ebpf.R1, -16),
			ebpf.Mov64Imm(ebpf.R2, 8), ebpf.Mov64Imm(ebpf.R3, 10), ebpf.Mov64Imm(ebpf.R4, 0), ebpf.CallImm(h.id)}, sysEnd()))
		add(p+"result slot of four bytes", sc, call(-16, 8, 10, -4))
		add(p+"result slot beyond the frame", sc, call(-16, 8, 10, -520))
		add(p+"result in the buffer", sc, call(-16, 8, 10, -16))
		add(p+"misaligned result", sc, call(-16, 8, 10, -28))
		add(p+"result read back", sc, sysJoin(sysBuf(), sysStrtox(h.id, -16, 8, 10, -24),
			[]ebpf.Instruction{ebpf.LdxDW(ebpf.R2, ebpf.R10, -24)}, sysEnd()))
		add(p+"in socket_filter", progs.TypeSocketFilter, call(-16, 8, 10, -24))
		add(p+"in sched_cls", progs.TypeSchedCLS, call(-16, 8, 10, -24))
		add(p+"in xdp", progs.TypeXDP, call(-16, 8, 10, -24))
		cases = append(cases, sysCase{name: p + "in fentry", typ: progs.TypeTracing, fn: "bpf_fentry_test1", insns: call(-16, 8, 10, -24)})
	}
	return cases
}

// sysKernelAccepts loads the case and reports whether the kernel took it.
// Any failure but a refusal ends the test.
func sysKernelAccepts(t *testing.T, c sysCase) (ok bool, msg string) {
	t.Helper()
	spec := ProgramSpec{Type: c.typ, Name: "sysh", Instructions: c.insns}
	switch c.typ {
	case progs.TypeCgroupSysctl:
		spec.AttachType = uint32(progs.AttachCgroupSysctl)
	case progs.TypeTracing:
		id, err := VmlinuxFuncID(c.fn)
		if err != nil {
			t.Skipf("%v", err)
		}
		spec.AttachType, spec.AttachBTFID = attachTraceFentry, id
	}
	p, res, err := LoadProgram(spec, WithLogLevel(1))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if p != nil {
		_ = p.Close()
		return true, ""
	}
	switch res.Errno {
	case syscall.EACCES, syscall.EINVAL, syscall.EPERM, syscall.EOPNOTSUPP, syscall.Errno(524):
		return false, tailLog(res.Log, 2)
	}
	t.Fatalf("load failed with %v, want a verifier refusal\n%s", res.Errno, tailLog(res.Log, 6))
	return false, ""
}

// TestOracleSysctlHelpers compares the verifier with the kernel on the table
// of sysctlHelperCases. Run it in a disposable kernel as root:
//
//	LOADCHECK_DISPOSABLE_KERNEL=1 go test ./loadcheck -run TestOracleSysctlHelpers -count=1 -v
func TestOracleSysctlHelpers(t *testing.T) {
	needDisposableMaps(t)
	k, rel := RunningKernel()
	for _, c := range sysctlHelperCases() {
		t.Run(c.name, func(t *testing.T) {
			got, why := sysKernelAccepts(t, c)
			vp := &verifier.Program{Instructions: c.insns, Type: c.typ, GPL: true}
			opts := []verifier.Option{verifier.WithKernel(k)}
			switch c.typ {
			case progs.TypeCgroupSysctl:
				vp.AttachType = progs.AttachCgroupSysctl
			case progs.TypeTracing:
				vp.AttachType, vp.AttachTo = progs.AttachTraceFentry, c.fn
				opts = append(opts, verifier.WithKernelBTF(kernelBTF(t)))
			}
			_, err := verifier.Verify(vp, opts...)
			kv := map[bool]string{true: "accepts", false: "refuses"}[got]
			switch {
			case errors.Is(err, verifier.ErrNotImplemented):
				t.Logf("kernel %s %s; not judged: %v", rel, kv, err)
			case err == nil && !got:
				t.Errorf("kernel %s refuses, the verifier accepts: %s", rel, why)
			case err != nil && got:
				t.Logf("kernel %s accepts; over-strict: %v", rel, err)
			default:
				t.Logf("kernel %s %s; agreed: %v", rel, kv, errOrOK(err))
			}
		})
	}
}

func errOrOK(err error) string {
	if err == nil {
		return "ok"
	}
	return fmt.Sprint(err)
}
