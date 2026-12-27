package verifier

import (
	"bytes"
	"slices"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Helper IDs of the sysctl and string-conversion helpers.
const (
	hSysctlGetName = 101
	hSysctlGetCur  = 102
	hSysctlGetNew  = 103
	hSysctlSetNew  = 104
	hStrtol        = 105
	hStrtoul       = 106
)

// uninit is the verdict on a helper that reads stack bytes that nothing wrote
// on kernel k: privileged programs may from the release that allows reading
// uninitialised stack.
func uninit(k string) string {
	if k == "5.4" || k == "5.15" {
		return "invalid indirect read"
	}
	return ""
}

// sysctlBuf initialises the 16 bytes at fp-16.
func sysctlBuf() []ebpf.Instruction {
	return []ebpf.Instruction{ebpf.StDW(r10, -16, 0x31), ebpf.StDW(r10, -8, 0)}
}

// sysctlCall calls helper id with the context in r1, the stack address fp+off
// in r2 and the size in r3; flags goes to r4.
func sysctlCall(id int32, off int32, size int32, flags int32) []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, off), ebpf.Mov64Imm(r3, size), ebpf.Mov64Imm(r4, flags),
		ebpf.CallImm(id),
	}
}

// strtoxRes initialises the result slot at fp-24, which the kernel reads
// before 6.1.
func strtoxRes() []ebpf.Instruction { return []ebpf.Instruction{ebpf.StDW(r10, -24, 0)} }

// strtoxCall calls bpf_strtol or bpf_strtoul on the size bytes at fp+off,
// storing the number at fp+res.
func strtoxCall(id int32, off, size int32, flags int32, res int32) []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, off), ebpf.Mov64Imm(r2, size), ebpf.Mov64Imm(r3, flags),
		ebpf.Mov64Reg(r4, r10), ebpf.Add64Imm(r4, res), ebpf.CallImm(id),
	}
}

// TestSysctlHelpers checks the prototypes of bpf_sysctl_get_name,
// bpf_sysctl_get_current_value, bpf_sysctl_get_new_value and
// bpf_sysctl_set_new_value in cgroup_sysctl programs. The probe test
// TestOracleSysctlHelpers in package loadcheck compares the same shapes with
// the kernels.
func TestSysctlHelpers(t *testing.T) { runSocketCases(t, sysctlCases()) }

func sysctlCases() []socketCase {
	sc, at := progs.TypeCgroupSysctl, progs.AttachCgroupSysctl
	var cases []socketCase
	add := func(name, kernel string, insns []ebpf.Instruction, want string) {
		cases = append(cases, socketCase{name: name, typ: sc, attach: at, kernel: kernel, insns: insns, want: want})
	}
	for _, k := range []string{"", "5.4", "5.15", "6.1", "7.3"} {
		label := k
		if label == "" {
			label = "latest"
		}
		for _, h := range []struct {
			name  string
			id    int32
			flags int32
		}{
			{"get_name", hSysctlGetName, 1},
			{"get_current_value", hSysctlGetCur, 0},
			{"get_new_value", hSysctlGetNew, 0},
		} {
			pre := h.name + " " + label + " "
			call := func(off, size int32) []ebpf.Instruction {
				return concat(sysctlBuf(), sysctlCall(h.id, off, size, h.flags), ctrl())
			}
			// Before 6.1 the kernel reads the buffer it is going to fill.
			add(pre+"into a half initialised buffer", k, concat([]ebpf.Instruction{ebpf.StDW(r10, -16, 0)},
				sysctlCall(h.id, -16, 16, h.flags), ctrl()), uninit(k))
			add(pre+"into an uninitialised buffer", k, concat(sysctlCall(h.id, -16, 16, h.flags), ctrl()), uninit(k))
			add(pre+"into a buffer of any size that fits", k, call(-16, 16), "")
			add(pre+"size 0", k, call(-16, 0), "invalid zero-sized")
			add(pre+"size beyond the buffer", k, call(-16, 4096), "invalid")
			add(pre+"buffer crossing the frame", k, call(-8, 16), "invalid")
			add(pre+"NULL buffer", k, concat([]ebpf.Instruction{ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 8), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(h.id)}, ctrl()), "expected=fp")
			add(pre+"variable size", k, concat(
				[]ebpf.Instruction{ebpf.Mov64Reg(r6, r1), ebpf.LdxW(r3, r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -16), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(h.id)}, ctrl()),
				"zero-sized")
			add(pre+"bounded variable size", k, concat(
				sysctlBuf(), []ebpf.Instruction{ebpf.LdxW(r3, r1, 0), ebpf.And64Imm(r3, 7), ebpf.Add64Imm(r3, 1), ebpf.Mov64Reg(r2, r10),
					ebpf.Add64Imm(r2, -16), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(h.id)}, ctrl()), "")
			add(pre+"without the context", k, concat(
				[]ebpf.Instruction{ebpf.Mov64Reg(r1, r10), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -16), ebpf.Mov64Imm(r3, 8), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(h.id)}, ctrl()),
				"expected=ctx")
			add(pre+"return value used", k, concat(sysctlBuf(), sysctlCall(h.id, -16, 16, h.flags), []ebpf.Instruction{ebpf.Mov64Reg(r6, r0)}, ctrl()), "")
			add(pre+"result read", k, concat(sysctlBuf(), sysctlCall(h.id, -16, 16, h.flags),
				[]ebpf.Instruction{ebpf.LdxDW(r2, r10, -16), ebpf.Mov64Imm(r0, 0), ebpf.Exit()}), "")
		}
		pre := "set_new_value " + label + " "
		set := func(off, size int32) []ebpf.Instruction {
			return concat(sysctlBuf(), sysctlCall(hSysctlSetNew, off, size, 0), ctrl())
		}
		add(pre+"initialised buffer", k, set(-16, 16), "")
		add(pre+"short buffer", k, set(-16, 3), "")
		add(pre+"return value used", k, concat(sysctlBuf(), sysctlCall(hSysctlSetNew, -16, 8, 0), []ebpf.Instruction{ebpf.Mov64Reg(r6, r0)}, ctrl()), "")
		add(pre+"size 0", k, set(-16, 0), "invalid zero-sized")
		add(pre+"size beyond the buffer", k, set(-16, 17), "invalid")
		add(pre+"uninitialised buffer", k, concat(sysctlCall(hSysctlSetNew, -16, 8, 0), ctrl()), uninit(k))
		add(pre+"half initialised buffer", k, concat([]ebpf.Instruction{ebpf.StDW(r10, -16, 0)}, sysctlCall(hSysctlSetNew, -16, 16, 0), ctrl()), uninit(k))
		add(pre+"NULL buffer", k, concat([]ebpf.Instruction{ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 8), ebpf.CallImm(hSysctlSetNew)}, ctrl()), "expected=fp")
	}

	// The program types that do not get the helpers.
	for _, tc := range []struct {
		typ    progs.Type
		attach progs.AttachType
	}{
		{progs.TypeSocketFilter, 0},
		{progs.TypeSchedCLS, 0},
		{progs.TypeCgroupSockopt, progs.AttachCgroupGetsockopt},
		{progs.TypeCgroupDevice, progs.AttachCgroupDevice},
		{progs.TypeXDP, 0},
	} {
		for _, k := range []string{"", "5.4", "7.3"} {
			cases = append(cases, socketCase{
				name: "get_current_value in " + tc.typ.String() + " " + k, typ: tc.typ, attach: tc.attach, kernel: k,
				insns: concat([]ebpf.Instruction{ebpf.StDW(r10, -16, 0)}, sysctlCall(hSysctlGetCur, -16, 8, 0), ctrl()),
				want:  "cannot use helper",
			})
		}
	}
	return cases
}

// TestStrtoxHelpers checks bpf_strtol and bpf_strtoul: cgroup_sysctl
// programs have them from the first release, other program types from Linux
// 6.1.
func TestStrtoxHelpers(t *testing.T) { runSocketCases(t, strtoxCases()) }

func strtoxCases() []socketCase {
	sc, at := progs.TypeCgroupSysctl, progs.AttachCgroupSysctl
	var cases []socketCase
	add := func(name string, typ progs.Type, attach progs.AttachType, kernel string, insns []ebpf.Instruction, want string) {
		cases = append(cases, socketCase{name: name, typ: typ, attach: attach, kernel: kernel, insns: insns, want: want})
	}
	for _, k := range []string{"", "5.4", "5.15", "6.1", "7.3"} {
		label := k
		if label == "" {
			label = "latest"
		}
		for _, h := range []struct {
			name string
			id   int32
		}{{"strtol", hStrtol}, {"strtoul", hStrtoul}} {
			pre := h.name + " " + label + " "
			call := func(off, size, flags, res int32) []ebpf.Instruction {
				return concat(sysctlBuf(), strtoxRes(), strtoxCall(h.id, off, size, flags, res), ctrl())
			}
			// The buffer is at fp-16 and the result at fp-24.
			add(pre+"correct use", sc, at, k, call(-16, 8, 10, -24), "")
			add(pre+"whole buffer", sc, at, k, call(-16, 16, 0, -24), "")
			add(pre+"base flags 16", sc, at, k, call(-16, 8, 16, -24), "")
			add(pre+"flags the kernel refuses at run time", sc, at, k, call(-16, 8, 0xffff, -24), "")
			// Before 6.1 the kernel reads the result slot too.
			add(pre+"uninitialised result", sc, at, k, concat(sysctlBuf(), strtoxCall(h.id, -16, 8, 10, -24), ctrl()), uninit(k))
			add(pre+"size 0", sc, at, k, call(-16, 0, 10, -24), "invalid zero-sized")
			add(pre+"size beyond the buffer", sc, at, k, call(-16, 17, 10, -24), "invalid")
			add(pre+"uninitialised buffer", sc, at, k, concat(
				[]ebpf.Instruction{ebpf.StDW(r10, -16, 0)}, strtoxCall(h.id, -16, 16, 10, -24), ctrl()), uninit(k))
			add(pre+"variable size", sc, at, k, concat(sysctlBuf(),
				[]ebpf.Instruction{ebpf.LdxW(r2, r1, 0), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16), ebpf.Mov64Imm(r3, 10),
					ebpf.Mov64Reg(r4, r10), ebpf.Add64Imm(r4, -24), ebpf.CallImm(h.id)}, ctrl()), "zero-sized")
			add(pre+"bounded variable size", sc, at, k, concat(sysctlBuf(), strtoxRes(),
				[]ebpf.Instruction{ebpf.LdxW(r2, r1, 0), ebpf.And64Imm(r2, 7), ebpf.Add64Imm(r2, 1), ebpf.Mov64Reg(r1, r10),
					ebpf.Add64Imm(r1, -16), ebpf.Mov64Imm(r3, 10), ebpf.Mov64Reg(r4, r10), ebpf.Add64Imm(r4, -24),
					ebpf.CallImm(h.id)}, ctrl()), "")
			add(pre+"NULL buffer", sc, at, k, concat(
				[]ebpf.Instruction{ebpf.Mov64Imm(r1, 0), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 10), ebpf.Mov64Reg(r4, r10),
					ebpf.Add64Imm(r4, -24), ebpf.CallImm(h.id)}, ctrl()), "expected=fp")
			add(pre+"NULL result", sc, at, k, concat(sysctlBuf(),
				[]ebpf.Instruction{ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -16), ebpf.Mov64Imm(r2, 8), ebpf.Mov64Imm(r3, 10),
					ebpf.Mov64Imm(r4, 0), ebpf.CallImm(h.id)}, ctrl()), "expected=fp")
			add(pre+"result slot of four bytes", sc, at, k, call(-16, 8, 10, -4), "invalid")
			// The latest kernel has frames of 2048 bytes under a JIT.
			beyond := int32(-520)
			if k == "" {
				beyond = -2056
			}
			add(pre+"result slot beyond the frame", sc, at, k, call(-16, 8, 10, beyond), "invalid")
			add(pre+"misaligned result", sc, at, k, concat([]ebpf.Instruction{ebpf.StDW(r10, -32, 0)}, call(-16, 8, 10, -28)), "misaligned stack access")
			add(pre+"return value used", sc, at, k, concat(sysctlBuf(), strtoxRes(), strtoxCall(h.id, -16, 8, 10, -24),
				[]ebpf.Instruction{ebpf.Mov64Reg(r6, r0)}, ctrl()), "")
			add(pre+"result in the buffer", sc, at, k, call(-16, 8, 10, -16), "")
			add(pre+"result read back", sc, at, k, concat(sysctlBuf(), strtoxRes(), strtoxCall(h.id, -16, 8, 10, -24),
				[]ebpf.Instruction{ebpf.LdxDW(r2, r10, -24), ebpf.Mov64Imm(r0, 0), ebpf.Exit()}), "")

			// Other program types have the helper from 6.1.
			from61 := ""
			if k == "5.4" || k == "5.15" {
				from61 = "cannot use helper"
			}
			add(pre+"in socket_filter", progs.TypeSocketFilter, 0, k, call(-16, 8, 10, -24), from61)
			add(pre+"in sched_cls", progs.TypeSchedCLS, 0, k, call(-16, 8, 10, -24), from61)
		}
	}
	return cases
}

// TestSysctlHelpersRun runs every program of the cases above that the
// verifier accepts on the interpreter, on a sysctl context as a read and as
// a write: none may fault. A program of another type than cgroup_sysctl runs
// on the same context, which its helpers do not read.
func TestSysctlHelpersRun(t *testing.T) {
	ran := 0
	for _, tc := range slices.Concat(sysctlCases(), strtoxCases()) {
		if tc.want != "" || tc.kernel != "" && tc.kernel != "7.3" {
			continue
		}
		ran++
		t.Run(tc.name, func(t *testing.T) {
			p := &Program{Instructions: tc.insns, Type: tc.typ, AttachType: tc.attach, GPL: true}
			if _, err := Verify(p); err != nil {
				t.Fatalf("rejected: %v", err)
			}
			vm, err := ebpf.New(tc.insns)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range []*ctx.Sysctl{
				{Name: "net/ipv4/tcp_mem", Current: []byte("1 2 3\n")},
				{Write: true, Name: "kernel/hostname", Current: []byte("host\n"), New: []byte("123\n")},
				{Write: true, Name: "a", New: bytes.Repeat([]byte("9"), 64)},
				{},
			} {
				if _, err := vm.RunContext(c, nil); err != nil {
					t.Fatalf("run on %+v: %v", c, err)
				}
			}
		})
	}
	if ran < 20 {
		t.Fatalf("only %d programs ran", ran)
	}
}

// TestSysctlHelpersNotGPLOnly checks that the helpers have no GPL
// restriction: a program under another licence calls them.
func TestSysctlHelpersNotGPLOnly(t *testing.T) {
	for name, insns := range map[string][]ebpf.Instruction{
		"strtol":   concat(sysctlBuf(), strtoxCall(hStrtol, -16, 8, 10, -24), ctrl()),
		"strtoul":  concat(sysctlBuf(), strtoxCall(hStrtoul, -16, 8, 10, -24), ctrl()),
		"get_name": concat(sysctlBuf(), sysctlCall(hSysctlGetName, -16, 8, 1), ctrl()),
		"get_cur":  concat(sysctlBuf(), sysctlCall(hSysctlGetCur, -16, 8, 0), ctrl()),
		"get_new":  concat(sysctlBuf(), sysctlCall(hSysctlGetNew, -16, 8, 0), ctrl()),
		"set_new":  concat(sysctlBuf(), sysctlCall(hSysctlSetNew, -16, 8, 0), ctrl()),
	} {
		t.Run(name, func(t *testing.T) {
			p := &Program{Instructions: insns, Type: progs.TypeCgroupSysctl, AttachType: progs.AttachCgroupSysctl}
			if _, err := Verify(p); err != nil {
				t.Fatalf("rejected: %v", err)
			}
		})
	}
}

// TestSysctlOutputsUnprivileged checks that from 6.1 the kernel does not read
// the output of the helpers even for a program that may not read
// uninitialised stack, while before 6.1 it does.
func TestSysctlOutputsUnprivileged(t *testing.T) {
	for name, insns := range map[string][]ebpf.Instruction{
		"get_name": concat(sysctlCall(hSysctlGetName, -16, 16, 1), ctrl()),
		"strtol":   concat(sysctlBuf(), strtoxCall(hStrtol, -16, 8, 10, -24), ctrl()),
	} {
		for _, k := range []string{"5.15", "6.1", "7.3"} {
			t.Run(name+" "+k, func(t *testing.T) {
				p := &Program{Instructions: insns, Type: progs.TypeCgroupSysctl, AttachType: progs.AttachCgroupSysctl, GPL: true}
				_, err := Verify(p, WithUnprivileged(), WithKernel(kernelOf(t, k)))
				if (err != nil) != (k == "5.15") {
					t.Fatalf("got %v", err)
				}
			})
		}
	}
}
