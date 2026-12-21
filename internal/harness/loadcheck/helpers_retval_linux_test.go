//go:build linux

package loadcheck

import (
	"encoding/binary"
	"errors"
	"syscall"
	"testing"
	"unsafe"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// rvLoad loads a program of any type with an expected attach type, through
// the raw attribute. It returns the kernel's answer instead of failing.
func rvLoad(t *testing.T, ptype ProgType, attach uint32, insns []ebpf.Instruction) (*Program, syscall.Errno, string) {
	t.Helper()
	code, err := ebpf.Encode(insns, binary.NativeEndian)
	if err != nil {
		t.Fatal(err)
	}
	lic := append([]byte("GPL"), 0)
	attr := bpfProgLoadAttr{
		ProgType: uint32(ptype), ExpectedAttachType: attach, InsnCnt: uint32(len(code) / ebpf.SlotSize),
		Insns: uint64(uintptr(unsafe.Pointer(&code[0]))), License: uint64(uintptr(unsafe.Pointer(&lic[0]))),
	}
	pl := progLoader{cfg: newConfig(nil), attr: &attr, keep: [][]byte{code, lic}}
	fd, errno, log := pl.load()
	if errno != 0 {
		return nil, errno, log
	}
	p := &Program{fd: fd}
	t.Cleanup(func() { _ = p.Close() })
	return p, 0, log
}

// rvSetGet is set_retval(v), then get_retval as the return value.
func rvSetGet(v int32) []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.Mov64Imm(ebpf.R1, v),
		ebpf.CallImm(ebpf.HelperSetRetval),
		ebpf.CallImm(ebpf.HelperGetRetval),
		ebpf.Exit(),
	}
}

// needRetval skips unless the kernel is 5.18 or newer.
func needRetval(t *testing.T) {
	t.Helper()
	needDisposableMaps(t)
	k, _ := RunningKernel()
	if since, ok := ebpf.HelperSince(ebpf.HelperSetRetval); ok && !k.AtLeast(since) {
		t.Skipf("kernel %v has no bpf_get_retval/bpf_set_retval (%v)", k, since)
	}
}

// TestOracleRetvalTestRun runs set_retval and get_retval in a cgroup_skb
// program with BPF_PROG_TEST_RUN and compares the program's return value
// with the interpreter's. A test run reports only the value the program
// returns, so set_retval is visible to the program itself and nowhere else:
// the last cases return a constant after calling set_retval and expect the
// constant. The first get_retval, before any set, is the value the kernel
// starts the run context with; the interpreter starts at 0.
func TestOracleRetvalTestRun(t *testing.T) {
	needRetval(t)
	for _, tc := range []struct {
		name  string
		insns []ebpf.Instruction
	}{
		{"get before set", []ebpf.Instruction{ebpf.CallImm(ebpf.HelperGetRetval), ebpf.Exit()}},
		{"set 0 then get", rvSetGet(0)},
		{"set -13 then get", rvSetGet(-13)},
		{"set 7 then get", rvSetGet(7)},
		{"set returns zero", []ebpf.Instruction{
			ebpf.Mov64Imm(ebpf.R1, -4), ebpf.CallImm(ebpf.HelperSetRetval), ebpf.Exit()}},
		{"set twice", []ebpf.Instruction{
			ebpf.Mov64Imm(ebpf.R1, -1), ebpf.CallImm(ebpf.HelperSetRetval),
			ebpf.Mov64Imm(ebpf.R1, -22), ebpf.CallImm(ebpf.HelperSetRetval),
			ebpf.CallImm(ebpf.HelperGetRetval), ebpf.Exit()}},
		{"set does not change the program's return value", []ebpf.Instruction{
			ebpf.Mov64Imm(ebpf.R1, -1), ebpf.CallImm(ebpf.HelperSetRetval),
			ebpf.Mov64Imm(ebpf.R0, 1), ebpf.Exit()}},
		{"a zero return stays zero after set", []ebpf.Instruction{
			ebpf.Mov64Imm(ebpf.R1, -13), ebpf.CallImm(ebpf.HelperSetRetval),
			ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, errno, log := rvLoad(t, ProgCgroupSKB, 0, tc.insns)
			if errno != 0 {
				t.Skipf("kernel does not load the program: %v\n%s", errno, log)
			}
			var kret uint32
			var err error
			for range 5 {
				if kret, err = p.TestRun(lsFrame(), 1); !errors.Is(err, syscall.EINTR) {
					break
				}
			}
			if err != nil {
				t.Skipf("cgroup_skb programs cannot be test-run here: %v", err)
			}
			vm, err := ebpf.New(tc.insns)
			if err != nil {
				t.Fatal(err)
			}
			oret, err := vm.RunContext(ctx.NewSKB(progs.TypeCgroupSKB, lsFrame()), &ctx.Env{})
			if err != nil {
				t.Fatal(err)
			}
			if uint32(oret) != kret {
				t.Errorf("kernel %#x, ours %#x", kret, uint32(oret))
			}
		})
	}
}

// TestOracleRetvalPrograms loads a program that calls both helpers as each
// cgroup program type, with the attach type the kernel wants, and logs which
// types the verifier accepts. The kernel allows the helpers in the cgroup
// types and refuses them elsewhere (sched_cls); the interpreter accepts them
// in any program, the verifier models the helpers not at all yet, so only
// the kernel's answer is checked: a cgroup type that the kernel refuses is
// logged, a sched_cls program that it accepts fails the test.
func TestOracleRetvalPrograms(t *testing.T) {
	needRetval(t)
	// Attach types of include/uapi/linux/bpf.h.
	const (
		inetIngress    = 0
		inetSockCreate = 2
		device         = 6
		inet4Bind      = 8
		sysctl         = 18
		getsockopt     = 21
	)
	for _, tc := range []struct {
		name   string
		ptype  ProgType
		attach uint32
		want   bool
	}{
		{"cgroup_skb", ProgCgroupSKB, inetIngress, true},
		{"cgroup_sock", ProgCgroupSock, inetSockCreate, true},
		{"cgroup_sock_addr", ProgCgroupSockAddr, inet4Bind, true},
		{"cgroup_sockopt", ProgCgroupSockopt, getsockopt, true},
		{"cgroup_sysctl", ProgCgroupSysctl, sysctl, true},
		{"cgroup_device", ProgCgroupDevice, device, true},
		{"sched_cls", ProgSchedCLS, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			insns := []ebpf.Instruction{
				ebpf.Mov64Imm(ebpf.R1, 0), ebpf.CallImm(ebpf.HelperSetRetval),
				ebpf.CallImm(ebpf.HelperGetRetval), ebpf.Mov64Imm(ebpf.R0, 1), ebpf.Exit(),
			}
			_, errno, log := rvLoad(t, tc.ptype, tc.attach, insns)
			t.Logf("kernel: %v", errno)
			if errno != 0 && tc.want {
				t.Logf("kernel refuses the helpers in %s:\n%s", tc.name, log)
			}
			if errno == 0 && !tc.want {
				t.Errorf("kernel accepts the retval helpers in %s", tc.name)
			}
		})
	}
}
