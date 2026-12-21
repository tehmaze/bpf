//go:build linux

package loadcheck

import (
	"encoding/binary"
	"syscall"
	"testing"
	"unsafe"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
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

// needRetval skips unless the kernel is 5.18 or newer.
func needRetval(t *testing.T) {
	t.Helper()
	needDisposableMaps(t)
	k, _ := RunningKernel()
	if since, ok := ebpf.HelperSince(ebpf.HelperSetRetval); ok && !k.AtLeast(since) {
		t.Skipf("kernel %v has no bpf_get_retval/bpf_set_retval (%v)", k, since)
	}
}

// TestOracleRetvalPrograms loads a program that calls both helpers as each
// cgroup program type, with the attach type the kernel wants, and asserts the
// acceptance matrix observed on Linux 6.1 to 7.3: the verifier accepts the
// helpers in cgroup_sock, cgroup_sock_addr, cgroup_sockopt, cgroup_sysctl and
// cgroup_device, and refuses them in cgroup_skb and sched_cls with EINVAL.
// Kernels from 5.18 to 6.0 are not in the sweep; their answers are logged,
// not asserted.
//
// The helpers' run-time semantics cannot be compared with a kernel run:
// BPF_PROG_TEST_RUN supports no cgroup type that accepts them. The test
// tries a test run of each accepted type and logs the answer, so that a
// kernel that gains one shows up in the sweep.
func TestOracleRetvalPrograms(t *testing.T) {
	needRetval(t)
	k, _ := RunningKernel()
	assert := k.AtLeast(bpf.KernelVersion{Major: 6, Minor: 1})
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
		{"cgroup_skb", ProgCgroupSKB, inetIngress, false},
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
			p, errno, log := rvLoad(t, tc.ptype, tc.attach, insns)
			t.Logf("kernel: %v", errno)
			if errno != 0 && tc.want {
				t.Logf("kernel refuses the helpers in %s:\n%s", tc.name, log)
			}
			if assert && (errno == 0) != tc.want {
				t.Errorf("kernel answers %v for %s, want accepted=%v", errno, tc.name, tc.want)
			}
			if !tc.want && errno != 0 && errno != syscall.EINVAL {
				t.Errorf("kernel refuses %s with %v, want EINVAL", tc.name, errno)
			}
			if p != nil {
				_, err := p.TestRun(lsFrame(), 1)
				t.Logf("test run of %s: %v", tc.name, err)
			}
		})
	}
}
