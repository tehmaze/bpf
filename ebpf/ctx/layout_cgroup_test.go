package ctx

import (
	"testing"

	"github.com/tehmaze/bpf"

	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestCgroupLayoutHooks checks which attach types the device, sysctl and
// sockopt layouts answer for: the first two load with or without their
// hook, sockopt only with one of its two.
func TestCgroupLayoutHooks(t *testing.T) {
	for _, tc := range []struct {
		typ   progs.Type
		at    progs.AttachType
		strct string
		ok    bool
	}{
		{progs.TypeCgroupDevice, 0, "bpf_cgroup_dev_ctx", true},
		{progs.TypeCgroupDevice, progs.AttachCgroupDevice, "bpf_cgroup_dev_ctx", true},
		{progs.TypeCgroupDevice, progs.AttachCgroupSysctl, "", false},
		{progs.TypeCgroupSysctl, 0, "bpf_sysctl", true},
		{progs.TypeCgroupSysctl, progs.AttachCgroupSysctl, "bpf_sysctl", true},
		{progs.TypeCgroupSockopt, 0, "", false},
		{progs.TypeCgroupSockopt, progs.AttachCgroupGetsockopt, "bpf_sockopt", true},
		{progs.TypeCgroupSockopt, progs.AttachCgroupSetsockopt, "bpf_sockopt", true},
	} {
		l, ok := Lookup(tc.typ, tc.at)
		if ok != tc.ok || ok && l.Struct != tc.strct {
			t.Errorf("Lookup(%v, %v) = %v, %v", tc.typ, tc.at, l, ok)
		}
	}
	// retval belongs to getsockopt alone.
	get, _ := Lookup(progs.TypeCgroupSockopt, progs.AttachCgroupGetsockopt)
	set, _ := Lookup(progs.TypeCgroupSockopt, progs.AttachCgroupSetsockopt)
	if _, err := get.Access(sockoptRetval, 4, true, bpf.KernelVersion{}); err != nil {
		t.Errorf("getsockopt retval store: %v", err)
	}
	if _, err := set.Access(sockoptRetval, 4, false, bpf.KernelVersion{}); err == nil {
		t.Error("setsockopt retval load accepted")
	}
	if _, err := get.Access(sockoptLevel, 4, true, bpf.KernelVersion{}); err == nil {
		t.Error("getsockopt level store accepted")
	}
}
