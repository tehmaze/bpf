package progs_test

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/since"
)

// TestTypeNames checks the names of the types against the since tables,
// which come from the uapi header.
func TestTypeNames(t *testing.T) {
	for _, e := range since.ProgTypes {
		if got := progs.Type(e.ID).String(); got != e.Name {
			t.Errorf("Type(%d) = %q, want %q", e.ID, got, e.Name)
		}
	}
	if got := progs.Type(999).String(); got != "Type(999)" {
		t.Errorf("unknown type: %q", got)
	}
	for c, want := range map[progs.Type]string{
		progs.TypeXDP: "xdp", progs.TypeSchedCLS: "sched_cls", progs.TypeLSM: "lsm", progs.TypeNetfilter: "netfilter",
		progs.TypeSKReuseport: "sk_reuseport", progs.TypeCgroupSockAddr: "cgroup_sock_addr", progs.TypeLWTSeg6Local: "lwt_seg6local",
	} {
		if c.String() != want {
			t.Errorf("%d = %q, want %q", uint32(c), c.String(), want)
		}
	}
}

func TestAttachTypeNames(t *testing.T) {
	for _, e := range since.AttachTypes {
		if got := progs.AttachType(e.ID).String(); got != e.Name {
			t.Errorf("AttachType(%d) = %q, want %q", e.ID, got, e.Name)
		}
	}
	if got := progs.AttachType(999).String(); got != "AttachType(999)" {
		t.Errorf("unknown type: %q", got)
	}
	for c, want := range map[progs.AttachType]string{
		progs.AttachCgroupInetIngress: "cgroup_inet_ingress", progs.AttachXDP: "xdp", progs.AttachTraceFentry: "trace_fentry",
		progs.AttachTcxIngress: "tcx_ingress", progs.AttachNetfilter: "netfilter", progs.AttachSKReuseportSelect: "sk_reuseport_select",
	} {
		if c.String() != want {
			t.Errorf("%d = %q, want %q", uint32(c), c.String(), want)
		}
	}
}
