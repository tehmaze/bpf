package bpf_test

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/since"
)

// TestProgTypeNames checks the names of the types against the since tables,
// which come from the uapi header.
func TestProgTypeNames(t *testing.T) {
	for _, e := range since.ProgTypes {
		if got := bpf.ProgType(e.ID).String(); got != e.Name {
			t.Errorf("ProgType(%d) = %q, want %q", e.ID, got, e.Name)
		}
	}
	if got := bpf.ProgType(999).String(); got != "ProgType(999)" {
		t.Errorf("unknown type: %q", got)
	}
	for c, want := range map[bpf.ProgType]string{
		bpf.ProgXDP: "xdp", bpf.ProgSchedCLS: "sched_cls", bpf.ProgLSM: "lsm", bpf.ProgNetfilter: "netfilter",
		bpf.ProgSKReuseport: "sk_reuseport", bpf.ProgCgroupSockAddr: "cgroup_sock_addr", bpf.ProgLWTSeg6Local: "lwt_seg6local",
	} {
		if c.String() != want {
			t.Errorf("%d = %q, want %q", uint32(c), c.String(), want)
		}
	}
}

func TestAttachTypeNames(t *testing.T) {
	for _, e := range since.AttachTypes {
		if got := bpf.AttachType(e.ID).String(); got != e.Name {
			t.Errorf("AttachType(%d) = %q, want %q", e.ID, got, e.Name)
		}
	}
	if got := bpf.AttachType(999).String(); got != "AttachType(999)" {
		t.Errorf("unknown type: %q", got)
	}
	for c, want := range map[bpf.AttachType]string{
		bpf.AttachCgroupInetIngress: "cgroup_inet_ingress", bpf.AttachXDP: "xdp", bpf.AttachTraceFentry: "trace_fentry",
		bpf.AttachTcxIngress: "tcx_ingress", bpf.AttachNetfilter: "netfilter", bpf.AttachSKReuseportSelect: "sk_reuseport_select",
	} {
		if c.String() != want {
			t.Errorf("%d = %q, want %q", uint32(c), c.String(), want)
		}
	}
}
