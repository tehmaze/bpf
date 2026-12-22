package verifier

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/kernel"
)

func TestProbedFor(t *testing.T) {
	list := probedReleases()
	if len(list) == 0 {
		t.Fatal("no usable mainline profile")
	}
	for _, tc := range []struct {
		v, want bpf.KernelVersion
	}{
		{bpf.KernelVersion{Major: 4, Minor: 19}, bpf.KernelVersion{Major: 4, Minor: 19}},
		{bpf.KernelVersion{Major: 5, Minor: 8}, bpf.KernelVersion{Major: 5, Minor: 4}},
		{bpf.KernelVersion{Major: 6, Minor: 3}, bpf.KernelVersion{Major: 6, Minor: 1}},
		{bpf.KernelVersion{Major: 6, Minor: 12}, bpf.KernelVersion{Major: 6, Minor: 12}}, // has an arm64 profile too
		{bpf.KernelVersion{}, list[len(list)-1].v},
	} {
		s := probedFor(tc.v)
		if s == nil {
			t.Fatalf("probedFor(%v) = nil", tc.v)
		}
		if s.Arch() != "x86_64" {
			t.Errorf("probedFor(%v) was measured on %s", tc.v, s.Arch())
		}
		if got := s.Kernel(); got.Major != tc.want.Major || got.Minor != tc.want.Minor {
			t.Errorf("probedFor(%v) is %v, want %v", tc.v, got, tc.want)
		}
	}
	if s := probedFor(bpf.KernelVersion{Major: 4, Minor: 14}); s != nil {
		t.Errorf("probedFor(4.14) = %v, want none", s.Kernel())
	}
}

func TestTypeDeniesHelper(t *testing.T) {
	mainline := config{features: kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 1})}
	latest := config{}
	for _, c := range []*config{&mainline, &latest} {
		if !c.typeDeniesHelper(progs.TypeSocketFilter, helperProbeRead) {
			t.Errorf("%s: socket filters may call probe_read", c.features.Name())
		}
		if c.typeDeniesHelper(progs.TypeKprobe, helperProbeRead) {
			t.Errorf("%s: kprobes may not call probe_read", c.features.Name())
		}
		if c.typeDeniesHelper(progs.TypeUnspec, helperProbeRead) {
			t.Errorf("%s: a program of no type is refused", c.features.Name())
		}
	}
	// A distribution profile answers for itself through ProgramHelper.
	s, err := kernel.Profile("rhel-9.4")
	if err != nil {
		t.Fatal(err)
	}
	if (&config{features: s}).typeDeniesHelper(progs.TypeSocketFilter, helperProbeRead) {
		t.Error("a distribution profile is judged by the mainline tables")
	}
}
