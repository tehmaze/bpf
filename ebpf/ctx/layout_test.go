package ctx_test

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

func mustLookup(t *testing.T, typ progs.Type, at progs.AttachType) *ctx.Layout {
	t.Helper()
	l, ok := ctx.Lookup(typ, at)
	if !ok {
		t.Fatalf("no layout for %v", typ)
	}
	return l
}

func TestLayoutAccess(t *testing.T) {
	type access struct {
		off, size uint32
		write     bool
		ok        bool
		field     string
	}
	tests := []struct {
		name string
		typ  progs.Type
		at   progs.AttachType
		v    bpf.KernelVersion
		do   []access
	}{
		{
			name: "xdp takes only whole 4-byte loads",
			typ:  progs.TypeXDP,
			do: []access{
				{0, 4, false, true, "data"},
				{4, 4, false, true, "data_end"},
				{8, 4, false, true, "data_meta"},
				{12, 4, false, true, "ingress_ifindex"},
				{16, 4, false, true, "rx_queue_index"},
				{0, 2, false, false, ""},
				{0, 1, false, false, ""},
				{0, 8, false, false, ""},
				{2, 2, false, false, ""},
				{1, 4, false, false, ""},
				{20, 4, false, false, ""},
				{24, 4, false, false, ""},
				{0, 4, true, false, ""},
				{16, 4, true, false, ""},
			},
		},
		{
			name: "flow dissector reads data, data_end and flow_keys whole",
			typ:  progs.TypeFlowDissector,
			do: []access{
				{76, 4, false, true, "data"},
				{80, 4, false, true, "data_end"},
				{144, 8, false, true, "flow_keys"},
				{76, 2, false, false, ""},
				{144, 4, false, false, ""},
				{0, 4, false, false, ""},
				{77, 4, false, false, ""},
				{76, 4, true, false, ""},
				{144, 8, true, false, ""},
			},
		},
		{
			name: "xdp devmap program reads egress_ifindex",
			typ:  progs.TypeXDP,
			at:   progs.AttachXDPDevMap,
			do: []access{
				{20, 4, false, true, "egress_ifindex"},
				{24, 4, false, false, ""},
			},
		},
		{
			name: "egress_ifindex is newer than 5.8",
			typ:  progs.TypeXDP,
			at:   progs.AttachXDPDevMap,
			v:    bpf.KernelVersion{Major: 5, Minor: 7},
			do: []access{
				{20, 4, false, false, ""},
				{12, 4, false, true, "ingress_ifindex"},
			},
		},
		{
			name: "tc reads and writes the fields the kernel lets it",
			typ:  progs.TypeSchedCLS,
			do: []access{
				{8, 4, false, true, "mark"},
				{8, 4, true, true, "mark"},
				{8, 2, true, false, ""},
				{8, 1, false, true, "mark"},
				{9, 1, false, true, "mark"},
				{10, 2, false, true, "mark"},
				{9, 2, false, false, ""},
				{8, 8, false, false, ""},
				{0, 4, false, true, "len"},
				{0, 4, true, false, ""},
				{72, 4, true, true, "tc_classid"},
				{12, 4, true, true, "queue_mapping"},
				{44, 4, true, true, "tc_index"},
				{32, 4, true, true, "priority"},
				{152, 8, true, true, "tstamp"},
				{152, 8, false, true, "tstamp"},
				{152, 4, false, false, ""},
				{76, 4, false, true, "data"},
				{76, 4, true, false, ""},
				{76, 2, false, false, ""},
				{80, 4, false, true, "data_end"},
				{140, 4, false, true, "data_meta"},
				{88, 4, false, false, ""},
				{136, 4, false, false, ""},
				{144, 8, false, false, ""},
				{168, 8, false, true, "sk"},
				{168, 4, false, false, ""},
				{168, 8, true, false, ""},
				{180, 1, false, true, "tstamp_type"},
				{181, 1, false, false, ""},
				{184, 8, false, true, "hwtstamp"},
				{192, 4, false, false, ""},
			},
		},
		{
			name: "cb takes any aligned size inside it",
			typ:  progs.TypeSocketFilter,
			do: []access{
				{48, 4, true, true, "cb"},
				{48, 8, true, true, "cb"},
				{56, 8, false, true, "cb"},
				{64, 8, false, false, ""},
				{64, 4, true, true, "cb"},
				{49, 1, true, true, "cb"},
				{50, 2, true, true, "cb"},
				{49, 2, true, false, ""},
				{68, 4, false, true, "hash"},
			},
		},
		{
			name: "socket filters see neither packet pointers nor tc fields",
			typ:  progs.TypeSocketFilter,
			do: []access{
				{76, 4, false, false, ""},
				{80, 4, false, false, ""},
				{140, 4, false, false, ""},
				{72, 4, false, false, ""},
				{152, 8, false, false, ""},
				{160, 4, false, false, ""},
				{88, 4, false, false, ""},
				{8, 4, false, true, "mark"},
				{8, 4, true, false, ""},
				{16, 4, false, true, "protocol"},
			},
		},
		{
			name: "cgroup skb reads the socket fields in 4-byte words",
			typ:  progs.TypeCgroupSKB,
			do: []access{
				{88, 4, false, true, "family"},
				{92, 4, false, true, "remote_ip4"},
				{92, 2, false, false, ""},
				{100, 4, false, true, "remote_ip6"},
				{112, 4, false, true, "remote_ip6"},
				{100, 8, false, false, ""},
				{100, 2, false, false, ""},
				{116, 4, false, true, "local_ip6"},
				{132, 2, false, true, "remote_port"},
				{8, 4, true, true, "mark"},
				{32, 4, true, true, "priority"},
				{44, 4, true, false, ""},
				{72, 4, false, false, ""},
				{140, 4, false, false, ""},
				{160, 4, false, false, ""},
			},
		},
		{
			name: "fields appear with the release that added them",
			typ:  progs.TypeSchedCLS,
			v:    bpf.KernelVersion{Major: 4, Minor: 19},
			do: []access{
				{8, 4, false, true, "mark"},
				{152, 8, false, false, ""},
				{160, 4, false, false, ""},
				{164, 4, false, false, ""},
				{168, 8, false, false, ""},
				{176, 4, false, false, ""},
				{180, 1, false, false, ""},
				{184, 8, false, false, ""},
			},
		},
		{
			name: "cgroup skb at 4.19 lacks the later fields",
			typ:  progs.TypeCgroupSKB,
			v:    bpf.KernelVersion{Major: 4, Minor: 19},
			do: []access{
				{8, 4, false, true, "mark"},
				{8, 4, true, false, ""},
				{76, 4, false, false, ""},
				{88, 4, false, false, ""},
				{152, 8, false, false, ""},
				{164, 4, false, false, ""},
				{168, 8, false, false, ""},
				{176, 4, false, false, ""},
				{184, 8, false, false, ""},
			},
		},
		{
			name: "release 5.7 has gso_size but not tstamp_type",
			typ:  progs.TypeSchedCLS,
			v:    bpf.KernelVersion{Major: 5, Minor: 7},
			do: []access{
				{164, 4, false, true, "gso_segs"},
				{168, 8, false, true, "sk"},
				{176, 4, false, true, "gso_size"},
				{180, 1, false, false, ""},
				{184, 8, false, false, ""},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := mustLookup(t, tt.typ, tt.at)
			for _, a := range tt.do {
				f, err := l.Access(a.off, a.size, a.write, tt.v)
				if (err == nil) != a.ok {
					t.Errorf("Access(off %d, size %d, write %v) = %v, want ok=%v", a.off, a.size, a.write, err, a.ok)
					continue
				}
				if err != nil && !errors.Is(err, ctx.ErrAccess) {
					t.Errorf("Access(off %d, size %d) error %v does not wrap ErrAccess", a.off, a.size, err)
				}
				if err == nil && f.Name != a.field {
					t.Errorf("Access(off %d, size %d) field %q, want %q", a.off, a.size, f.Name, a.field)
				}
			}
		})
	}
}

func TestLayoutsAreConsistent(t *testing.T) {
	for _, typ := range []progs.Type{progs.TypeXDP, progs.TypeSocketFilter, progs.TypeSchedCLS, progs.TypeSchedACT, progs.TypeCgroupSKB,
		progs.TypeFlowDissector} {
		l := mustLookup(t, typ, 0)
		var end uint32
		for _, f := range l.Fields {
			if f.Off < end {
				t.Errorf("%v: field %s at %d overlaps the previous one, which ends at %d", typ, f.Name, f.Off, end)
			}
			end = f.Off + f.Size
			if end > l.Size {
				t.Errorf("%v: field %s ends at %d, beyond the struct size %d", typ, f.Name, end, l.Size)
			}
			if f.Kind != ctx.KindScalar && (f.Write || f.Narrow != 0) {
				t.Errorf("%v: pointer field %s is writable or narrow", typ, f.Name)
			}
		}
	}
}

func TestLookupUnknown(t *testing.T) {
	if l, ok := ctx.Lookup(progs.TypeNetfilter, 0); ok {
		t.Errorf("Lookup(netfilter) = %v, want no layout", l)
	}
}
