package ctx

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

func TestTracingLookup(t *testing.T) {
	for _, tc := range []struct {
		typ    progs.Type
		strct  string
		size   uint32
		direct bool
	}{
		{progs.TypeKprobe, "pt_regs", 168, true},
		{progs.TypeTracepoint, "trace_entry", 8192, true},
		{progs.TypeRawTracepoint, "bpf_raw_tracepoint_args", 96, true},
		{progs.TypeRawTracepointWritable, "bpf_raw_tracepoint_args", 96, true},
		{progs.TypePerfEvent, "bpf_perf_event_data", 184, false},
	} {
		l, ok := Lookup(tc.typ, 0)
		if !ok {
			t.Errorf("no layout for %v", tc.typ)
			continue
		}
		if l.Type != tc.typ || l.Struct != tc.strct || l.Size != tc.size || l.Direct != tc.direct {
			t.Errorf("%v: layout = %s size %d direct %v", tc.typ, l.Struct, l.Size, l.Direct)
		}
	}
	if l, ok := Lookup(progs.TypeTracing, 0); ok {
		t.Errorf("tracing programs without an attach type have no fixed layout, got %+v", l)
	}
}

func TestTrampolineLookup(t *testing.T) {
	for _, tc := range []struct {
		typ  progs.Type
		at   progs.AttachType
		size uint32
		ret  bool
	}{
		{progs.TypeTracing, progs.AttachTraceFentry, 96, false},
		{progs.TypeTracing, progs.AttachTraceFexit, 104, true},
		{progs.TypeTracing, progs.AttachModifyReturn, 104, true},
		{progs.TypeLSM, progs.AttachLSMMAC, 104, true},
	} {
		l, ok := Lookup(tc.typ, tc.at)
		if !ok {
			t.Errorf("%v/%v: no layout", tc.typ, tc.at)
			continue
		}
		if l.Size != tc.size || len(l.Fields) != int(tc.size/8) {
			t.Errorf("%v/%v: size %d with %d fields", tc.typ, tc.at, l.Size, len(l.Fields))
		}
		for i, f := range l.Fields {
			if f.Off != uint32(i)*8 || f.Size != 8 || f.Kind != KindScalar || !f.Read || f.Write {
				t.Errorf("%v/%v: field %d = %+v", tc.typ, tc.at, i, f)
			}
		}
		if last := l.Fields[len(l.Fields)-1].Name; (last == "ret") != tc.ret {
			t.Errorf("%v/%v: last field %q, return slot want %v", tc.typ, tc.at, last, tc.ret)
		}
		if again, _ := Lookup(tc.typ, tc.at); again != l {
			t.Errorf("%v/%v: layout is not shared", tc.typ, tc.at)
		}
		if _, err := l.Access(l.Size, 8, false, bpf.KernelVersion{Major: 6, Minor: 1}); !errors.Is(err, ErrAccess) {
			t.Errorf("%v/%v: load past the end: %v", tc.typ, tc.at, err)
		}
		if _, err := l.Access(0, 8, false, bpf.KernelVersion{Major: 6, Minor: 1}); err != nil {
			t.Errorf("%v/%v: load of arg0: %v", tc.typ, tc.at, err)
		}
	}
	// Other attach types of the same program types have no trampoline.
	if _, ok := Lookup(progs.TypeLSM, 0); ok {
		t.Error("lsm without attach type has a layout")
	}
	if _, ok := Lookup(progs.TypeTracing, progs.AttachLSMMAC); ok {
		t.Error("tracing with the lsm attach type has a layout")
	}
}

func TestLookupFollowsDefaultArch(t *testing.T) {
	defer func(a Arch) { DefaultArch = a }(DefaultArch)
	for _, tc := range []struct {
		arch         Arch
		kprobe, perf uint32
	}{
		{ArchX86_64, 168, 184},
		{ArchARM64, 336, 288},
	} {
		DefaultArch = tc.arch
		k, _ := Lookup(progs.TypeKprobe, 0)
		p, _ := Lookup(progs.TypePerfEvent, 0)
		if k.Size != tc.kprobe || p.Size != tc.perf {
			t.Errorf("%v: kprobe size %d, perf_event size %d; want %d, %d", tc.arch, k.Size, p.Size, tc.kprobe, tc.perf)
		}
	}
	DefaultArch = Arch(99)
	if l, ok := Lookup(progs.TypeKprobe, 0); ok {
		t.Errorf("layout for an unknown architecture: %+v", l)
	}
}

type traceAccess struct {
	off, size uint32
	write     bool
	ok        bool
}

func TestTracingLayoutAccess(t *testing.T) {
	v := func(major, minor uint16) bpf.KernelVersion { return bpf.KernelVersion{Major: major, Minor: minor} }
	tests := []struct {
		name string
		typ  progs.Type
		at   bpf.KernelVersion
		do   []traceAccess
	}{
		{"kprobe reads every aligned size", progs.TypeKprobe, v(6, 1), []traceAccess{
			{0, 8, false, true}, {112, 8, false, true}, {160, 8, false, true},
			{112, 4, false, true}, {116, 4, false, true}, {113, 1, false, true}, {166, 2, false, true},
			{164, 4, false, true}, {167, 1, false, true},
			{113, 2, false, false}, {114, 4, false, false}, {4, 8, false, false},
			{168, 1, false, false}, {168, 8, false, false}, {164, 8, false, false},
		}},
		{"kprobe cannot write before 6.18", progs.TypeKprobe, v(6, 12), []traceAccess{
			{112, 8, true, false}, {128, 8, true, false}, {0, 1, true, false},
		}},
		{"kprobe writes its call registers on 6.18", progs.TypeKprobe, v(6, 18), []traceAccess{
			{0, 8, true, true}, {112, 8, true, true}, {80, 4, true, true}, {119, 1, true, true},
			{128, 8, true, true}, {152, 8, true, true}, {156, 4, true, true},
			{120, 8, true, false}, {136, 8, true, false}, {144, 8, true, false}, {160, 8, true, false},
			{112, 8, false, true}, {120, 8, false, true},
		}},
		{"kprobe writes every register from 6.19 to 7.2", progs.TypeKprobe, v(7, 1), []traceAccess{
			{112, 8, true, true}, {120, 8, true, true}, {136, 8, true, true}, {144, 8, true, true}, {160, 4, true, true},
			{168, 8, true, false},
		}},
		{"kprobe closes four registers on 7.3", progs.TypeKprobe, v(7, 3), []traceAccess{
			{112, 8, true, true}, {128, 8, true, true}, {152, 8, true, true},
			{120, 8, true, false}, {136, 8, true, false}, {144, 8, true, false}, {160, 8, true, false},
		}},
		{"tracepoint skips the common header", progs.TypeTracepoint, v(6, 1), []traceAccess{
			{0, 8, false, false}, {0, 1, false, false}, {4, 4, false, false}, {7, 1, false, false}, {6, 2, false, false},
			{8, 8, false, true}, {8, 1, false, true}, {9, 1, false, true}, {10, 2, false, true}, {12, 4, false, true},
			{9, 2, false, false}, {10, 4, false, false}, {12, 8, false, false}, {20, 8, false, false},
		}},
		{"tracepoint reaches up to 8192 bytes", progs.TypeTracepoint, v(4, 19), []traceAccess{
			{2048, 8, false, true}, {4096, 4, false, true}, {8184, 8, false, true}, {8188, 4, false, true}, {8191, 1, false, true},
			{8192, 1, false, false}, {8192, 8, false, false}, {8200, 4, false, false}, {1 << 20, 8, false, false},
		}},
		{"tracepoint cannot write", progs.TypeTracepoint, v(6, 1), []traceAccess{
			{8, 8, true, false}, {16, 4, true, false}, {0, 1, true, false}, {4096, 8, true, false},
		}},
		{"raw tracepoint reads its arguments", progs.TypeRawTracepoint, v(6, 1), []traceAccess{
			{0, 8, false, true}, {88, 8, false, true}, {0, 1, false, true}, {3, 1, false, true}, {4, 4, false, true},
			{94, 2, false, true}, {95, 1, false, true},
			{96, 1, false, false}, {96, 8, false, false}, {92, 8, false, false}, {1, 2, false, false}, {4, 8, false, false},
			{0, 8, true, false}, {8, 4, true, false},
		}},
		{"raw tracepoint writable has a buffer pointer first", progs.TypeRawTracepointWritable, v(6, 1), []traceAccess{
			{0, 8, false, true}, {8, 8, false, true}, {88, 8, false, true},
			{0, 1, false, false}, {0, 2, false, false}, {0, 4, false, false},
			{1, 1, false, true}, {2, 2, false, true}, {4, 4, false, true}, {8, 1, false, true},
			{96, 8, false, false}, {0, 8, true, false}, {8, 8, true, false},
		}},
		{"perf_event reads registers whole", progs.TypePerfEvent, v(6, 1), []traceAccess{
			{0, 8, false, true}, {112, 8, false, true}, {160, 8, false, true},
			{0, 4, false, false}, {112, 1, false, false}, {160, 2, false, false}, {4, 8, false, false},
		}},
		{"perf_event reads sample_period and addr in any size", progs.TypePerfEvent, v(6, 1), []traceAccess{
			{168, 8, false, true}, {176, 8, false, true},
			{168, 4, false, true}, {172, 4, false, true}, {176, 2, false, true}, {182, 2, false, true},
			{168, 1, false, true}, {183, 1, false, true},
			{169, 2, false, false}, {170, 4, false, false}, {172, 8, false, false},
			{184, 1, false, false}, {184, 8, false, false}, {180, 8, false, false},
		}},
		{"perf_event cannot write", progs.TypePerfEvent, v(6, 1), []traceAccess{
			{0, 8, true, false}, {168, 8, true, false}, {176, 4, true, false},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, ok := Lookup(tt.typ, 0)
			if !ok {
				t.Fatalf("no layout for %v", tt.typ)
			}
			for _, a := range tt.do {
				_, err := l.Access(a.off, a.size, a.write, tt.at)
				if (err == nil) != a.ok {
					t.Errorf("Access(off %d, size %d, write %v) = %v, want ok=%v", a.off, a.size, a.write, err, a.ok)
				}
				if err != nil && !errors.Is(err, ErrAccess) {
					t.Errorf("Access(off %d, size %d, write %v) error %v does not wrap ErrAccess", a.off, a.size, a.write, err)
				}
			}
		})
	}
}

func TestKprobeStoreOfImmediateNeedsNewKernel(t *testing.T) {
	l := RegsLayout(ArchX86_64)
	if _, err := l.AccessImm(112, 8, bpf.KernelVersion{Major: 6, Minor: 1}); !errors.Is(err, ErrAccess) {
		t.Errorf("6.1: %v", err)
	}
	if _, err := l.AccessImm(112, 8, bpf.KernelVersion{Major: 6, Minor: 18}); err != nil {
		t.Errorf("6.18: %v", err)
	}
	if _, err := l.AccessImm(120, 8, bpf.KernelVersion{Major: 7, Minor: 3}); !errors.Is(err, ErrAccess) {
		t.Errorf("7.3 orig_ax: %v", err)
	}
}

func TestFormatLayoutAgreesWithGenericTracepoint(t *testing.T) {
	f := readFormat(t, "testdata/tracefs/6.1/syscalls/sys_enter_openat/format")
	fl := f.Layout()
	gl, _ := Lookup(progs.TypeTracepoint, 0)
	for off := uint32(0); off < 8200; off++ {
		for _, size := range []uint32{1, 2, 4, 8} {
			for _, write := range []bool{false, true} {
				_, e1 := fl.Access(off, size, write, bpf.KernelVersion{})
				_, e2 := gl.Access(off, size, write, bpf.KernelVersion{})
				if (e1 == nil) != (e2 == nil) {
					t.Fatalf("off %d size %d write %v: format %v, generic %v", off, size, write, e1, e2)
				}
			}
		}
	}
	if fd, err := fl.Access(24, 8, false, bpf.KernelVersion{}); err != nil || fd.Name != "filename" {
		t.Errorf("filename: %+v, %v", fd, err)
	}
	if fd, err := fl.Access(24, 4, false, bpf.KernelVersion{}); err != nil || fd.Name != "filename" {
		t.Errorf("narrow load of filename: %+v, %v", fd, err)
	}
	if _, err := fl.Access(4, 4, false, bpf.KernelVersion{}); err == nil {
		t.Error("common_pid is in the header the verifier refuses")
	}
	// An 8-byte load across the 4-byte field and the padding behind it is fine.
	if _, err := fl.Access(8, 8, false, bpf.KernelVersion{}); err != nil {
		t.Errorf("load across __syscall_nr and the padding: %v", err)
	}
}
