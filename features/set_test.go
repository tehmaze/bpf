package features_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/features"
)

// testSet builds a small measured set: what a probe of an old, patched
// kernel might report.
func testSet() *features.Builder {
	b := features.NewBuilder("probe")
	b.SetISA(features.ISAJmp32, features.Present)
	b.SetISA(features.ISAMayGoto, features.Absent)
	b.SetProgramType(progs.TypeXDP, features.Present)
	b.SetProgramType(progs.TypeLSM, features.Absent)
	b.SetMapType(maps.TypeHash, features.Present)
	b.SetMapType(maps.TypeArena, features.Absent)
	b.SetMapFlag(0x1, features.Present)
	b.SetHelper(1, features.Present)
	b.SetHelper(181, features.Absent)
	b.SetProgramHelper(progs.TypeXDP, 1, features.Present)
	b.SetProgramHelper(progs.TypeXDP, 5, features.Absent)
	b.SetAttachType(progs.AttachCgroupInetIngress, features.Present)
	b.SetProgramAttachType(progs.TypeCgroupSKB, progs.AttachCgroupInetEgress, features.Absent)
	b.SetBTFKind(features.BTFInt, features.Present)
	b.SetLimit(features.LimitTailCalls, 33)
	b.SetSeccompAction(features.SeccompAllow, features.Present)
	b.SetSeccompFlag(0x1, features.Present)
	b.SetSeccompNotify(features.NotifyAddFD, features.Absent)
	b.SetSyscall("x86_64", "read", features.Present)
	b.SetSyscall("amd64", "clone3", features.Absent)
	return b
}

func TestNilSetIsLatest(t *testing.T) {
	var s *features.Set
	for name, got := range map[string]features.State{
		"isa":         s.ISA(features.ISAGotox),
		"prog":        s.ProgramType(progs.TypeNetfilter),
		"attach":      s.AttachType(progs.TypeXDP, progs.AttachXDP),
		"map":         s.MapType(maps.TypeRHash),
		"map flag":    s.MapFlag(0x40000),
		"helper":      s.Helper(9999),
		"prog helper": s.ProgramHelper(progs.TypeXDP, 9999),
		"btf":         s.BTFKind(features.BTFEnum64),
		"action":      s.SeccompAction(features.SeccompKillProcess),
		"flag":        s.SeccompFlag(0x20),
		"notify":      s.SeccompNotify(features.NotifyContinue),
		"syscall":     s.Syscall("x86_64", "clone3"),
		"bad arch":    s.Syscall("m68k", "read"),
	} {
		if got != features.Present {
			t.Errorf("nil %s: %v, want present", name, got)
		}
	}
	if v, st := s.Limit(features.LimitTailCalls); v != 33 || st != features.Present {
		t.Errorf("nil tail calls = %d, %v", v, st)
	}
	if v, st := s.Limit(features.LimitCallFrames); v != 16 || st != features.Present {
		t.Errorf("nil call frames = %d, %v", v, st)
	}
	if _, st := s.Limit(features.Limit(99)); st != features.Unknown {
		t.Errorf("nil limit 99: %v", st)
	}
	if v, ok := s.Mainline(); !ok || !v.IsZero() {
		t.Errorf("nil Mainline() = %v, %v", v, ok)
	}
	if s.Name() != "latest" || !s.Kernel().IsZero() || s.Release() != "" || s.Arch() != "" ||
		s.Aliases() != nil || s.Notes() != nil || s.Distro() != (features.Distro{}) ||
		s.Package() != (features.KernelPackage{}) || s.Userspace() != (features.Userspace{}) {
		t.Error("nil set has metadata")
	}
	if _, ok := s.Config("BPF_JIT"); ok {
		t.Error("nil set has config")
	}
	if _, ok := s.Sysctl("x"); ok {
		t.Error("nil set has sysctl")
	}
	if _, ok := s.HelperSince(1); !ok {
		t.Error("nil HelperSince(1) has no answer")
	}
	if _, ok := s.ISASince(features.ISAMayGoto); !ok {
		t.Error("nil ISASince has no answer")
	}
	n := 0
	for _, st := range s.Syscalls("x86_64") {
		if st != features.Present {
			t.Fatal("nil syscall not present")
		}
		n++
	}
	if n < 300 {
		t.Errorf("nil set lists %d x86_64 calls", n)
	}
	for range s.Syscalls("m68k") {
		t.Fatal("calls of an unknown architecture")
	}
	if d := s.Diff(nil); len(d) != 0 {
		t.Errorf("nil differs from nil: %v", d)
	}
}

func TestBuilderAndAccessors(t *testing.T) {
	b := testSet()
	b.SetAliases("p")
	b.SetKernel(bpf.KernelVersion{Major: 5, Minor: 14})
	b.SetRelease("5.14.0-1.el9")
	b.SetArch("amd64")
	b.SetConfig("BPF_JIT", "y")
	b.SetSysctl("kernel.unprivileged_bpf_disabled", "2")
	b.SetDistro(features.Distro{ID: "rhel", Version: "9.4"})
	b.SetPackage(features.KernelPackage{Name: "kernel-core", SHA256: "ab", URL: "https://example.com/k.rpm"})
	b.SetUserspace(features.Userspace{Systemd: "252", DefaultRuntime: "crun"})
	b.Note("prog:lirc_mode2", "EINVAL")
	s := b.Set()

	if s.Name() != "probe" || s.Release() != "5.14.0-1.el9" || s.Arch() != "x86_64" || s.Kernel().Minor != 14 {
		t.Errorf("metadata: %q %q %q %v", s.Name(), s.Release(), s.Arch(), s.Kernel())
	}
	if _, ok := s.Mainline(); ok {
		t.Error("a built set is a mainline set")
	}
	if !slices.Equal(s.Aliases(), []string{"p"}) || s.Distro().ID != "rhel" || s.Package().Name != "kernel-core" || s.Userspace().Systemd != "252" {
		t.Error("profile facts")
	}
	if v, ok := s.Config("BPF_JIT"); !ok || v != "y" {
		t.Errorf("config = %q, %v", v, ok)
	}
	if v, ok := s.Sysctl("kernel.unprivileged_bpf_disabled"); !ok || v != "2" {
		t.Errorf("sysctl = %q, %v", v, ok)
	}
	if s.Notes()["prog:lirc_mode2"] != "EINVAL" {
		t.Error("note lost")
	}
	if _, ok := s.HelperSince(1); ok {
		t.Error("HelperSince answers for a measured set")
	}
	if _, ok := s.ISASince(features.ISAJmp32); ok {
		t.Error("ISASince answers for a measured set")
	}

	// Per-type helpers: recorded entries answer, the others fall back.
	for _, tt := range []struct {
		t    progs.Type
		id   int32
		want features.State
	}{
		{progs.TypeXDP, 1, features.Present},
		{progs.TypeXDP, 5, features.Absent},
		{progs.TypeXDP, 181, features.Absent},   // falls back to the global answer
		{progs.TypeXDP, 2, features.Unknown},    // and so does an unknown one
		{progs.TypeKprobe, 1, features.Present}, // no record for the type
		{progs.TypeLSM, 1, features.Absent},     // the type is absent
	} {
		if got := s.ProgramHelper(tt.t, tt.id); got != tt.want {
			t.Errorf("ProgramHelper(%v, %d) = %v, want %v", tt.t, tt.id, got, tt.want)
		}
	}
	// Attach types: the record of the program type wins, else the global one.
	if got := s.AttachType(progs.TypeCgroupSKB, progs.AttachCgroupInetEgress); got != features.Absent {
		t.Errorf("per-type attach = %v", got)
	}
	if got := s.AttachType(progs.TypeXDP, progs.AttachCgroupInetIngress); got != features.Present {
		t.Errorf("global attach = %v", got)
	}
	if got := s.AttachType(progs.TypeLSM, progs.AttachCgroupInetIngress); got != features.Absent {
		t.Errorf("attach of an absent program type = %v", got)
	}
	if got := s.Syscall("x86_64", "clone3"); got != features.Absent {
		t.Errorf("clone3 = %v", got)
	}
	if got := s.Syscall("x86_64", "openat"); got != features.Unknown {
		t.Errorf("openat = %v", got)
	}
	var seen []string
	for name, st := range s.Syscalls("amd64") {
		seen = append(seen, name+"="+st.String())
	}
	if !slices.Equal(seen, []string{"clone3=absent", "read=present"}) {
		t.Errorf("Syscalls = %v", seen)
	}
	for range s.Syscalls("m68k") {
		t.Fatal("calls of an unknown architecture")
	}
	if v, st := s.Limit(features.LimitTailCalls); v != 33 || st != features.Present {
		t.Errorf("limit = %d, %v", v, st)
	}
	if v, st := s.Limit(features.LimitStack); v != 0 || st != features.Unknown {
		t.Errorf("unset limit = %d, %v", v, st)
	}
	if got := s.Syscall("m68k", "read"); got != features.Unknown {
		t.Errorf("unknown arch = %v", got)
	}

	// Setting Unknown forgets; the Builder is not shared with its sets.
	b.SetISA(features.ISAJmp32, features.Unknown)
	b.SetLimit(features.LimitTailCalls, 0)
	if s.ISA(features.ISAJmp32) != features.Present {
		t.Error("a built set changed with its Builder")
	}
	s2 := b.Set()
	if s2.ISA(features.ISAJmp32) != features.Unknown {
		t.Error("Unknown did not forget")
	}
	if _, st := s2.Limit(features.LimitTailCalls); st != features.Unknown {
		t.Error("zero did not forget the limit")
	}
	b.SetName("renamed")
	if b.Set().Name() != "renamed" || s2.Name() != "probe" {
		t.Error("SetName")
	}
}

func TestIntersect(t *testing.T) {
	a := features.NewBuilder("a")
	b := features.NewBuilder("b")
	for _, tt := range []struct {
		a, b, want features.State
	}{
		{features.Present, features.Present, features.Present},
		{features.Present, features.Absent, features.Absent},
		{features.Absent, features.Unknown, features.Absent},
		{features.Present, features.Unknown, features.Unknown},
		{features.Unknown, features.Unknown, features.Unknown},
	} {
		a.SetHelper(7, tt.a)
		b.SetHelper(7, tt.b)
		sa, sb := a.Set(), b.Set()
		for _, got := range []features.State{
			features.Intersect(sa, sb).Helper(7),
			features.Intersect(sb, sa).Helper(7),
		} {
			if got != tt.want {
				t.Errorf("Intersect(%v, %v) = %v, want %v", tt.a, tt.b, got, tt.want)
			}
		}
	}

	if features.Intersect() != nil || features.Intersect(nil, nil) != nil {
		t.Error("an empty intersection is not nil")
	}
	s := testSet().Set()
	if features.Intersect(nil, s) != s || features.Intersect(s) != s {
		t.Error("nil or a single set changes the result")
	}

	// The older kernel wins for the limits and for what it lacks.
	v54 := features.Mainline(bpf.KernelVersion{Major: 5, Minor: 4})
	v61 := features.Mainline(bpf.KernelVersion{Major: 6, Minor: 1})
	x := features.Intersect(v61, v54, nil)
	if d := x.Diff(v54); len(d) != 0 {
		t.Errorf("intersection of 6.1 and 5.4 differs from 5.4: %v", d)
	}
	if v, _ := x.Limit(features.LimitTailCalls); v != 32 {
		t.Errorf("tail calls = %d, want 32", v)
	}
	if _, ok := x.Mainline(); ok {
		t.Error("an intersection is a mainline set")
	}
	if x.Name() != "mainline-6.1&mainline-5.4" {
		t.Errorf("name %q", x.Name())
	}

	// A limit one set does not know stays unknown; the fallbacks of the
	// per-type data combine like the answers.
	p := testSet().Set()
	y := features.Intersect(p, v61)
	if _, st := y.Limit(features.LimitStack); st != features.Unknown {
		t.Errorf("stack = %v", st)
	}
	if got := y.ProgramHelper(progs.TypeXDP, 5); got != features.Absent {
		t.Errorf("xdp helper 5 = %v", got)
	}
	if got := y.ProgramHelper(progs.TypeXDP, 2); got != features.Unknown {
		t.Errorf("xdp helper 2 = %v", got)
	}
	if got := y.AttachType(progs.TypeCgroupSKB, progs.AttachCgroupInetEgress); got != features.Absent {
		t.Errorf("cgroup_skb egress = %v", got)
	}
	if got := y.Helper(1); got != features.Present {
		t.Errorf("helper 1 = %v", got)
	}
}

func TestDiff(t *testing.T) {
	v54 := features.Mainline(bpf.KernelVersion{Major: 5, Minor: 4})
	v55 := features.Mainline(bpf.KernelVersion{Major: 5, Minor: 5})
	d := v54.Diff(v55)
	if len(d) == 0 {
		t.Fatal("5.4 and 5.5 do not differ")
	}
	got := map[string]features.Difference{}
	for _, x := range d {
		got[x.Key] = x
	}
	if x, ok := got["prog:tracing"]; !ok || x.A != features.Absent || x.B != features.Present {
		t.Errorf("prog:tracing = %+v, %v", x, ok)
	}
	if x, ok := got["limit:tail_calls"]; ok {
		t.Errorf("tail calls differ between 5.4 and 5.5: %+v", x)
	}
	// Differences are sorted, and symmetric.
	rev := v55.Diff(v54)
	if len(rev) != len(d) {
		t.Fatalf("%d and %d differences", len(d), len(rev))
	}
	for i := range d {
		if d[i].Key != rev[i].Key || d[i].A != rev[i].B || d[i].B != rev[i].A {
			t.Errorf("difference %d: %+v and %+v", i, d[i], rev[i])
		}
	}

	// Limits carry their values.
	d = features.Mainline(bpf.KernelVersion{Major: 5, Minor: 16}).Diff(features.Mainline(bpf.KernelVersion{Major: 5, Minor: 17}))
	found := false
	for _, x := range d {
		if x.Key == "limit:tail_calls" {
			found = true
			if x.AValue != 32 || x.BValue != 33 || x.A != features.Present || x.B != features.Present {
				t.Errorf("tail calls: %+v", x)
			}
		}
	}
	if !found {
		t.Error("tail calls do not differ between 5.16 and 5.17")
	}

	// The nil set is present everywhere, with the limits of the latest.
	for _, x := range features.Mainline(bpf.KernelVersion{Major: 4, Minor: 19}).Diff(nil) {
		if x.B != features.Present && x.Key[:6] != "limit:" {
			t.Errorf("nil answers %v for %s", x.B, x.Key)
		}
	}
	// 7.3 differs from the latest kernel in the calls that no release
	// implements, and in nothing else.
	for _, x := range features.Mainline(bpf.KernelVersion{Major: 7, Minor: 3}).Diff(nil) {
		if !strings.HasPrefix(x.Key, "syscall:") || x.A != features.Absent {
			t.Errorf("7.3 differs from the latest kernel: %+v", x)
		}
	}

	// A fallback equals a record: the same answers do not differ.
	a := features.NewBuilder("a")
	a.SetHelper(1, features.Present)
	b := features.NewBuilder("b")
	b.SetHelper(1, features.Present)
	b.SetProgramHelper(progs.TypeXDP, 1, features.Present)
	if d := a.Set().Diff(b.Set()); len(d) != 0 {
		t.Errorf("record and fallback differ: %v", d)
	}
	// Keys name the features.
	c := testSet()
	c.SetProgramHelper(progs.TypeXDP, 5, features.Present)
	keys := map[string]bool{}
	for _, x := range testSet().Set().Diff(c.Set()) {
		keys[x.Key] = true
	}
	if !keys["helper:xdp:ktime_get_ns"] {
		t.Errorf("keys = %v", keys)
	}
}

func TestStrings(t *testing.T) {
	for _, tt := range []struct{ got, want string }{
		{features.Unknown.String(), "unknown"},
		{features.Absent.String(), "absent"},
		{features.Present.String(), "present"},
		{features.State(9).String(), "State(9)"},
		{features.ISAJmp32.String(), "jmp32"},
		{features.ISA(99).String(), "ISA(99)"},
		{features.BTFDatasec.String(), "datasec"},
		{features.BTFKind(99).String(), "BTFKind(99)"},
		{features.LimitLogSize.String(), "log_size"},
		{features.Limit(99).String(), "Limit(99)"},
		{features.SeccompKillProcess.String(), "kill_process"},
		{features.SeccompAction(0x1234).String(), "SeccompAction(0x1234)"},
		{features.NotifyAddFD.String(), "addfd"},
		{features.SeccompNotify(9).String(), "SeccompNotify(9)"},
	} {
		if tt.got != tt.want {
			t.Errorf("got %q, want %q", tt.got, tt.want)
		}
	}
}

// TestDiffKeys checks the names that differences use, for IDs the tables
// know and for the ones they do not.
func TestDiffKeys(t *testing.T) {
	a := features.NewBuilder("a").Set()
	b := features.NewBuilder("b")
	b.SetISA(features.ISAGotox, features.Present)
	b.SetProgramType(progs.Type(99), features.Present)
	b.SetProgramType(progs.TypeXDP, features.Present)
	b.SetMapType(maps.TypeArena, features.Present)
	b.SetMapType(maps.Type(99), features.Present)
	b.SetMapFlag(0x1000, features.Present)
	b.SetMapFlag(0x400000, features.Present)
	b.SetAttachType(progs.AttachXDP, features.Present)
	b.SetAttachType(progs.AttachType(99), features.Present)
	b.SetProgramAttachType(progs.TypeXDP, progs.AttachXDP, features.Present)
	b.SetHelper(1, features.Present)
	b.SetHelper(9999, features.Present)
	b.SetProgramHelper(progs.TypeXDP, 1, features.Present)
	b.SetBTFKind(features.BTFFunc, features.Present)
	b.SetSeccompAction(features.SeccompLog, features.Present)
	b.SetSeccompFlag(0x20, features.Present)
	b.SetSeccompFlag(0x4000, features.Present)
	b.SetSeccompNotify(features.NotifyContinue, features.Present)
	b.SetSyscall("arm64", "read", features.Present)
	var keys []string
	for _, d := range a.Diff(b.Set()) {
		keys = append(keys, d.Key)
	}
	want := []string{
		"isa:gotox", "prog:xdp", "prog:99", "map:arena", "map:99", "mapFlag:inner_map", "mapFlag:0x400000",
		"attach:xdp", "attach:99", "attach:xdp:xdp", "helper:map_lookup_elem", "helper:9999",
		"helper:xdp:map_lookup_elem", "btf:func", "seccompAction:log", "seccompFlag:wait_killable_recv",
		"seccompFlag:0x4000", "seccompNotify:continue", "syscall:aarch64:read",
	}
	if !slices.Equal(keys, want) {
		t.Errorf("keys:\n got %v\nwant %v", keys, want)
	}
}

func TestSyscallsStopEarly(t *testing.T) {
	n := 0
	for range features.Mainline(bpf.KernelVersion{Major: 6, Minor: 1}).Syscalls("x86_64") {
		if n++; n == 3 {
			break
		}
	}
	for range (*features.Set)(nil).Syscalls("x86_64") {
		if n++; n == 6 {
			break
		}
	}
	if n != 6 {
		t.Errorf("n = %d", n)
	}
	if _, st := features.NewBuilder("x").Set().Limit(features.Limit(99)); st != features.Unknown {
		t.Errorf("limit 99 = %v", st)
	}
}
