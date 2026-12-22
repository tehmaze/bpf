package kernel_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/since"
	"github.com/tehmaze/bpf/kernel"
)

// testSet builds a small measured set: what a probe of an old, patched
// kernel might report.
func testSet() *kernel.Builder {
	b := kernel.NewBuilder("probe")
	b.SetISA(kernel.ISAJmp32, kernel.Present)
	b.SetISA(kernel.ISAMayGoto, kernel.Absent)
	b.SetProgramType(progs.TypeXDP, kernel.Present)
	b.SetProgramType(progs.TypeLSM, kernel.Absent)
	b.SetMapType(maps.TypeHash, kernel.Present)
	b.SetMapType(maps.TypeArena, kernel.Absent)
	b.SetMapFlag(0x1, kernel.Present)
	b.SetHelper(1, kernel.Present)
	b.SetHelper(181, kernel.Absent)
	b.SetProgramHelper(progs.TypeXDP, 1, kernel.Present)
	b.SetProgramHelper(progs.TypeXDP, 5, kernel.Absent)
	b.SetAttachType(progs.AttachCgroupInetIngress, kernel.Present)
	b.SetProgramAttachType(progs.TypeCgroupSKB, progs.AttachCgroupInetEgress, kernel.Absent)
	b.SetBTFKind(kernel.BTFInt, kernel.Present)
	b.SetLimit(kernel.LimitTailCalls, 33)
	b.SetSeccompAction(kernel.SeccompAllow, kernel.Present)
	b.SetSeccompFlag(0x1, kernel.Present)
	b.SetSeccompNotify(kernel.NotifyAddFD, kernel.Absent)
	b.SetSyscall("x86_64", "read", kernel.Present)
	b.SetSyscall("amd64", "clone3", kernel.Absent)
	return b
}

func TestNilSetIsLatest(t *testing.T) {
	var s *kernel.Set
	for name, got := range map[string]kernel.State{
		"isa":         s.ISA(kernel.ISAGotox),
		"prog":        s.ProgramType(progs.TypeNetfilter),
		"attach":      s.AttachType(progs.TypeXDP, progs.AttachXDP),
		"map":         s.MapType(maps.TypeRHash),
		"map flag":    s.MapFlag(0x40000),
		"helper":      s.Helper(9999),
		"prog helper": s.ProgramHelper(progs.TypeXDP, 9999),
		"btf":         s.BTFKind(kernel.BTFEnum64),
		"action":      s.SeccompAction(kernel.SeccompKillProcess),
		"flag":        s.SeccompFlag(0x20),
		"notify":      s.SeccompNotify(kernel.NotifyContinue),
		"syscall":     s.Syscall("x86_64", "clone3"),
		"bad arch":    s.Syscall("m68k", "read"),
	} {
		if got != kernel.Present {
			t.Errorf("nil %s: %v, want present", name, got)
		}
	}
	if v, st := s.Limit(kernel.LimitTailCalls); v != 33 || st != kernel.Present {
		t.Errorf("nil tail calls = %d, %v", v, st)
	}
	if v, st := s.Limit(kernel.LimitCallFrames); v != 16 || st != kernel.Present {
		t.Errorf("nil call frames = %d, %v", v, st)
	}
	if _, st := s.Limit(kernel.Limit(99)); st != kernel.Unknown {
		t.Errorf("nil limit 99: %v", st)
	}
	if v, ok := s.Mainline(); !ok || !v.IsZero() {
		t.Errorf("nil Mainline() = %v, %v", v, ok)
	}
	if s.Name() != "latest" || !s.Kernel().IsZero() || s.Release() != "" || s.Arch() != "" ||
		s.Aliases() != nil || s.Notes() != nil || s.Distro() != (kernel.Distro{}) ||
		s.Package() != (kernel.KernelPackage{}) || s.Userspace() != (kernel.Userspace{}) {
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
	if _, ok := s.ISASince(kernel.ISAMayGoto); !ok {
		t.Error("nil ISASince has no answer")
	}
	n := 0
	for _, st := range s.Syscalls("x86_64") {
		if st != kernel.Present {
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
	b.SetDistro(kernel.Distro{ID: "rhel", Version: "9.4"})
	b.SetPackage(kernel.KernelPackage{Name: "kernel-core", SHA256: "ab", URL: "https://example.com/k.rpm"})
	b.SetUserspace(kernel.Userspace{Systemd: "252", DefaultRuntime: "crun"})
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
	if _, ok := s.ISASince(kernel.ISAJmp32); ok {
		t.Error("ISASince answers for a measured set")
	}

	// Per-type helpers: recorded entries answer, the others fall back.
	for _, tt := range []struct {
		t    progs.Type
		id   int32
		want kernel.State
	}{
		{progs.TypeXDP, 1, kernel.Present},
		{progs.TypeXDP, 5, kernel.Absent},
		{progs.TypeXDP, 181, kernel.Absent},   // falls back to the global answer
		{progs.TypeXDP, 2, kernel.Unknown},    // and so does an unknown one
		{progs.TypeKprobe, 1, kernel.Present}, // no record for the type
		{progs.TypeLSM, 1, kernel.Absent},     // the type is absent
	} {
		if got := s.ProgramHelper(tt.t, tt.id); got != tt.want {
			t.Errorf("ProgramHelper(%v, %d) = %v, want %v", tt.t, tt.id, got, tt.want)
		}
	}
	// Attach types: the record of the program type wins, else the global one.
	if got := s.AttachType(progs.TypeCgroupSKB, progs.AttachCgroupInetEgress); got != kernel.Absent {
		t.Errorf("per-type attach = %v", got)
	}
	if got := s.AttachType(progs.TypeXDP, progs.AttachCgroupInetIngress); got != kernel.Present {
		t.Errorf("global attach = %v", got)
	}
	if got := s.AttachType(progs.TypeLSM, progs.AttachCgroupInetIngress); got != kernel.Absent {
		t.Errorf("attach of an absent program type = %v", got)
	}
	if got := s.Syscall("x86_64", "clone3"); got != kernel.Absent {
		t.Errorf("clone3 = %v", got)
	}
	if got := s.Syscall("x86_64", "openat"); got != kernel.Unknown {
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
	if v, st := s.Limit(kernel.LimitTailCalls); v != 33 || st != kernel.Present {
		t.Errorf("limit = %d, %v", v, st)
	}
	if v, st := s.Limit(kernel.LimitStack); v != 0 || st != kernel.Unknown {
		t.Errorf("unset limit = %d, %v", v, st)
	}
	if got := s.Syscall("m68k", "read"); got != kernel.Unknown {
		t.Errorf("unknown arch = %v", got)
	}

	// Setting Unknown forgets; the Builder is not shared with its sets.
	b.SetISA(kernel.ISAJmp32, kernel.Unknown)
	b.SetLimit(kernel.LimitTailCalls, 0)
	if s.ISA(kernel.ISAJmp32) != kernel.Present {
		t.Error("a built set changed with its Builder")
	}
	s2 := b.Set()
	if s2.ISA(kernel.ISAJmp32) != kernel.Unknown {
		t.Error("Unknown did not forget")
	}
	if _, st := s2.Limit(kernel.LimitTailCalls); st != kernel.Unknown {
		t.Error("zero did not forget the limit")
	}
	b.SetName("renamed")
	if b.Set().Name() != "renamed" || s2.Name() != "probe" {
		t.Error("SetName")
	}
}

func TestIntersect(t *testing.T) {
	a := kernel.NewBuilder("a")
	b := kernel.NewBuilder("b")
	for _, tt := range []struct {
		a, b, want kernel.State
	}{
		{kernel.Present, kernel.Present, kernel.Present},
		{kernel.Present, kernel.Absent, kernel.Absent},
		{kernel.Absent, kernel.Unknown, kernel.Absent},
		{kernel.Present, kernel.Unknown, kernel.Unknown},
		{kernel.Unknown, kernel.Unknown, kernel.Unknown},
	} {
		a.SetHelper(7, tt.a)
		b.SetHelper(7, tt.b)
		sa, sb := a.Set(), b.Set()
		for _, got := range []kernel.State{
			kernel.Intersect(sa, sb).Helper(7),
			kernel.Intersect(sb, sa).Helper(7),
		} {
			if got != tt.want {
				t.Errorf("Intersect(%v, %v) = %v, want %v", tt.a, tt.b, got, tt.want)
			}
		}
	}

	if kernel.Intersect() != nil || kernel.Intersect(nil, nil) != nil {
		t.Error("an empty intersection is not nil")
	}
	s := testSet().Set()
	if kernel.Intersect(nil, s) != s || kernel.Intersect(s) != s {
		t.Error("nil or a single set changes the result")
	}

	// The older kernel wins for the limits and for what it lacks.
	v54 := kernel.Mainline(bpf.KernelVersion{Major: 5, Minor: 4})
	v61 := kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 1})
	x := kernel.Intersect(v61, v54, nil)
	// The helpers per program type come from each series' profile, and a
	// newer series can take a helper from a type (seg6local and
	// skb_pull_data), so they are left out here.
	if d := withoutProgramHelpers(x.Diff(v54)); len(d) != 0 {
		t.Errorf("intersection of 6.1 and 5.4 differs from 5.4: %v", d)
	}
	if v, _ := x.Limit(kernel.LimitTailCalls); v != 32 {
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
	y := kernel.Intersect(p, v61)
	if _, st := y.Limit(kernel.LimitStack); st != kernel.Unknown {
		t.Errorf("stack = %v", st)
	}
	if got := y.ProgramHelper(progs.TypeXDP, 5); got != kernel.Absent {
		t.Errorf("xdp helper 5 = %v", got)
	}
	if got := y.ProgramHelper(progs.TypeXDP, 2); got != kernel.Unknown {
		t.Errorf("xdp helper 2 = %v", got)
	}
	if got := y.AttachType(progs.TypeCgroupSKB, progs.AttachCgroupInetEgress); got != kernel.Absent {
		t.Errorf("cgroup_skb egress = %v", got)
	}
	if got := y.Helper(1); got != kernel.Present {
		t.Errorf("helper 1 = %v", got)
	}
}

func TestDiff(t *testing.T) {
	v54 := kernel.Mainline(bpf.KernelVersion{Major: 5, Minor: 4})
	v55 := kernel.Mainline(bpf.KernelVersion{Major: 5, Minor: 5})
	d := v54.Diff(v55)
	if len(d) == 0 {
		t.Fatal("5.4 and 5.5 do not differ")
	}
	got := map[string]kernel.Difference{}
	for _, x := range d {
		got[x.Key] = x
	}
	if x, ok := got["prog:tracing"]; !ok || x.A != kernel.Absent || x.B != kernel.Present {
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
	d = kernel.Mainline(bpf.KernelVersion{Major: 5, Minor: 16}).Diff(kernel.Mainline(bpf.KernelVersion{Major: 5, Minor: 17}))
	found := false
	for _, x := range d {
		if x.Key == "limit:tail_calls" {
			found = true
			if x.AValue != 32 || x.BValue != 33 || x.A != kernel.Present || x.B != kernel.Present {
				t.Errorf("tail calls: %+v", x)
			}
		}
	}
	if !found {
		t.Error("tail calls do not differ between 5.16 and 5.17")
	}

	// The nil set is present everywhere, with the limits of the latest.
	for _, x := range kernel.Mainline(bpf.KernelVersion{Major: 4, Minor: 19}).Diff(nil) {
		if x.B != kernel.Present && x.Key[:6] != "limit:" {
			t.Errorf("nil answers %v for %s", x.B, x.Key)
		}
	}
	// The newest release of the tables differs from the latest kernel in
	// the calls that no release implements and the helpers its profile
	// denies a program type, and in nothing else.
	for _, x := range withoutProgramHelpers(kernel.Mainline(since.Newest).Diff(nil)) {
		if !strings.HasPrefix(x.Key, "syscall:") || x.A != kernel.Absent {
			t.Errorf("%v differs from the latest kernel: %+v", since.Newest, x)
		}
	}

	// A fallback equals a record: the same answers do not differ.
	a := kernel.NewBuilder("a")
	a.SetHelper(1, kernel.Present)
	b := kernel.NewBuilder("b")
	b.SetHelper(1, kernel.Present)
	b.SetProgramHelper(progs.TypeXDP, 1, kernel.Present)
	if d := a.Set().Diff(b.Set()); len(d) != 0 {
		t.Errorf("record and fallback differ: %v", d)
	}
	// Keys name the features.
	c := testSet()
	c.SetProgramHelper(progs.TypeXDP, 5, kernel.Present)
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
		{kernel.Unknown.String(), "unknown"},
		{kernel.Absent.String(), "absent"},
		{kernel.Present.String(), "present"},
		{kernel.State(9).String(), "State(9)"},
		{kernel.ISAJmp32.String(), "jmp32"},
		{kernel.ISA(99).String(), "ISA(99)"},
		{kernel.BTFDatasec.String(), "datasec"},
		{kernel.BTFKind(99).String(), "BTFKind(99)"},
		{kernel.LimitLogSize.String(), "log_size"},
		{kernel.Limit(99).String(), "Limit(99)"},
		{kernel.SeccompKillProcess.String(), "kill_process"},
		{kernel.SeccompAction(0x1234).String(), "SeccompAction(0x1234)"},
		{kernel.NotifyAddFD.String(), "addfd"},
		{kernel.SeccompNotify(9).String(), "SeccompNotify(9)"},
	} {
		if tt.got != tt.want {
			t.Errorf("got %q, want %q", tt.got, tt.want)
		}
	}
}

// TestDiffKeys checks the names that differences use, for IDs the tables
// know and for the ones they do not.
func TestDiffKeys(t *testing.T) {
	a := kernel.NewBuilder("a").Set()
	b := kernel.NewBuilder("b")
	b.SetISA(kernel.ISAGotox, kernel.Present)
	b.SetProgramType(progs.Type(99), kernel.Present)
	b.SetProgramType(progs.TypeXDP, kernel.Present)
	b.SetMapType(maps.TypeArena, kernel.Present)
	b.SetMapType(maps.Type(99), kernel.Present)
	b.SetMapFlag(0x1000, kernel.Present)
	b.SetMapFlag(0x400000, kernel.Present)
	b.SetAttachType(progs.AttachXDP, kernel.Present)
	b.SetAttachType(progs.AttachType(99), kernel.Present)
	b.SetProgramAttachType(progs.TypeXDP, progs.AttachXDP, kernel.Present)
	b.SetHelper(1, kernel.Present)
	b.SetHelper(9999, kernel.Present)
	b.SetProgramHelper(progs.TypeXDP, 1, kernel.Present)
	b.SetBTFKind(kernel.BTFFunc, kernel.Present)
	b.SetSeccompAction(kernel.SeccompLog, kernel.Present)
	b.SetSeccompFlag(0x20, kernel.Present)
	b.SetSeccompFlag(0x4000, kernel.Present)
	b.SetSeccompNotify(kernel.NotifyContinue, kernel.Present)
	b.SetSyscall("arm64", "read", kernel.Present)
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
	for range kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 1}).Syscalls("x86_64") {
		if n++; n == 3 {
			break
		}
	}
	for range (*kernel.Set)(nil).Syscalls("x86_64") {
		if n++; n == 6 {
			break
		}
	}
	if n != 6 {
		t.Errorf("n = %d", n)
	}
	if _, st := kernel.NewBuilder("x").Set().Limit(kernel.Limit(99)); st != kernel.Unknown {
		t.Errorf("limit 99 = %v", st)
	}
}

func TestFeatureMainline(t *testing.T) {
	f := kernel.FeatureUprobeRegsWrite
	if got := kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 17}).Feature(f); got != kernel.Absent {
		t.Errorf("6.17: %v, want absent", got)
	}
	m := kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 18})
	if got := m.Feature(f); got != kernel.Present {
		t.Errorf("6.18: %v, want present", got)
	}
	if v, ok := m.FeatureSince(f); !ok || v != (bpf.KernelVersion{Major: 6, Minor: 18}) {
		t.Errorf("FeatureSince = %v, %v", v, ok)
	}
	if got := f.String(); got != "uprobe_regs_write" {
		t.Errorf("name = %q", got)
	}

	b := kernel.NewBuilder("measured")
	b.SetKernel(bpf.KernelVersion{Major: 6, Minor: 18})
	s := b.Set()
	if got := s.Feature(f); got != kernel.Unknown {
		t.Errorf("measured: %v, want unknown", got)
	}
	if _, ok := s.FeatureSince(f); ok {
		t.Error("FeatureSince on a measured set reports true")
	}
	if got := (*kernel.Set)(nil).Feature(f); got != kernel.Present {
		t.Errorf("nil set: %v, want present", got)
	}
}

func TestFeatureDiff(t *testing.T) {
	a := kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 17})
	b := kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 18})
	for _, d := range a.Diff(b) {
		if d.Key == "feature:uprobe_regs_write" {
			if d.A != kernel.Absent || d.B != kernel.Present {
				t.Errorf("difference = %+v", d)
			}
			return
		}
	}
	t.Error("no feature:uprobe_regs_write difference between 6.17 and 6.18")
}

// TestFeatureTracepointFields: the feature is present where a policy written
// for mainline reads the right field, so the nil set and an intersection
// answer on the safe side.
func TestFeatureTracepointFields(t *testing.T) {
	f := kernel.FeatureMainlineTracepointFields
	mainline := kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 12})
	if got := mainline.Feature(f); got != kernel.Present {
		t.Errorf("mainline: %v, want present", got)
	}
	if got := (*kernel.Set)(nil).Feature(f); got != kernel.Present {
		t.Errorf("nil set: %v, want present", got)
	}
	b := kernel.NewBuilder("shifted")
	b.SetFeature(f, kernel.Absent)
	if got := kernel.Intersect(mainline, b.Set()).Feature(f); got != kernel.Absent {
		t.Errorf("mainline and a kernel with another field: %v, want absent", got)
	}
}

// TestFeatureWithoutRelease: whether the BPF LSM is active depends on the
// configuration, so no mainline release decides it.
func TestFeatureWithoutRelease(t *testing.T) {
	m := kernel.Mainline(bpf.KernelVersion{Major: 7, Minor: 3})
	if got := m.Feature(kernel.FeatureBPFLSM); got != kernel.Unknown {
		t.Errorf("mainline: %v, want unknown", got)
	}
	if v, ok := m.FeatureSince(kernel.FeatureBPFLSM); ok {
		t.Errorf("FeatureSince = %v, want none", v)
	}
}
