package kernel_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/kernel"
)

var update = flag.Bool("update", false, "rewrite the golden files of testdata")

// golden compares data with testdata/name, or rewrites it with -update.
func golden(t *testing.T, name string, data []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, want) {
		t.Errorf("%s differs from the golden file: run go test ./features -update and review the diff", name)
	}
}

// profileSet builds the hand-made test profile: a distribution kernel with
// every kind of fact, measured, with per-type data and notes.
func profileSet() *kernel.Set {
	b := kernel.NewBuilder("rhel-test")
	b.SetAliases("rhel-9-test")
	b.SetKernel(bpf.KernelVersion{Major: 5, Minor: 14})
	b.SetRelease("5.14.0-427.42.1.el9_4.x86_64")
	b.SetArch("x86_64")
	b.SetDistro(kernel.Distro{ID: "rhel", Version: "9.4", Build: "almalinux"})
	b.SetPackage(kernel.KernelPackage{
		Name:   "kernel-core-5.14.0-427.42.1.el9_4.x86_64.rpm",
		SHA256: "0000000000000000000000000000000000000000000000000000000000000000",
		URL:    "https://example.invalid/kernel-core.rpm",
	})
	b.SetUserspace(kernel.Userspace{Systemd: "252-32.el9_4", Libseccomp: "2.5.2-2.el9", Crun: "1.14.3-1.el9", DefaultRuntime: "crun"})
	b.SetConfig("BPF_JIT", "y")
	b.SetConfig("BPF_LIRC_MODE2", "")
	b.SetSysctl("kernel.unprivileged_bpf_disabled", "2")

	for f := kernel.ISAJmp32; f <= kernel.ISAAtomicCmpxchg; f++ {
		b.SetISA(f, kernel.Present)
	}
	b.SetISA(kernel.ISAMayGoto, kernel.Absent)
	b.SetISA(kernel.ISABoundedLoops, kernel.Present)
	for t := progs.TypeSocketFilter; t <= progs.TypeCgroupSockopt; t++ {
		b.SetProgramType(t, kernel.Present)
	}
	b.SetProgramType(progs.TypeLircMode2, kernel.Absent)
	b.SetProgramType(progs.TypeLSM, kernel.Absent)
	b.Note("prog:lirc_mode2", "EINVAL; the control program loaded")
	for t := maps.TypeHash; t <= maps.TypeRingBuf; t++ {
		b.SetMapType(t, kernel.Present)
	}
	b.SetMapType(maps.TypeArena, kernel.Absent)
	for a := progs.AttachCgroupInetIngress; a <= progs.AttachCgroupInet4Bind+5; a++ {
		b.SetAttachType(a, kernel.Present)
	}
	b.SetProgramAttachType(progs.TypeCgroupSockAddr, progs.AttachCgroupInet4Bind, kernel.Present)
	b.SetProgramAttachType(progs.TypeCgroupSockAddr, progs.AttachCgroupInet6Bind, kernel.Present)
	b.SetProgramAttachType(progs.TypeCgroupSockAddr, progs.AttachCgroupInetIngress, kernel.Absent)
	b.SetMapFlag(0x1, kernel.Present)
	b.SetMapFlag(0x1000, kernel.Present)
	b.SetMapFlag(0x40000, kernel.Absent)
	b.SetMapFlag(0x80000, kernel.Absent) // no name in the tables: hex
	for id := int32(1); id <= 100; id++ {
		b.SetHelper(id, kernel.Present)
	}
	for id := int32(101); id <= 110; id++ {
		b.SetHelper(id, kernel.Absent)
	}
	for _, id := range []int32{1, 2, 3, 5, 6, 7} {
		b.SetProgramHelper(progs.TypeXDP, id, kernel.Present)
	}
	b.SetProgramHelper(progs.TypeXDP, 4, kernel.Absent)
	b.SetProgramHelper(progs.Type(99), 4, kernel.Absent) // a type the tables lack
	for k := kernel.BTFInt; k <= kernel.BTFDatasec; k++ {
		b.SetBTFKind(k, kernel.Present)
	}
	b.SetBTFKind(kernel.BTFEnum64, kernel.Absent)
	b.SetLimit(kernel.LimitMaxInsns, 1000000)
	b.SetLimit(kernel.LimitTailCalls, 33)
	b.SetSeccompAction(kernel.SeccompAllow, kernel.Present)
	b.SetSeccompAction(kernel.SeccompKillProcess, kernel.Present)
	b.SetSeccompAction(0x12340000, kernel.Absent)
	b.SetSeccompFlag(0x1, kernel.Present)
	b.SetSeccompFlag(0x20, kernel.Absent)
	b.SetSeccompFlag(0x400, kernel.Absent)
	b.SetSeccompNotify(kernel.NotifySizes, kernel.Present)
	b.SetSeccompNotify(kernel.NotifyAddFD, kernel.Absent)
	b.SetSyscall("x86_64", "read", kernel.Present)
	b.SetSyscall("x86_64", "clone3", kernel.Absent)
	b.SetSyscall("x86_64", "write", kernel.Unknown)
	b.SetSyscall("x86_64", "my_private_call", kernel.Present)
	b.SetSyscall("x86_64", "my_missing_call", kernel.Absent)
	b.SetSyscall("riscv64", "read", kernel.Present)
	return b.Set()
}

func TestGoldenMainline61(t *testing.T) {
	data, err := kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 1}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "mainline-6.1.json", data)

	// The golden file says what the tables say: spot-check it against the
	// uapi facts it was derived from.
	var d struct {
		ProgTypes   struct{ Present, Absent string }
		AttachTypes struct{ Present, Absent string }
		MapTypes    struct{ Present, Absent string }
		BTFKinds    struct{ Present, Absent string }
		Helpers     struct{ Known, Absent string }
		Limits      map[string]uint64
	}
	if err := json.Unmarshal(data, &d); err != nil {
		t.Fatal(err)
	}
	// Linux 6.1 has program types 0 to 31 (syscall came in 5.14, netfilter
	// in 6.4), map types 0 to 31 (user_ringbuf is 6.1), 19 BTF kinds (enum64
	// came with 6.0) and 211-odd helpers up to bpf_user_ringbuf_drain. What
	// it lacks is whatever later releases added, which grows with every
	// refresh of the tables, so only its lower bound is checked.
	for name, got := range map[string][2]string{
		"prog types": {d.ProgTypes.Present, d.ProgTypes.Absent},
		"map types":  {d.MapTypes.Present, d.MapTypes.Absent},
		"btf kinds":  {d.BTFKinds.Present, d.BTFKinds.Absent},
	} {
		want := map[string]int{"prog types": 31, "map types": 31, "btf kinds": 19}[name]
		if wantPresent := "0-" + strconv.Itoa(want); got[0] != wantPresent {
			t.Errorf("%s present = %q, want %q", name, got[0], wantPresent)
		}
		if got[1] == "" {
			continue
		}
		// The absent values are a list of ranges, lowest first.
		first, _, _ := strings.Cut(strings.SplitN(got[1], ",", 2)[0], "-")
		if n, err := strconv.Atoi(strings.TrimSpace(first)); err != nil || n <= want {
			t.Errorf("%s absent = %q, want only values above %d", name, got[1], want)
		}
	}
	if d.Limits["tailCalls"] != 33 || d.Limits["maxInsns"] != 1000000 || d.Limits["callFrames"] != 8 || d.Limits["logSize"] != 1<<30-1 {
		t.Errorf("limits = %v", d.Limits)
	}
}

func TestGoldenProfile(t *testing.T) {
	data, err := profileSet().MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "profile-test.json", data)
}

// TestRoundTrip checks that a set survives the JSON codec byte for byte, and
// that the decoded set answers like the original.
func TestRoundTrip(t *testing.T) {
	sets := map[string]*kernel.Set{"profile": profileSet(), "probe": testSet().Set(), "empty": kernel.NewBuilder("empty").Set()}
	for _, v := range tagVersions() {
		sets[v.String()] = kernel.Mainline(v)
	}
	sets["intersect"] = kernel.Intersect(kernel.Mainline(bpf.KernelVersion{Major: 5, Minor: 4}), profileSet())
	for name, s := range sets {
		t.Run(name, func(t *testing.T) {
			first, err := s.MarshalJSON()
			if err != nil {
				t.Fatal(err)
			}
			var back kernel.Set
			if err := back.UnmarshalJSON(first); err != nil {
				t.Fatal(err)
			}
			second, err := back.MarshalJSON()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(first, second) {
				t.Fatal("the second encoding differs from the first")
			}
			if d := s.Diff(&back); len(d) != 0 {
				t.Errorf("decoded set differs: %v", d)
			}
			if v, ok := s.Mainline(); ok != func() bool { _, ok := back.Mainline(); return ok }() {
				t.Errorf("mainline flag lost (%v)", v)
			}
			if s.Name() != back.Name() || s.Release() != back.Release() || s.Kernel() != back.Kernel() ||
				s.Arch() != back.Arch() || s.Distro() != back.Distro() || s.Package() != back.Package() ||
				s.Userspace() != back.Userspace() {
				t.Error("metadata lost")
			}
			// json.Marshal compacts, and the compact form decodes too.
			compact, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			var back2 kernel.Set
			if err := json.Unmarshal(compact, &back2); err != nil {
				t.Fatal(err)
			}
			if d := s.Diff(&back2); len(d) != 0 {
				t.Errorf("compact round trip differs: %v", d)
			}
		})
	}
}

func TestJSONIsDeterministic(t *testing.T) {
	a, _ := profileSet().MarshalJSON()
	for range 5 {
		b, _ := profileSet().MarshalJSON()
		if !bytes.Equal(a, b) {
			t.Fatal("two encodings of the same set differ")
		}
	}
	if bytes.Contains(a, []byte("timestamp")) || bytes.Contains(a, []byte("generated")) {
		t.Error("the encoding mentions time")
	}
}

func TestProfileKeepsRecords(t *testing.T) {
	data, _ := profileSet().MarshalJSON()
	var s kernel.Set
	if err := s.UnmarshalJSON(data); err != nil {
		t.Fatal(err)
	}
	if got := s.ProgramHelper(progs.TypeXDP, 4); got != kernel.Absent {
		t.Errorf("xdp helper 4 = %v", got)
	}
	if got := s.ProgramHelper(progs.Type(99), 4); got != kernel.Absent {
		t.Errorf("helper of type 99 = %v", got)
	}
	if got := s.MapFlag(0x80000); got != kernel.Absent {
		t.Errorf("flag 0x80000 = %v", got)
	}
	if got := s.SeccompAction(0x12340000); got != kernel.Absent {
		t.Errorf("action 0x12340000 = %v", got)
	}
	if got := s.Syscall("x86_64", "my_private_call"); got != kernel.Present {
		t.Errorf("extra present call = %v", got)
	}
	if got := s.Syscall("x86_64", "my_missing_call"); got != kernel.Absent {
		t.Errorf("extra absent call = %v", got)
	}
	if got := s.Syscall("x86_64", "write"); got != kernel.Unknown {
		t.Errorf("unknown call = %v", got)
	}
	if got := s.Syscall("x86_64", "getpid"); got != kernel.Unknown {
		t.Errorf("a call the profile lists nothing for: %v", got)
	}
	if got := s.Syscall("i386", "read"); got != kernel.Unknown {
		t.Errorf("an architecture without data: %v", got)
	}
	if got := s.Syscall("riscv64", "getpid"); got != kernel.Unknown {
		t.Errorf("a table call the profile did not measure = %v", got)
	}
	if v, ok := s.Config("BPF_LIRC_MODE2"); !ok || v != "" {
		t.Errorf("config = %q, %v", v, ok)
	}
	if s.Notes()["prog:lirc_mode2"] == "" {
		t.Error("note lost")
	}
}

func TestNilSetJSON(t *testing.T) {
	var s *kernel.Set
	data, err := s.MarshalJSON()
	if err != nil || string(data) != "null" {
		t.Fatalf("nil encodes as %q, %v", data, err)
	}
	b, err := json.Marshal(s)
	if err != nil || string(b) != "null" {
		t.Fatalf("json.Marshal(nil) = %q, %v", b, err)
	}
	keep := kernel.Mainline(bpf.KernelVersion{Major: 6, Minor: 1})
	if err := keep.UnmarshalJSON([]byte(" null ")); err != nil {
		t.Fatal(err)
	}
	if keep.Name() != "mainline-6.1" {
		t.Error("null changed the set")
	}
}

func TestUnmarshalErrors(t *testing.T) {
	good, _ := kernel.NewBuilder("x").Set().MarshalJSON()
	text := string(good)
	mut := func(from, to string) string {
		if !strings.Contains(text, from) {
			t.Fatalf("no %q in %s", from, text)
		}
		return strings.Replace(text, from, to, 1)
	}
	for name, in := range map[string]string{
		"not json":          "{",
		"trailing":          text + "{}",
		"format":            mut(`"format": 1`, `"format": 2`),
		"unknown member":    mut(`"format": 1,`, `"format": 1, "extra": 1,`),
		"bad version":       mut(`"version":"","mainline":false`, `"version":"x","mainline":false`),
		"mainline no ver":   mut(`"mainline":false`, `"mainline":true`),
		"bad range":         mut(`"progTypes": {"present":""`, `"progTypes": {"present":"3-1"`),
		"bad number":        mut(`"progTypes": {"present":""`, `"progTypes": {"present":"x"`),
		"unordered":         mut(`"progTypes": {"present":""`, `"progTypes": {"present":"5,3"`),
		"negative":          mut(`"progTypes": {"present":""`, `"progTypes": {"present":"-1"`),
		"huge range":        mut(`"progTypes": {"present":""`, `"progTypes": {"present":"0-99999999"`),
		"both states":       mut(`"progTypes": {"present":"","absent":""`, `"progTypes": {"present":"1","absent":"1"`),
		"bad isa":           mut(`"isa": {"present":[]`, `"isa": {"present":["nope"]`),
		"isa twice":         mut(`"isa": {"present":[]`, `"isa": {"present":["jmp32","jmp32"]`),
		"bad flag":          mut(`"mapFlags": {"present":[]`, `"mapFlags": {"present":["nope"]`),
		"bad hex flag":      mut(`"mapFlags": {"present":[]`, `"mapFlags": {"present":["0xzz"]`),
		"bad notify":        mut(`"notify": {"present":[]`, `"notify": {"present":["nope"]`),
		"bad limit":         mut(`"limits": {}`, `"limits": {"nope": 1}`),
		"zero limit":        mut(`"limits": {}`, `"limits": {"maxInsns": 0}`),
		"bad arch":          mut(`"syscalls": {}`, `"syscalls": {"m68k": {"absent": [], "unknown": [], "extra": {"present": [], "absent": []}}}`),
		"alias arch":        mut(`"syscalls": {}`, `"syscalls": {"amd64": {"absent": [], "unknown": [], "extra": {"present": [], "absent": []}}}`),
		"absent not table":  mut(`"syscalls": {}`, `"syscalls": {"x86_64": {"absent": ["nope"], "unknown": [], "extra": {"present": [], "absent": []}}}`),
		"extra in table":    mut(`"syscalls": {}`, `"syscalls": {"x86_64": {"absent": [], "unknown": [], "extra": {"present": ["read"], "absent": []}}}`),
		"bad prog type":     mut(`"progHelpers": {}`, `"progHelpers": {"nope": {"present": "1", "absent": ""}}`),
		"bad prog range":    mut(`"progHelpers": {}`, `"progHelpers": {"xdp": {"present": "x", "absent": ""}}`),
		"bad attach range":  mut(`"progs": {}`, `"progs": {"xdp": {"present": "x", "absent": ""}}`),
		"bad helpers":       mut(`"helpers": {"known":""`, `"helpers": {"known":"x"`),
		"bad attach global": mut("\"attachTypes\": {\n    \"present\": \"\",", "\"attachTypes\": {\n    \"present\": \"x\","),
	} {
		t.Run(name, func(t *testing.T) {
			var s kernel.Set
			err := s.UnmarshalJSON([]byte(in))
			if err == nil {
				t.Fatal("accepted")
			}
			if !errors.Is(err, kernel.ErrFormat) {
				t.Errorf("error %v does not wrap ErrFormat", err)
			}
		})
	}
}

func TestMarshalUnknownArch(t *testing.T) {
	b := kernel.NewBuilder("x")
	b.SetSyscall("m68k", "read", kernel.Present)
	if _, err := b.Set().MarshalJSON(); err == nil {
		t.Error("an unknown architecture was encoded")
	}
}

func TestParseNamedProgTypeNumber(t *testing.T) {
	in := `{"format": 1, "name": "x", "aliases": [], "progHelpers": {"99": {"present": "1-3,7", "absent": "4"}}}`
	var s kernel.Set
	if err := s.UnmarshalJSON([]byte(in)); err != nil {
		t.Fatal(err)
	}
	if s.ProgramHelper(99, 2) != kernel.Present || s.ProgramHelper(99, 4) != kernel.Absent || s.ProgramHelper(99, 5) != kernel.Unknown {
		t.Error("numeric program type")
	}
	out, _ := s.MarshalJSON()
	if !strings.Contains(string(out), `"99": {"present":"1-3,7","absent":"4"}`) {
		t.Errorf("encoding: %s", out)
	}
}

func TestFeatureJSONRoundTrip(t *testing.T) {
	for _, c := range []struct {
		f  kernel.Feature
		st kernel.State
	}{
		{kernel.FeatureUprobeRegsWrite, kernel.Present},
		{kernel.FeatureUprobeRegsWrite, kernel.Absent},
		{kernel.FeatureBPFLSM, kernel.Present},
		{kernel.FeatureMainlineTracepointFields, kernel.Absent},
	} {
		b := kernel.NewBuilder("feature-test")
		b.SetFeature(c.f, c.st)
		data, err := b.Set().MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), `"features"`) || !strings.Contains(string(data), c.f.String()) {
			t.Fatalf("features missing from %s", data)
		}
		var back kernel.Set
		if err := back.UnmarshalJSON(data); err != nil {
			t.Fatal(err)
		}
		if got := back.Feature(c.f); got != c.st {
			t.Errorf("round trip of %v: %v, want %v", c.f, got, c.st)
		}
	}
	var s kernel.Set
	if err := s.UnmarshalJSON([]byte(`{"features":{"present":["nope"]}}`)); err == nil {
		t.Error("an unknown feature name was accepted")
	}
}
