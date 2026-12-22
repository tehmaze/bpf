package symbols

import (
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

func readSynthetic(t *testing.T) *Profile {
	t.Helper()

	f, err := os.Open("testdata/synthetic.json.gz")
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = f.Close() }()

	p, err := ReadProfile(f)
	if err != nil {
		t.Fatal(err)
	}

	return p
}

func TestReadSynthetic(t *testing.T) {
	p := readSynthetic(t)

	if p.Name != "synthetic" || p.Arch != "x86_64" {
		t.Errorf("header = %q %q", p.Name, p.Arch)
	}

	// The fixture was written with duplicates and in no order.
	if !slices.IsSorted(p.Functions) || len(slices.Compact(slices.Clone(p.Functions))) != len(p.Functions) {
		t.Errorf("Functions not sorted and unique: %v", p.Functions)
	}

	if p.Format != FormatVersion || !slices.Equal(p.Blacklist, []string{"do_int3", "native_sched_clock"}) {
		t.Errorf("Format = %d, Blacklist = %v", p.Format, p.Blacklist)
	}

	if !slices.Equal(p.Modules, []string{"nf_tables", "xfs"}) {
		t.Errorf("Modules = %v", p.Modules)
	}

	if len(p.Tracepoints) != 2 {
		t.Errorf("Tracepoints = %v, want 2", p.Tracepoints)
	}
}

func TestLookups(t *testing.T) {
	p := readSynthetic(t)

	tests := []struct {
		name string
		got  bool
		want bool
	}{
		{"function present", p.HasFunction("vfs_read"), true},
		{"function absent", p.HasFunction("vfs_write"), false},
		{"function prefix is not a match", p.HasFunction("vfs"), false},
		{"tracepoint present", p.HasTracepoint("sched", "sched_process_exec"), true},
		{"tracepoint wrong subsystem", p.HasTracepoint("raw_syscalls", "sched_process_exec"), false},
		{"tracepoint absent", p.HasTracepoint("sched", "nope"), false},
		{"override present", p.CanOverride("do_unlinkat"), true},
		{"override absent", p.CanOverride("vfs_read"), false},
		{"blacklisted present", p.Blacklisted("do_int3"), true},
		{"blacklisted absent", p.Blacklisted("vfs_read"), false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Errorf("got %v, want %v", tc.got, tc.want)
			}
		})
	}
}

func TestWriteDeterministic(t *testing.T) {
	a := &Profile{
		Name: "k", Arch: "arm64", Release: "1.2.3",
		Functions:      []string{"b", "a", "b"},
		Tracepoints:    []string{"y:z", "x:z"},
		ErrorInjection: []string{"c", "c"},
		Modules:        []string{"xfs", "btrfs", "xfs"},
	}
	b := &Profile{
		Name: "k", Arch: "arm64", Release: "1.2.3",
		Functions:      []string{"a", "b"},
		Tracepoints:    []string{"x:z", "y:z"},
		ErrorInjection: []string{"c"},
		Modules:        []string{"btrfs", "xfs"},
	}

	var x, y, z bytes.Buffer

	for _, c := range []struct {
		w *bytes.Buffer
		p *Profile
	}{{&x, a}, {&y, b}, {&z, a}} {
		if err := WriteProfile(c.w, c.p); err != nil {
			t.Fatal(err)
		}
	}

	if !bytes.Equal(x.Bytes(), y.Bytes()) || !bytes.Equal(x.Bytes(), z.Bytes()) {
		t.Error("equal profiles gave different bytes")
	}

	if !slices.Equal(a.Functions, []string{"b", "a", "b"}) {
		t.Errorf("WriteProfile changed its input: %v", a.Functions)
	}
}

func TestRoundTrip(t *testing.T) {
	in := &Profile{
		Name: "k", Arch: "x86_64", Release: "6.12.1", Format: FormatVersion,
		Functions:      []string{"z", "a", "a"},
		Tracepoints:    []string{"s:e"},
		ErrorInjection: nil,
	}

	var buf bytes.Buffer
	if err := WriteProfile(&buf, in); err != nil {
		t.Fatal(err)
	}

	out, err := ReadProfile(&buf)
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(out.Functions, []string{"a", "z"}) || !out.HasTracepoint("s", "e") || out.CanOverride("a") {
		t.Errorf("round trip = %+v", out)
	}

	if out.Name != "k" || out.Arch != "x86_64" || out.Release != "6.12.1" {
		t.Errorf("header = %+v", out)
	}
}

func TestReadProfileFormat(t *testing.T) {
	for _, format := range []int{0, FormatVersion - 1, FormatVersion + 1} {
		var buf bytes.Buffer
		if err := WriteProfile(&buf, &Profile{Name: "k", Format: format}); err != nil {
			t.Fatal(err)
		}

		if _, err := ReadProfile(&buf); !errors.Is(err, ErrFormat) {
			t.Errorf("format %d: err = %v, want ErrFormat", format, err)
		}
	}
}

func TestBuildProfile(t *testing.T) {
	in := ProfileInput{
		Name: "k", Arch: "x86_64", Release: "6.12.1",
		Functions:      []byte("vfs_read\nnf_hook_slow [nf_tables]\nvfs_read\n"),
		Tracepoints:    []byte("sched:sched_process_exec\n"),
		ErrorInjection: []byte("ffffffff81234560\tdo_unlinkat\tERRNO\n"),
		Blacklist:      []byte("ffffffff81000100-ffffffff81000180\tdo_int3+0x0/0x80\n"),
	}

	p, err := BuildProfile(in)
	if err != nil {
		t.Fatal(err)
	}

	if p.Format != FormatVersion || p.Name != "k" || p.Arch != "x86_64" || p.Release != "6.12.1" {
		t.Errorf("header = %+v", p)
	}

	if !slices.Equal(p.Functions, []string{"nf_hook_slow", "vfs_read"}) ||
		!p.HasTracepoint("sched", "sched_process_exec") || !p.CanOverride("do_unlinkat") || !p.Blacklisted("do_int3") ||
		!slices.Equal(p.Modules, []string{"nf_tables"}) {
		t.Errorf("profile = %+v", p)
	}

	var buf bytes.Buffer
	if err := WriteProfile(&buf, p); err != nil {
		t.Fatal(err)
	}

	if _, err := ReadProfile(&buf); err != nil {
		t.Errorf("round trip: %v", err)
	}

	in.ErrorInjection, in.Blacklist = nil, nil

	if p, err = BuildProfile(in); err != nil || len(p.ErrorInjection) != 0 || len(p.Blacklist) != 0 {
		t.Errorf("optional inputs empty: %+v, %v", p, err)
	}
}

func TestBuildProfileRequired(t *testing.T) {
	ok := ProfileInput{Functions: []byte("f\n"), Tracepoints: []byte("s:e\n")}

	noFunctions, noEvents := ok, ok
	noFunctions.Functions = []byte("\n  \n")
	noEvents.Tracepoints = nil

	for name, in := range map[string]ProfileInput{"functions": noFunctions, "tracepoints": noEvents} {
		if _, err := BuildProfile(in); err == nil {
			t.Errorf("empty %s: no error", name)
		}
	}
}

func TestReadProfileErrors(t *testing.T) {
	gz := func(s string) []byte {
		var b bytes.Buffer

		zw := gzip.NewWriter(&b)
		_, _ = zw.Write([]byte(s))
		_ = zw.Close()

		return b.Bytes()
	}

	tests := []struct {
		name string
		in   []byte
	}{
		{"empty", nil},
		{"not gzip", []byte("{}")},
		{"not json", gz("not json")},
		{"unknown key", gz(`{"name":"k","kernel":"x"}`)},
		{"wrong type", gz(`{"functions":"a"}`)},
		{"truncated gzip", gz(`{"name":"k"}`)[:12]},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ReadProfile(bytes.NewReader(tc.in)); err == nil {
				t.Error("no error")
			}
		})
	}
}

func TestLoadUnknown(t *testing.T) {
	for _, name := range []string{"no-such-kernel", "", "../profile", "a/b"} {
		_, err := Load(name)
		if !errors.Is(err, ErrUnknownProfile) {
			t.Errorf("Load(%q) = %v, want ErrUnknownProfile", name, err)
		}
	}

	if _, err := Load("x"); !strings.Contains(err.Error(), "recorded:") {
		t.Errorf("error does not list the recorded profiles: %v", err)
	}
}

func TestProfilesLoad(t *testing.T) {
	// With no recorded profile this loops zero times; with some, each must
	// load and carry its own name.
	for _, name := range Profiles() {
		p, err := Load(name)
		if err != nil {
			t.Errorf("Load(%q): %v", name, err)

			continue
		}

		if p.Name != name {
			t.Errorf("profile %q is named %q", name, p.Name)
		}
	}
}
