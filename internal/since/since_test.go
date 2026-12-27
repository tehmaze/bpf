package since

import (
	"bufio"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
)

// rows returns the fields of the data lines of a file in testdata, split into
// at most n fields.
func rows(t testing.TB, name string, n int) [][]string {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out [][]string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fl := strings.SplitN(line, " ", n)
		if len(fl) < n {
			t.Fatalf("%s: short line %q", name, line)
		}
		out = append(out, fl)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func version(t testing.TB, s string) bpf.KernelVersion {
	t.Helper()
	v, err := bpf.ParseKernelVersion(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

var enumTables = []struct {
	file  string
	table *[]Enum
}{
	{"helpers.txt", &Helpers},
	{"prog_types.txt", &ProgTypes},
	{"map_types.txt", &MapTypes},
	{"attach_types.txt", &AttachTypes},
	{"map_flags.txt", &MapFlags},
	{"btf_kinds.txt", &BTFKinds},
	{"seccomp_actions.txt", &SeccompActions},
	{"seccomp_flags.txt", &SeccompFlags},
}

// TestTablesMatchTestdata catches generated tables that are out of date with
// their testdata: run go generate.
func TestTablesMatchTestdata(t *testing.T) {
	for _, e := range enumTables {
		t.Run(e.file, func(t *testing.T) {
			got := *e.table
			want := rows(t, e.file, 3)
			if len(got) != len(want) {
				t.Fatalf("%d rows in the Go table, %d in %s: run go generate", len(got), len(want), e.file)
			}
			for i, w := range want {
				id, err := strconv.ParseInt(w[0], 0, 64)
				if err != nil {
					t.Fatal(err)
				}
				since := version(t, strings.Fields(w[2])[0])
				if got[i] != (Enum{id, w[1], since}) {
					t.Errorf("row %d: Go %+v, %s %v: run go generate", i, got[i], e.file, w)
				}
			}
		})
	}
	isa := rows(t, "isa.txt", 3)
	if len(isa) != len(ISA) {
		t.Fatalf("%d ISA rows in the Go table, %d in isa.txt: run go generate", len(ISA), len(isa))
	}
	for i, w := range isa {
		if ISA[i] != (Feature{w[0], version(t, w[1])}) {
			t.Errorf("ISA row %d: Go %+v, isa.txt %v: run go generate", i, ISA[i], w)
		}
	}
	for a, name := range archFiles {
		want := rows(t, "syscalls_"+name+".txt", 4)
		got := Syscalls(a)
		if len(got) != len(want) {
			t.Fatalf("%s: %d calls in the Go table, %d in the file: run go generate", name, len(got), len(want))
		}
		for i, w := range want {
			nr, _ := strconv.ParseInt(w[1], 10, 64)
			entry := w[3]
			if entry == "-" {
				entry = ""
			}
			c := got[i]
			if c.Name != w[0] || c.Nr != nr || c.Entry != entry || c.Since != version(t, w[2]) {
				t.Errorf("%s row %d: Go %+v, file %v: run go generate", name, i, c, w)
			}
		}
	}
}

var archFiles = map[Arch]string{
	ArchX86_64: "x86_64", ArchX32: "x32", ArchI386: "i386",
	ArchARM: "arm", ArchAARCH64: "aarch64", ArchRISCV64: "riscv64",
}

// TestTablesAreWellFormed checks what must hold of every table: IDs ascend,
// names are unique, no row is newer than the newest tag, and, except for the
// explicit seccomp rows, none is older than the floor.
func TestTablesAreWellFormed(t *testing.T) {
	for _, e := range enumTables {
		t.Run(e.file, func(t *testing.T) {
			seccomp := strings.HasPrefix(e.file, "seccomp")
			names := map[string]bool{}
			for i, r := range *e.table {
				if i > 0 && r.ID <= (*e.table)[i-1].ID {
					t.Errorf("%s (%d) does not ascend", r.Name, r.ID)
				}
				if names[r.Name] {
					t.Errorf("duplicate name %q", r.Name)
				}
				names[r.Name] = true
				if r.Since.Compare(Newest) > 0 {
					t.Errorf("%s since %v is newer than %v", r.Name, r.Since, Newest)
				}
				if !seccomp && r.Since.Compare(Floor) < 0 {
					t.Errorf("%s since %v is below the floor", r.Name, r.Since)
				}
			}
			if len(*e.table) == 0 {
				t.Error("empty table")
			}
		})
	}
	for _, f := range ISA {
		if f.Since.Compare(Floor) < 0 || f.Since.Compare(Newest) > 0 {
			t.Errorf("ISA %s since %v is outside %v to %v", f.Name, f.Since, Floor, Newest)
		}
	}
	for a, name := range archFiles {
		seen := map[string]bool{}
		prev := int64(-1)
		for _, c := range Syscalls(a) {
			if seen[c.Name] {
				t.Errorf("%s: duplicate call %q", name, c.Name)
			}
			seen[c.Name] = true
			if c.Nr < prev {
				t.Errorf("%s: %s (%d) is out of order", name, c.Name, c.Nr)
			}
			prev = c.Nr
			if c.Since.Compare(Floor) < 0 || c.Since.Compare(Newest) > 0 {
				t.Errorf("%s: %s since %v is outside %v to %v", name, c.Name, c.Since, Floor, Newest)
			}
			if (c.Entry == "") != c.Never && c.Entry != "sys_ni_syscall" {
				t.Errorf("%s: %s has entry %q and Never %v", name, c.Name, c.Entry, c.Never)
			}
			if a == ArchX32 && c.Nr&0x40000000 == 0 {
				t.Errorf("x32: %s (%d) lacks the x32 bit", c.Name, c.Nr)
			}
		}
	}
}

// TestEvidence checks that rows that are not plain tag dates say where they
// come from.
func TestEvidence(t *testing.T) {
	for _, r := range rows(t, "isa.txt", 3) {
		if strings.TrimSpace(r[2]) == "" {
			t.Errorf("ISA feature %s has no evidence", r[0])
		}
	}
	for _, f := range []string{"seccomp_actions.txt", "seccomp_flags.txt"} {
		for _, r := range rows(t, f, 4) {
			if !strings.Contains(r[3], "seccomp.h") {
				t.Errorf("%s: %s has no header evidence: %q", f, r[1], r[3])
			}
		}
	}
	for _, r := range rows(t, "explicit.txt", 4) {
		if strings.TrimSpace(r[3]) == "" {
			t.Errorf("explicit row %s %s has no evidence", r[0], r[1])
		}
	}
}

// TestSourceManifest checks the shape of sources.sha256.
func TestSourceManifest(t *testing.T) {
	m := rows(t, "sources.sha256", 2)
	if len(m) < 500 {
		t.Fatalf("%d sources, want hundreds", len(m))
	}
	var tags []string
	for _, r := range m {
		if r[0] != "missing" && len(r[0]) != 64 {
			t.Errorf("%s: bad hash %q", r[1], r[0])
		}
		tag, _, _ := strings.Cut(r[1], "/")
		if !slices.Contains(tags, tag) {
			tags = append(tags, tag)
		}
	}
	// v4.19 to v7.3 are 46 tags; every refresh adds the new releases, and
	// the newest tag of the sources is the newest version of the tables.
	if len(tags) < 46 {
		t.Errorf("sources of %d tags, want at least 46 (v4.19 to v7.3)", len(tags))
	}
	var first, last bpf.KernelVersion
	for i, tag := range tags {
		major, minor, _ := strings.Cut(strings.TrimPrefix(tag, "v"), ".")
		ma, err1 := strconv.Atoi(major)
		mi, err2 := strconv.Atoi(minor)
		if err1 != nil || err2 != nil {
			t.Fatalf("tag %q is not vMAJOR.MINOR", tag)
		}
		v := bpf.KernelVersion{Major: uint16(ma), Minor: uint16(mi)}
		if i == 0 || !v.AtLeast(first) {
			first = v
		}
		if i == 0 || v.AtLeast(last) {
			last = v
		}
	}
	if first != (bpf.KernelVersion{Major: 4, Minor: 19}) {
		t.Errorf("oldest tag %v, want 4.19", first)
	}
	if last != Newest {
		t.Errorf("newest tag %v, newest version of the tables %v", last, Newest)
	}
}

func TestLookups(t *testing.T) {
	if h, ok := Helper(1); !ok || h.Name != "map_lookup_elem" || h.Since != Floor {
		t.Errorf("Helper(1) = %+v, %v", h, ok)
	}
	if h, ok := Helper(211); !ok || h.Name != "cgrp_storage_delete" || h.Since != (bpf.KernelVersion{Major: 6, Minor: 2}) {
		t.Errorf("Helper(211) = %+v, %v", h, ok)
	}
	for _, id := range []int32{-1, 0, 100000} {
		if _, ok := Helper(id); ok {
			t.Errorf("Helper(%d) exists", id)
		}
	}
	if f, ok := LookupISA("gotox"); !ok || f.Since != (bpf.KernelVersion{Major: 6, Minor: 19}) {
		t.Errorf("LookupISA(gotox) = %+v, %v", f, ok)
	}
	if _, ok := LookupISA("nope"); ok {
		t.Error("LookupISA(nope) exists")
	}
	if e, ok := ByName(MapTypes, "insn_array"); !ok || e.ID != 34 || e.Since != (bpf.KernelVersion{Major: 6, Minor: 19}) {
		t.Errorf("ByName(insn_array) = %+v, %v", e, ok)
	}
	if _, ok := ByName(MapTypes, "nope"); ok {
		t.Error("ByName(nope) exists")
	}
	if e, ok := ByID(SeccompActions, 0x7fc00000); !ok || e.Name != "user_notif" || e.Since != (bpf.KernelVersion{Major: 5}) {
		t.Errorf("ByID(user_notif) = %+v, %v", e, ok)
	}
	for _, tc := range []struct {
		a     Arch
		name  string
		since string
		never bool
	}{
		{ArchX86_64, "read", "4.19", false},
		{ArchX86_64, "clone3", "5.3", false},
		{ArchX86_64, "uretprobe", "6.11", false},
		{ArchX86_64, "fchroot", "7.3", false},
		{ArchX86_64, "afs_syscall", "4.19", true},
		{ArchX86_64, "_sysctl", "4.19", true},
		{ArchAARCH64, "clone3", "5.3", false},
		{ArchARM, "breakpoint", "4.19", false},
	} {
		c, ok := LookupSyscall(tc.a, tc.name)
		if !ok || c.Since != version(t, tc.since) || c.Never != tc.never {
			t.Errorf("LookupSyscall(%d, %s) = %+v, %v; want since %s never %v", tc.a, tc.name, c, ok, tc.since, tc.never)
		}
	}
	if c, ok := LookupSyscall(ArchX86_64, "read"); !ok || c.Nr != 0 || c.Entry != "sys_read" {
		t.Errorf("read = %+v", c)
	}
	if _, ok := LookupSyscall(ArchX86_64, "nope"); ok {
		t.Error("nope exists")
	}
	if _, ok := LookupSyscall(Arch(99), "read"); ok {
		t.Error("an unknown arch has read")
	}
}

// TestNewestHasTheNewISA checks the rows that arrived with Linux 6.9 to 7.3.
func TestNewestHasTheNewISA(t *testing.T) {
	want := map[string]string{
		"may_goto": "6.9", "addr_space_cast": "6.9", "atomic_load_store": "6.15", "gotox": "6.19",
	}
	for name, v := range want {
		f, ok := LookupISA(name)
		if !ok || f.Since != version(t, v) {
			t.Errorf("%s = %+v, %v; want %s", name, f, ok, v)
		}
	}
}

func TestLimitAt(t *testing.T) {
	for _, tt := range []struct {
		name string
		v    bpf.KernelVersion
		want uint64
	}{
		{"max_insns", kv(4, 19), 4096},
		{"max_insns", kv(5, 1), 4096},
		{"max_insns", kv(5, 2), 1000000},
		{"max_insns", bpf.KernelVersion{}, 1000000},
		{"max_insns", kv(3, 0), 4096},
		{"complexity", kv(5, 1), 131072},
		{"complexity", kv(5, 2), 1000000},
		{"tail_calls", kv(5, 16), 32},
		{"tail_calls", kv(5, 17), 33},
		{"call_frames", kv(7, 1), 8},
		{"call_frames", kv(7, 2), 16},
		{"stack", kv(6, 6), 512},
		{"log_size", kv(5, 1), 1<<24 - 1},
		{"log_size", kv(5, 2), 1<<30 - 1},
	} {
		if got, ok := LimitAt(tt.name, tt.v); !ok || got != tt.want {
			t.Errorf("LimitAt(%s, %v) = %d, %v; want %d", tt.name, tt.v, got, ok, tt.want)
		}
	}
	if _, ok := LimitAt("nope", kv(5, 0)); ok {
		t.Error("an unknown limit was found")
	}
}

// TestLimitsOrdered checks that the rows of a limit are in release order and
// that every row changes the value.
func TestLimitsOrdered(t *testing.T) {
	prev := map[string]Limit{}
	for _, l := range Limits {
		if p, ok := prev[l.Name]; ok && (l.Since.Compare(p.Since) <= 0 || l.Value == p.Value) {
			t.Errorf("%s: row %+v after %+v", l.Name, l, p)
		}
		if l.Value == 0 {
			t.Errorf("%s: zero limit", l.Name)
		}
		prev[l.Name] = l
	}
	if len(prev) != 10 {
		t.Errorf("%d limits, want 10", len(prev))
	}
}
