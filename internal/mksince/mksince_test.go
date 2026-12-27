package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/since"
)

// TestGenerateIsCurrent regenerates the Go tables from the committed testdata
// and compares them with the committed files.
func TestGenerateIsCurrent(t *testing.T) {
	out := t.TempDir()
	if err := generate("../since/testdata", out); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ztables.go", "zsyscalls.go"} {
		got, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join("../since", name))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("%s is out of date: run go generate in internal/since", name)
		}
	}
}

func TestHelperMapper(t *testing.T) {
	old := "#define __BPF_FUNC_MAPPER(FN)\t\t\\\n\tFN(unspec),\t\t\t\\\n\tFN(map_lookup_elem),\t\t\\\n\tFN(map_update_elem),\n\n#define x"
	ids, names := helperMapper(old)
	if !reflect.DeepEqual(ids, []int64{0, 1, 2}) || !reflect.DeepEqual(names, []string{"unspec", "map_lookup_elem", "map_update_elem"}) {
		t.Errorf("old form: %v %v", ids, names)
	}
	cur := "#define ___BPF_FUNC_MAPPER(FN, ctx...)\t\t\t\\\n\tFN(unspec, 0, ##ctx)\t\t\t\t\\\n\tFN(map_lookup_elem, 1, ##ctx)\t\t\t\\\n\tFN(trace_printk, 6, ##ctx)\n\nrest FN(nope, 9)"
	ids, names = helperMapper(cur)
	if !reflect.DeepEqual(ids, []int64{0, 1, 6}) || !reflect.DeepEqual(names, []string{"unspec", "map_lookup_elem", "trace_printk"}) {
		t.Errorf("new form: %v %v", ids, names)
	}
}

func TestParseEnum(t *testing.T) {
	src := `enum bpf_map_type {
	BPF_MAP_TYPE_UNSPEC,	/* comment, with a comma */
	BPF_MAP_TYPE_HASH,
	BPF_MAP_TYPE_CGROUP_STORAGE_DEPRECATED,
	/* long
	 * comment */
	BPF_MAP_TYPE_CGROUP_STORAGE = BPF_MAP_TYPE_CGROUP_STORAGE_DEPRECATED,
#define BPF_MAP_TYPE_OLD BPF_MAP_TYPE_HASH
	BPF_MAP_TYPE_QUEUE = 22,
	BPF_MAP_TYPE_STACK,
	__MAX_BPF_MAP_TYPE
};
enum other {
	X,
};
`
	items, aliases, err := parseEnum(src, "bpf_map_type")
	if err != nil {
		t.Fatal(err)
	}
	want := []enumItem{{"BPF_MAP_TYPE_UNSPEC", 0}, {"BPF_MAP_TYPE_HASH", 1}, {"BPF_MAP_TYPE_CGROUP_STORAGE_DEPRECATED", 2}, {"BPF_MAP_TYPE_QUEUE", 22}, {"BPF_MAP_TYPE_STACK", 23}}
	if !reflect.DeepEqual(items, want) {
		t.Errorf("items = %v, want %v", items, want)
	}
	if aliases["BPF_MAP_TYPE_CGROUP_STORAGE"] != "BPF_MAP_TYPE_CGROUP_STORAGE_DEPRECATED" || aliases["BPF_MAP_TYPE_OLD"] != "BPF_MAP_TYPE_HASH" {
		t.Errorf("aliases = %v", aliases)
	}
	if _, _, err := parseEnum(src, "missing"); err == nil {
		t.Error("a missing enum parsed")
	}
}

func TestConstValue(t *testing.T) {
	src := "#define BPF_F_NO_PREALLOC\t(1U << 0)\n#define BPF_F_OLD 0x40 /* c */\nenum {\n\tBPF_F_NEW\t= (1ULL << 33),\n\tBPF_F_ODD = foo(1),\n};\n"
	for name, want := range map[string]int64{"BPF_F_NO_PREALLOC": 1, "BPF_F_OLD": 0x40, "BPF_F_NEW": 1 << 33} {
		if got, ok := constValue(src, name); !ok || got != want {
			t.Errorf("%s = %d, %v; want %d", name, got, ok, want)
		}
	}
	for _, name := range []string{"BPF_F_ODD", "BPF_F_NONE"} {
		if _, ok := constValue(src, name); ok {
			t.Errorf("%s evaluated", name)
		}
	}
}

func TestParseTbl(t *testing.T) {
	tbl := "# comment\n0\tcommon\tread\t\tsys_read\n1\t64\twrite\tsys_write\n2\tcommon\tafs_syscall\n3\tx32\tioctl\tcompat_sys_ioctl\n"
	m, err := parseTbl(tbl, []string{"common", "64"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]sysEntry{"read": {0, "sys_read"}, "write": {1, "sys_write"}, "afs_syscall": {2, ""}}
	if !reflect.DeepEqual(m, want) {
		t.Errorf("table = %v, want %v", m, want)
	}
	if _, err := parseTbl("0 common\n", nil, 0); err == nil {
		t.Error("a short line parsed")
	}
}

func TestEvalGeneric(t *testing.T) {
	p := &pp{defs: map[string]string{"__BITS_PER_LONG": "64"}, fn: map[string]bool{}}
	src := "#define __NR_a 1\n#if __BITS_PER_LONG == 32\n#define __NR_b 2\n#else\n#define __NR_c (__NR_a + 4)\n#endif\n#ifdef __NR_a\n#define __NR_d 9\n#endif\n"
	if err := p.run(src); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.defs["__NR_b"]; ok {
		t.Error("the 32-bit branch was taken")
	}
	if v, err := p.eval(p.defs["__NR_c"], false); err != nil || v != 5 {
		t.Errorf("__NR_c = %d, %v", v, err)
	}
	if p.defs["__NR_d"] != "9" {
		t.Error("#ifdef branch was not taken")
	}
}

func TestFindLimit(t *testing.T) {
	dir := t.TempDir()
	put := func(tag, path, text string) {
		p := filepath.Join(dir, tag, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("v1.0", bpfLinuxHeader, "#define MAX_TAIL_CALL_CNT\t33 /* c */\n")
	put("v1.0", verifierC, "\tif (log->len_total < 128 || log->len_total > UINT_MAX >> 8)\n")
	put("v1.0", bpfVerifierHeader, "\treturn log->len_total >= 128 && log->len_total <= UINT_MAX >> 2 &&\n")
	if err := os.WriteFile(filepath.Join(dir, "v1.0", filterHeader+".missing"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	c := newCache(dir)
	byName := map[string]limitRule{}
	for _, r := range limitRules {
		byName[r.name] = r
	}
	v, err := findLimit(c, "v1.0", byName["tail_calls"])
	if err != nil || v.value != 33 || v.evidence != "include/linux/bpf.h: #define MAX_TAIL_CALL_CNT 33" {
		t.Errorf("tail_calls = %+v, %v", v, err)
	}
	// The first file with a match wins: verifier.c before bpf_verifier.h.
	v, err = findLimit(c, "v1.0", byName["log_size"])
	if err != nil || v.value != 1<<24-1 {
		t.Errorf("log_size = %+v, %v", v, err)
	}
	if v, err = findLimit(c, "v1.0", byName["stack_jit"]); err != nil || v.evidence != "" {
		t.Errorf("findLimit(stack_jit) = %+v, %v, want no value", v, err)
	}
	if _, err := findLimit(c, "v1.0", byName["stack"]); err == nil {
		t.Error("a limit missing from every file was found")
	}
}

func TestInsnChecks(t *testing.T) {
	for src, want := range map[string]string{
		"attr->insn_cnt > (capable(CAP_SYS_ADMIN) ? BPF_COMPLEXITY_LIMIT_INSNS : BPF_MAXINSNS))": "priv",
		"attr->insn_cnt > (bpf_cap ? BPF_COMPLEXITY_LIMIT_INSNS : BPF_MAXINSNS)) {":              "priv",
		"attr->insn_cnt == 0 || attr->insn_cnt > BPF_MAXINSNS)":                                  "unpriv",
	} {
		got := "none"
		switch {
		case privInsnCheck.MatchString(src):
			got = "priv"
		case unprivInsnCheck.MatchString(src):
			got = "unpriv"
		}
		if got != want {
			t.Errorf("%q: %s, want %s", src, got, want)
		}
	}
}

func TestReadTags(t *testing.T) {
	cases := []struct {
		name, body, err string
		n               int
	}{
		{"ok", "# comment\nv4.19\nv4.20\nv5.0\nv5.1\n", "", 4},
		{"floor", "v5.0\n", "starts at v5.0", 0},
		{"gap", "v4.19\nv4.20\nv5.1\n", "v5.1 does not follow v4.20", 0},
		{"order", "v4.19\nv4.20\nv4.19\n", "v4.19 does not follow v4.20", 0},
		{"bad", "v4.19\nv4.20-rc1\n", "bad tag", 0},
		{"empty", "# none\n", "no tags", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "tags.txt")
			if err := os.WriteFile(p, []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			ts, err := readTags(p)
			switch {
			case tc.err == "" && (err != nil || len(ts) != tc.n):
				t.Errorf("readTags = %v, %v; want %d tags", ts, err, tc.n)
			case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
				t.Errorf("readTags error = %v, want %q", err, tc.err)
			}
		})
	}
	// The committed list is valid and ends at the release Newest names.
	if err := useTags("../since/testdata"); err != nil {
		t.Fatal(err)
	}
	if v, _ := parseVersion(newestTag()); v != (version{int(since.Newest.Major), int(since.Newest.Minor)}) {
		t.Errorf("tags.txt ends at %s, since.Newest is %v", newestTag(), since.Newest)
	}
}

func TestNewTags(t *testing.T) {
	have := []string{"v7.2", "v7.3"}
	lsRemote := "abc\trefs/tags/v7.3\nabd\trefs/tags/v7.3^{}\nabe\trefs/tags/v7.4-rc1\n" +
		"abf\trefs/tags/v7.5\nab0\trefs/tags/v7.4\nab1\trefs/tags/v2.6.39\nab2\trefs/tags/v6.19\n"
	got, err := newTags(strings.NewReader(lsRemote), have)
	if err != nil || !reflect.DeepEqual(got, []string{"v7.4", "v7.5"}) {
		t.Errorf("newTags = %v, %v; want [v7.4 v7.5]", got, err)
	}
	if got, err := newTags(strings.NewReader("abc\trefs/tags/v7.3\n"), have); err != nil || len(got) != 0 {
		t.Errorf("nothing new: %v, %v", got, err)
	}
	if _, err := newTags(strings.NewReader("abc\trefs/tags/v7.5\n"), have); err == nil {
		t.Error("a gap (v7.4 missing) was accepted")
	}
	if got, _ := newTags(strings.NewReader("a\trefs/tags/v8.0\n"), []string{"v7.19"}); !reflect.DeepEqual(got, []string{"v8.0"}) {
		t.Errorf("major step: %v", got)
	}
}
