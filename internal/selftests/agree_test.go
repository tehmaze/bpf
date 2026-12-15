package selftests

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/internal/testelf"
)

const fixtureDir = "../testelf/testdata/btf"

func loadFixture(t *testing.T, name string) (map[string]*Case, map[string]Skip) {
	t.Helper()
	cases, skips, _, err := LoadFile(filepath.Join(fixtureDir, name))
	if err != nil {
		t.Fatal(err)
	}
	cm := map[string]*Case{}
	for _, c := range cases {
		cm[c.Func] = c
	}
	sm := map[string]Skip{}
	for _, s := range skips {
		sm[s.Func] = s
	}
	return cm, sm
}

func TestLoadFileBasic(t *testing.T) {
	for _, endian := range []string{"bpfel", "bpfeb"} {
		t.Run(endian, func(t *testing.T) {
			cases, skips := loadFixture(t, "basic."+endian+".o")
			if len(cases) != 9 || len(skips) != 0 {
				t.Fatalf("%d cases, %d skips; want 9 and 0", len(cases), len(skips))
			}
			c := cases["sock_const"]
			if c == nil {
				t.Fatal("sock_const missing")
			}
			if c.Type != ProgSocketFilter || c.Section != "socket" || c.Expect.Description != "constant" {
				t.Errorf("sock_const: type %s section %s description %q", c.Type, c.Section, c.Expect.Description)
			}
			if !c.Expect.Priv.HasRetval || c.Expect.Priv.Retval != 42 || c.Expect.Priv.Failure {
				t.Errorf("sock_const expectation: %+v", c.Expect.Priv)
			}
			if got := cases["xdp_pass"]; got.Type != ProgXDP || got.Attach != AttachXDP {
				t.Errorf("xdp_pass: %s/%s", got.Type, got.Attach)
			}
			if got := cases["tc_by_mac"]; got.Type != ProgSchedCLS || len(got.Used) != 3 {
				t.Errorf("tc_by_mac: %s, maps used %v", got.Type, got.Used)
			}
			if got := cases["sock_nested"]; !slices.Equal(got.Subprogs, []string{"sub_outer", "sub_inner"}) {
				t.Errorf("sock_nested subprograms %v", got.Subprogs)
			}
			hm := cases["xdp_hash_miss"]
			if !hm.Expect.Priv.Failure {
				t.Error("xdp_hash_miss must expect failure")
			}
			// The fixture's __msg has no counter, so test_loader would
			// ignore it; so do we.
			if len(hm.Expect.Priv.Msgs) != 0 || len(hm.Expect.Unrecognised) != 1 {
				t.Errorf("xdp_hash_miss messages %+v, unrecognised %q", hm.Expect.Priv.Msgs, hm.Expect.Unrecognised)
			}
		})
	}
}

func TestLoadFileErrors(t *testing.T) {
	cases, skips := loadFixture(t, "errors.bpfel.o")
	// Global data and function pointers load since testelf models them
	// (one-entry array maps and PseudoFunc loads), so they are cases.
	for _, name := range []string{"ok_const", "ok_sub", "ok_map", "bss_user", "rodata_user", "via_data_sub", "callback_user"} {
		if cases[name] == nil {
			t.Errorf("%s is not a case", name)
		}
	}
	want := map[string]string{
		"core_user":    "core",
		"kfunc_user":   "kfunc",
		"ksym_user":    "ksym",
		"kconfig_user": "global-data",
		"jt_bad":       "unsupported-reloc",
	}
	if len(skips) != len(want) {
		t.Errorf("%d skips, want %d", len(skips), len(want))
	}
	for fn, kind := range want {
		s, ok := skips[fn]
		if !ok {
			t.Errorf("%s is not skipped", fn)
			continue
		}
		if s.Reason != SkipLoad || s.Kind != kind || s.Err == nil {
			t.Errorf("%s: reason %q kind %q err %v; want load/%s with an error", fn, s.Reason, s.Kind, s.Err, kind)
		}
	}
}

func TestLoadDirectory(t *testing.T) {
	if _, err := Load(t.TempDir()); err == nil {
		t.Error("Load of a directory without objects must fail")
	}
}

func TestEvaluateFixtures(t *testing.T) {
	cases, _ := loadFixture(t, "basic.bpfel.o")
	tests := []struct {
		fn      string
		verify  string
		retval  string
		want    int32
		wantGot bool
	}{
		{"sock_const", AgreeAccept, RetvalMatch, 42, true},
		{"sock_nested", AgreeAccept, RetvalMatch, 118, true},
		{"sock_shared", AgreeAccept, RetvalMatch, 112, true},
		{"sock_map", AgreeAccept, RetvalMatch, 7, true},
		{"c_mix", AgreeAccept, RetvalMatch, 55, true},
		{"xdp_pass", AgreeAccept, RetvalMatch, 2, true},
		{"tc_by_mac", AgreeAccept, RetvalMatch, 0, true},
		// Expected to fail in the kernel (a map lookup used unchecked);
		// the structural verifier accepts it.
		{"xdp_hash_miss", FalseAccept, "", 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.fn, func(t *testing.T) {
			r := Evaluate(cases[tc.fn])
			if r.Verify != tc.verify || r.Retval != tc.retval {
				t.Fatalf("verify %s retval %q (%s), want %s and %q", r.Verify, r.Retval, r.RetvalErr, tc.verify, tc.retval)
			}
			if tc.wantGot && (r.Got == nil || *r.Got != tc.want) {
				t.Errorf("got %v, want %d", r.Got, tc.want)
			}
		})
	}
}

// caseOf makes a case that runs on its own, with the given expectation tags.
func caseOf(insns []ebpf.Instruction, tags ...string) *Case {
	e, err := ParseExpect(tags)
	if err != nil {
		panic(err)
	}
	return &Case{File: "synthetic.bpf.o", Func: "f", Section: "socket", Type: ProgSocketFilter, Insns: insns, Expect: e}
}

func TestEvaluateOutcomes(t *testing.T) {
	const success = "comment:test_expect_success"
	const failure = "comment:test_expect_failure"
	retval := func(v string) string { return "comment:test_retval=" + v }
	exit := ebpf.Exit()

	tests := []struct {
		name     string
		c        *Case
		verify   string
		category string // VerifyCategory, "" to skip the check
		retval   string
		rcat     string
	}{
		{
			name:   "agree accept and match",
			c:      caseOf([]ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 7), exit}, success, retval("7")),
			verify: AgreeAccept, retval: RetvalMatch,
		},
		{
			name:   "mismatch is reported with the value",
			c:      caseOf([]ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 7), exit}, success, retval("8")),
			verify: AgreeAccept, retval: RetvalMismatch, rcat: "unclassified",
		},
		{
			name:   "only the low 32 bits are compared",
			c:      caseOf([]ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, -1), exit}, success, retval("0xffffffff")),
			verify: AgreeAccept, retval: RetvalMatch,
		},
		{
			name:   "POINTER_VALUE accepts any value",
			c:      caseOf([]ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 3), exit}, success, retval("0xbadcafe")),
			verify: AgreeAccept, retval: RetvalMatch,
		},
		{
			name:   "no retval, no run",
			c:      caseOf([]ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 7), exit}, success),
			verify: AgreeAccept, retval: "",
		},
		{
			name:   "expected failure that we accept is a false accept and is not run",
			c:      caseOf([]ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 7), exit}, failure, retval("7"), "comment:test_expect_msg=0=R0 !read_ok"),
			verify: FalseAccept, category: "uninitialised-read", retval: "",
		},
		{
			name:   "expected failure that we reject agrees",
			c:      caseOf([]ebpf.Instruction{ebpf.Mov64Imm(ebpf.R10, 7), exit}, failure),
			verify: AgreeReject, category: "write-r10",
		},
		{
			name:   "expected success that we reject is a false reject",
			c:      caseOf([]ebpf.Instruction{ebpf.Mov64Imm(ebpf.R10, 7), exit}, success, retval("0")),
			verify: FalseReject, category: "write-r10", retval: RetvalVerifyRejected, rcat: "write-r10",
		},
		{
			name:   "a helper we lack is a false reject, and the stubbed verdict is recorded",
			c:      caseOf([]ebpf.Instruction{ebpf.CallImm(26), ebpf.Mov64Imm(ebpf.R0, 0), exit}, success, retval("0")),
			verify: FalseReject, category: "helper-unsupported", retval: RetvalUnsupportedHelper, rcat: "helper-unsupported",
		},
		{
			name:   "an opcode we lack is a false reject",
			c:      caseOf([]ebpf.Instruction{{Op: 0xe5}, ebpf.Mov64Imm(ebpf.R0, 1), exit}, success),
			verify: FalseReject, category: "isa-may-goto",
		},
		{
			name: "reading through the context needs a context",
			c: caseOf([]ebpf.Instruction{ebpf.LdxW(ebpf.R0, ebpf.R1, 8), exit},
				success, retval("0")),
			verify: AgreeAccept, retval: RetvalNeedsCtx, rcat: "ctx-access",
		},
		{
			name: "a ctx pointer spilled and filled is still the context",
			c: caseOf([]ebpf.Instruction{
				ebpf.Mov64Reg(ebpf.R6, ebpf.R1),
				ebpf.StxDW(ebpf.R10, ebpf.R6, -8),
				ebpf.LdxDW(ebpf.R0, ebpf.R10, -8),
				ebpf.LdxW(ebpf.R0, ebpf.R0, 8),
				exit,
			}, success, retval("0")),
			verify: AgreeAccept, retval: RetvalNeedsCtx, rcat: "ctx-access",
		},
		{
			name: "an out of bounds access that has nothing to do with the context is an error",
			c: caseOf([]ebpf.Instruction{
				ebpf.Mov64Imm(ebpf.R2, 0),
				ebpf.LdxW(ebpf.R0, ebpf.R2, 8),
				exit,
			}, success, retval("0")),
			verify: AgreeAccept, retval: RetvalError, rcat: "out-of-bounds",
		},
		{
			name: "a program that only tests the context pointer needs a non-null context",
			c: caseOf([]ebpf.Instruction{
				ebpf.JeqImm(ebpf.R1, 0, 2),
				ebpf.Mov64Imm(ebpf.R0, 1),
				exit,
				ebpf.Mov64Imm(ebpf.R0, 0),
				exit,
			}, success, retval("1")),
			verify: AgreeAccept, retval: RetvalNeedsCtx, rcat: "ctx-non-null",
		},
		{
			name: "a negative legacy load offset is not supported by the interpreter",
			c: caseOf([]ebpf.Instruction{
				ebpf.Mov64Imm(ebpf.R7, 1),
				ebpf.LdIndW(ebpf.R7, -0x200000),
				ebpf.Mov64Reg(ebpf.R0, ebpf.R7),
				exit,
			}, success, retval("1")),
			verify: AgreeAccept, retval: RetvalMismatch, rcat: "ld-negative-offset",
		},
		{
			name: "the packet is 64 zero bytes",
			c: caseOf([]ebpf.Instruction{
				ebpf.LdAbsW(60),
				exit,
			}, success, retval("0")),
			verify: AgreeAccept, retval: RetvalMatch,
		},
		{
			name: "a read past the packet ends the program with 0",
			c: caseOf([]ebpf.Instruction{
				ebpf.Mov64Imm(ebpf.R0, 9),
				ebpf.LdAbsW(61),
				exit,
			}, success, retval("0")),
			verify: AgreeAccept, retval: RetvalMatch,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := Evaluate(tc.c)
			if r.Verify != tc.verify {
				t.Errorf("verify = %s (%s), want %s", r.Verify, r.VerifyErr, tc.verify)
			}
			if tc.category != "" && r.VerifyCategory != tc.category {
				t.Errorf("verify category = %q (%s), want %q", r.VerifyCategory, r.VerifyDetail, tc.category)
			}
			if r.Retval != tc.retval {
				t.Errorf("retval = %q (%s %s), want %q", r.Retval, r.RetvalErr, r.RetvalDetail, tc.retval)
			}
			if tc.rcat != "" && r.RetvalCategory != tc.rcat {
				t.Errorf("retval category = %q (%s), want %q", r.RetvalCategory, r.RetvalDetail, tc.rcat)
			}
		})
	}
}

func TestEvaluateHelperStub(t *testing.T) {
	c := caseOf([]ebpf.Instruction{ebpf.CallImm(26), ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}, "comment:test_expect_success")
	r := Evaluate(c)
	if r.Verify != FalseReject || r.VerifyStubbed != "accept" || r.VerifyStubbedOutcome != AgreeAccept {
		t.Errorf("verify %s stubbed %q outcome %s; the program is fine once the helper exists", r.Verify, r.VerifyStubbed, r.VerifyStubbedOutcome)
	}
	if r.VerifyDetail != "bpf_skb_load_bytes (26)" {
		t.Errorf("detail %q", r.VerifyDetail)
	}
}

func TestSeed(t *testing.T) {
	// The seed is the test_val of prog_tests/verifier.c: index 28 and
	// foo[6] = 0xabcdef12, at key 0 of the named map.
	defs := []testelf.MapDef{{Name: "map_array_ro", Type: mapArray, KeySize: 4, ValueSize: 48, MaxEntries: 1}}
	c := &Case{File: "verifier_array_access.bpf.o", Maps: defs}
	built, _ := BuildMaps(defs)
	if err := Seed(c, built); err != nil {
		t.Fatal(err)
	}
	v := built[0].Lookup(make([]byte, 4))
	if v[0] != 28 || v[28] != 0x12 || v[29] != 0xef || v[30] != 0xcd || v[31] != 0xab {
		t.Errorf("seeded value % x", v)
	}
	other := &Case{File: "verifier_and.bpf.o", Maps: defs}
	if err := Seed(other, built); err != nil {
		t.Errorf("an object without a seed must be left alone: %v", err)
	}
	missing := &Case{File: "verifier_array_access.bpf.o", Maps: nil}
	if err := Seed(missing, nil); err == nil {
		t.Error("a missing seed map must be reported")
	}
}

func TestBuildMaps(t *testing.T) {
	defs := []testelf.MapDef{
		{Name: "a", Type: mapArray, KeySize: 4, ValueSize: 8, MaxEntries: 4},
		{Name: "h", Type: mapHash, KeySize: 12, ValueSize: 24, MaxEntries: 8},
		{Name: "p", Type: mapProgArray, KeySize: 4, ValueSize: 4, MaxEntries: 2},
		{Name: "rb", Type: 27, MaxEntries: 4096}, // ring buffer: no key or value
		{Name: "huge", Type: mapArray, KeySize: 4, ValueSize: 1 << 20, MaxEntries: 1 << 20},
	}
	built, notes := BuildMaps(defs)
	if len(built) != len(defs) {
		t.Fatalf("%d maps, want %d", len(built), len(defs))
	}
	if built[0].ValueSize() != 8 || built[0].MaxEntries() != 4 {
		t.Error("array has the wrong geometry")
	}
	if built[1].KeySize() != 12 || built[1].ValueSize() != 24 {
		t.Error("hash has the wrong geometry")
	}
	if built[2].MaxEntries() != 2 {
		t.Error("prog array has the wrong geometry")
	}
	if len(notes) != 2 {
		t.Errorf("notes %q, want the ring buffer and the capped array", notes)
	}
	if uint64(built[4].ValueSize())*uint64(built[4].MaxEntries()) > maxSubstituteSize {
		t.Error("a huge map was not capped")
	}
}

func TestSummarize(t *testing.T) {
	results := []Result{
		{ProgType: "xdp", Verify: AgreeAccept, VerifyStubbedOutcome: AgreeAccept, Retval: RetvalMatch},
		{ProgType: "xdp", Verify: FalseReject, VerifyStubbedOutcome: AgreeAccept, VerifyCategory: "helper-unsupported", VerifyDetail: "bpf_x (1)", Retval: RetvalUnsupportedHelper, RetvalCategory: "helper-unsupported"},
		{ProgType: "tc", Verify: FalseAccept, VerifyStubbedOutcome: FalseAccept, VerifyCategory: "memory-bounds"},
	}
	s := Summarize(results)
	if s.Cases != 3 || s.Verify[FalseReject] != 1 || s.VerifyStubbed[AgreeAccept] != 2 {
		t.Errorf("counts wrong: %+v", s)
	}
	if s.ByType["xdp"][AgreeAccept] != 1 || s.ByType["tc"][FalseAccept] != 1 {
		t.Errorf("per type counts wrong: %v", s.ByType)
	}
	if s.Helpers["bpf_x (1)"] != 1 || s.VerifyCategories["false-reject helper-unsupported"] != 1 {
		t.Errorf("category counts wrong: %v %v", s.Helpers, s.VerifyCategories)
	}
}
