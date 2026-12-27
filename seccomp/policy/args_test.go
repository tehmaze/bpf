package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/internal/i386mux"
)

// argRule is a document with one rule that denies fcntl when the entries of
// matchArgs hold. fcntl(fd, cmd, arg) has a 32-bit argument 1 and a 64-bit
// argument 2.
func argRule(entries string) string {
	return `
  defaultAction: Allow
  rules:
    - syscalls: [fcntl]
      matchArgs:
` + entries + `
      action: Errno
      argError: EPERM
`
}

func entry(index int, op, values string, extra ...string) string {
	s := fmt.Sprintf("        - index: %d\n          operator: %s\n          values: %s\n", index, op, values)
	for _, e := range extra {
		s += "          " + e + "\n"
	}

	return s
}

var everyArch = []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchX32, seccomp.ArchI386, seccomp.ArchAARCH64, seccomp.ArchARM, seccomp.ArchRISCV64}

// TestOperators checks what each operator holds for, on every architecture,
// through Evaluate and through the compiled filter.
func TestOperators(t *testing.T) {
	const (
		hit  = true
		miss = false
	)

	type probe struct {
		v    uint64
		want bool
	}

	cases := []struct {
		name   string
		entry  string
		probes []probe
	}{
		{"Equal", entry(1, "Equal", "[1, F_GETFL]"), []probe{{1, hit}, {3, hit}, {0, miss}, {2, miss}, {4, miss}}},
		{"Equal single", entry(1, "Equal", "[7]"), []probe{{7, hit}, {6, miss}, {8, miss}}},
		{"NotEqual", entry(1, "NotEqual", "[1, 2]"), []probe{{0, hit}, {3, hit}, {1, miss}, {2, miss}}},
		{"GreaterThan", entry(1, "GreaterThan", "[5]"), []probe{{6, hit}, {0xffffffff, hit}, {5, miss}, {0, miss}}},
		{"LessThan", entry(1, "LessThan", "[5]"), []probe{{4, hit}, {0, hit}, {5, miss}, {6, miss}}},
		{"GreaterEqual", entry(1, "GreaterEqual", "[5]"), []probe{{5, hit}, {6, hit}, {4, miss}}},
		{"LessEqual", entry(1, "LessEqual", "[5]"), []probe{{5, hit}, {0, hit}, {6, miss}}},
		{"InRange", entry(1, "InRange", `["2:4", "10:11"]`), []probe{{2, hit}, {3, hit}, {4, hit}, {10, hit}, {11, hit}, {1, miss}, {5, miss}, {9, miss}, {12, miss}}},
		{"NotInRange", entry(1, "NotInRange", `["2:4", "10:11"]`), []probe{{0, hit}, {1, hit}, {5, hit}, {9, hit}, {12, hit}, {0xffffffff, hit}, {2, miss}, {3, miss}, {4, miss}, {10, miss}, {11, miss}}},
		{"NotInRange overlapping", entry(1, "NotInRange", `["2:6", "4:9", "0:1"]`), []probe{{10, hit}, {0xffffffff, hit}, {0, miss}, {1, miss}, {2, miss}, {9, miss}}},
		{"InRange to the end", entry(1, "InRange", `["0xfffffff0:0xffffffff"]`), []probe{{0xfffffff0, hit}, {0xffffffff, hit}, {0xffffffef, miss}, {0, miss}}},
		{"Mask is any bit", entry(1, "Mask", "[1, 4]"), []probe{{1, hit}, {4, hit}, {5, hit}, {3, hit}, {0, miss}, {2, miss}, {8, miss}}},
		{"Mask joined", entry(1, "Mask", `["O_RDWR|O_CREAT"]`), []probe{{0x40, hit}, {2, hit}, {0, miss}}},
		{"AllBitsSet", entry(1, "AllBitsSet", "[1, 4]"), []probe{{5, hit}, {7, hit}, {1, miss}, {4, miss}, {0, miss}}},
		{"NoBitsSet", entry(1, "NoBitsSet", "[1, 4]"), []probe{{0, hit}, {2, hit}, {8, hit}, {1, miss}, {4, miss}, {5, miss}}},
		{"MaskedEqual", entry(1, "MaskedEqual", "[0x10, 0x20]", "mask: 0xf0"), []probe{{0x10, hit}, {0x1f, hit}, {0x20, hit}, {0x2a, hit}, {0x30, miss}, {0, miss}, {0x11, hit}}},
		{"negative literal", entry(1, "Equal", "[-100]"), []probe{{0xffffff9c, hit}, {0xffffffffffffff9c, hit}, {0x9c, miss}, {100, miss}}},
		{"AT_FDCWD", entry(1, "Equal", "[AT_FDCWD]"), []probe{{0xffffff9c, hit}, {100, miss}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := compileText(t, argRule(tc.entry), Target{})
			run := runner(t, c.Policy)
			nr := map[seccomp.Arch]int32{}

			for _, a := range everyArch {
				nr[a], _ = a.Syscall("fcntl")
			}

			for _, p := range tc.probes {
				for _, a := range everyArch {
					d := &seccomp.Data{NR: nr[a], Arch: a.AuditArch(), Args: [6]uint64{0, p.v}}
					want := seccomp.ActAllow

					if p.want {
						want = seccomp.ActErrno(1)
					}

					// 32-bit ABIs compare the low word, 64-bit ABIs the
					// argument of width 32: so does the filter.
					if got := c.Policy.Evaluate(a, d); got != want {
						t.Errorf("%s: Evaluate(%#x) = %v, want %v", a, p.v, got, want)
					}

					if got := run(d); got != want {
						t.Errorf("%s: filter(%#x) = %v, want %v", a, p.v, got, want)
					}

					// The kernel ignores the upper half of an int: so does
					// the rule, by default.
					d.Args[1] = p.v | 0x1234_5678_0000_0000&^0xffffffff
					if p.v > 0xffffffff {
						continue
					}

					if got := run(d); got != want {
						t.Errorf("%s: filter(%#x, with garbage in the upper half) = %v, want %v", a, d.Args[1], got, want)
					}
				}
			}
		})
	}
}

// TestEntriesAreAnded checks that the entries of one rule all have to hold,
// and that one index may appear twice.
func TestEntriesAreAnded(t *testing.T) {
	text := argRule(entry(1, "Equal", "[3, 4]") + entry(2, "GreaterThan", "[10]") + entry(2, "LessThan", "[100]"))
	c := compileText(t, text, Target{Architectures: []string{"x86_64"}})
	nr, _ := seccomp.ArchX86_64.Syscall("fcntl")

	for _, tc := range []struct {
		cmd, arg uint64
		denied   bool
	}{
		{3, 50, true},
		{4, 11, true},
		{4, 99, true},
		{5, 50, false},
		{3, 10, false},
		{3, 100, false},
		{3, 0x1_0000_0000 + 50, false}, // argument 2 is 64 bits wide: not 50
	} {
		d := &seccomp.Data{NR: nr, Arch: seccomp.ArchX86_64.AuditArch(), Args: [6]uint64{0, tc.cmd, tc.arg}}
		want := seccomp.ActAllow

		if tc.denied {
			want = seccomp.ActErrno(1)
		}

		if got := c.Policy.Evaluate(seccomp.ArchX86_64, d); got != want {
			t.Errorf("fcntl(_, %d, %d) = %v, want %v", tc.cmd, tc.arg, got, want)
		}
	}
}

// TestWidthDefault is the point of the width table: a deny rule on the family
// of socket catches the call whose upper half is garbage, unless the author
// says width: 64.
func TestWidthDefault(t *testing.T) {
	deny := func(extra ...string) *Compiled {
		return compileText(t, `
  defaultAction: Allow
  rules:
    - syscalls: [socket]
      matchArgs:
`+entry(0, "Equal", "[AF_UNIX]", extra...)+`      action: Errno
      argError: EACCES
`, Target{Architectures: []string{"x86_64", "aarch64"}})
	}

	for _, tc := range []struct {
		name  string
		extra []string
		want  map[uint64]seccomp.Action
	}{
		{"default", nil, map[uint64]seccomp.Action{
			1: seccomp.ActErrno(13), 0x1_0000_0001: seccomp.ActErrno(13), 0xffff_ffff_0000_0001: seccomp.ActErrno(13), 2: seccomp.ActAllow,
		}},
		{"width 64", []string{"width: 64"}, map[uint64]seccomp.Action{
			1: seccomp.ActErrno(13), 0x1_0000_0001: seccomp.ActAllow, 0xffff_ffff_0000_0001: seccomp.ActAllow, 2: seccomp.ActAllow,
		}},
		{"width 32", []string{"width: 32"}, map[uint64]seccomp.Action{
			1: seccomp.ActErrno(13), 0x1_0000_0001: seccomp.ActErrno(13), 2: seccomp.ActAllow,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := deny(tc.extra...)
			run := runner(t, c.Policy)

			for _, a := range c.Arches {
				nr, _ := a.Syscall("socket")

				for v, want := range tc.want {
					d := &seccomp.Data{NR: nr, Arch: a.AuditArch(), Args: [6]uint64{v}}

					if got := c.Policy.Evaluate(a, d); got != want {
						t.Errorf("%s socket(%#x): Evaluate %v, want %v", a, v, got, want)
					}

					if got := run(d); got != want {
						t.Errorf("%s socket(%#x): filter %v, want %v", a, v, got, want)
					}
				}
			}
		})
	}

	// The lint knows the difference.
	f, err := Parse([]byte(header+`
  defaultAction: Allow
  rules:
    - name: wide-deny
      syscalls: [socket]
      matchArgs:
`+entry(0, "Equal", "[AF_UNIX]", "width: 64")+`      action: Errno
      argError: EACCES
    - name: wide-notequal
      syscalls: [socket]
      matchArgs:
`+entry(0, "NotEqual", "[AF_UNIX]", "width: 64")+`      action: Errno
      argError: EACCES
    - name: narrow
      syscalls: [fcntl]
      matchArgs:
`+entry(2, "Equal", "[1]", "width: 32")+`      action: Errno
      argError: EACCES
`), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	got := f.Documents[0].Lint(Target{Architectures: []string{"x86_64"}}).String()

	for _, want := range []string{"SP2020", "(rule wide-deny)", "SP2021", "(rule narrow)"} {
		if !strings.Contains(got, want) {
			t.Errorf("lint lacks %q:\n%s", want, got)
		}
	}

	if strings.Contains(got, "wide-notequal") {
		t.Errorf("a NotEqual deny on 64 bits is safe, yet:\n%s", got)
	}
}

// TestPerArchConstants: O_DIRECTORY is 0x10000 on x86_64 and 0x4000 on
// aarch64, where 0x10000 is O_DIRECT; one rule is two for the two ABIs.
func TestPerArchConstants(t *testing.T) {
	c := compileText(t, `
  defaultAction: Allow
  rules:
    - syscalls: [openat]
      matchArgs:
`+entry(2, "AllBitsSet", "[O_DIRECTORY]")+`      action: Errno
      argError: EACCES
`, Target{Architectures: []string{"x86_64", "aarch64"}})

	if len(c.Policy.Rules) != 2 || len(c.Policy.Rules[0].Arches) != 1 || len(c.Policy.Rules[1].Arches) != 1 {
		t.Fatalf("want one rule per architecture, got %+v", c.Policy.Rules)
	}

	for _, tc := range []struct {
		arch  seccomp.Arch
		flags uint64
		want  seccomp.Action
	}{
		{seccomp.ArchX86_64, 0x10000, seccomp.ActErrno(13)},
		{seccomp.ArchX86_64, 0x4000, seccomp.ActAllow}, // O_DIRECT there
		{seccomp.ArchAARCH64, 0x4000, seccomp.ActErrno(13)},
		{seccomp.ArchAARCH64, 0x10000, seccomp.ActAllow}, // O_DIRECT there
	} {
		nr, _ := tc.arch.Syscall("openat")
		d := &seccomp.Data{NR: nr, Arch: tc.arch.AuditArch(), Args: [6]uint64{0, 0, tc.flags}}

		if got := c.Policy.Evaluate(tc.arch, d); got != tc.want {
			t.Errorf("%s openat(flags %#x) = %v, want %v", tc.arch, tc.flags, got, tc.want)
		}
	}

	// Docker output carries the split; OCI output of two architectures
	// cannot.
	if _, err := c.Docker(); err != nil {
		t.Errorf("Docker: %v", err)
	}

	if _, err := c.OCI(); err == nil {
		t.Error("OCI of per-architecture rules should fail")
	}

	// A constant an architecture lacks is an error for the rules on it.
	f, err := Parse([]byte(header+`
  defaultAction: Allow
  rules:
    - syscalls: [mmap]
      matchArgs:
`+entry(3, "AllBitsSet", "[MAP_32BIT]")+`      action: Errno
      argError: EACCES
`), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if diags := f.Validate(Target{Architectures: []string{"x86_64"}}); diags.HasErrors() {
		t.Errorf("MAP_32BIT on x86_64: %v", diags)
	}

	diags := f.Validate(Target{Architectures: []string{"x86_64", "aarch64"}})
	if !strings.Contains(diags.String(), "MAP_32BIT is not defined on aarch64") {
		t.Errorf("want an error for aarch64, got %q", diags)
	}
}

// TestMultiplexedCalls: on i386 socket goes through socketcall, whose
// arguments are behind a pointer.
func TestMultiplexedCalls(t *testing.T) {
	rule := `
  defaultAction: Allow
  rules:
    - syscalls: [socket]
      matchArgs:
` + entry(0, "Equal", "[AF_PACKET]") + `      action: Errno
      argError: EACCES
%s`

	f, err := Parse([]byte(header+fmt.Sprintf(rule, "")), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	// The default target has every architecture, i386 included.
	diags := f.Validate(Target{})
	if !strings.Contains(diags.String(), "SP1055") || !strings.Contains(diags.String(), "socketcall") {
		t.Errorf("want SP1055 for the default target, got %q", diags)
	}

	if _, err := f.Documents[0].Compile(Target{}); err == nil {
		t.Error("compiling an unscoped conditional rule on socket for i386 should fail")
	}

	for _, target := range []Target{{Architectures: []string{"x86_64", "aarch64"}}, {Architectures: []string{"arm"}}} {
		if diags := f.Validate(target); diags.HasErrors() {
			t.Errorf("%v: %v", target.Architectures, diags)
		}
	}

	scoped, err := Parse([]byte(header+fmt.Sprintf(rule, "      architectures: [x86_64, x32, aarch64, arm, riscv64]\n")), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if diags := scoped.Validate(Target{}); diags.HasErrors() {
		t.Errorf("scoped away from i386: %v", diags)
	}

	if _, err := scoped.Documents[0].Compile(Target{}); err != nil {
		t.Errorf("scoped: %v", err)
	}

	// The table of multiplexed calls is the library's.
	for name := range i386mux.Calls {
		p := &seccomp.Policy{
			DefaultAction: seccomp.ActAllow, Arches: []seccomp.Arch{seccomp.ArchI386},
			Rules: []seccomp.Rule{{Syscall: name, Action: seccomp.ActErrno(1), Conds: []seccomp.Cond{{Arg: 1, Op: seccomp.OpEqual, Value: 1}}}},
		}

		if _, err := p.Compile(); err == nil {
			t.Errorf("the library does not reject a conditional %s rule on i386, yet the table says it multiplexes it", name)
		}
	}

	i386 := seccomp.ArchI386

	for n := range i386.Syscalls() {
		if _, ok := i386mux.Calls[n]; ok {
			continue
		}

		p := &seccomp.Policy{
			DefaultAction: seccomp.ActAllow, Arches: []seccomp.Arch{i386},
			Rules: []seccomp.Rule{{Syscall: n, Action: seccomp.ActErrno(1), Conds: []seccomp.Cond{{Arg: 1, Op: seccomp.OpEqual, Value: 1}}}},
		}

		if _, err := p.Compile(); err != nil {
			t.Errorf("the library rejects a conditional %s rule on i386, yet the table does not know it multiplexes it: %v", n, err)
		}
	}
}

// TestTooManyRules: the cross product of two entries is bounded.
func TestTooManyRules(t *testing.T) {
	vals := func(n int) string {
		var s []string
		for i := range n {
			s = append(s, fmt.Sprint(i+1))
		}

		return "[" + strings.Join(s, ", ") + "]"
	}

	f, err := Parse([]byte(header+argRule(entry(1, "Equal", vals(20)) + entry(2, "Equal", vals(20)))[1:]), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	diags := f.Validate(Target{Architectures: []string{"x86_64"}})
	if !strings.Contains(diags.String(), "SP1054") {
		t.Errorf("want SP1054, got %q", diags)
	}

	ok, _ := Parse([]byte(header+argRule(entry(1, "Equal", vals(16)) + entry(2, "Equal", vals(16)))[1:]), ParseOptions{})
	if diags := ok.Validate(Target{Architectures: []string{"x86_64"}}); diags.HasErrors() {
		t.Errorf("16 x 16 is within the limit: %v", diags)
	}
}

// TestConditionalPruning: what a conditional rule adds to a call's verdict.
func TestConditionalPruning(t *testing.T) {
	c := compileText(t, `
  defaultAction: Errno
  defaultArgError: EPERM
  rules:
    - syscalls: [read]
      action: Allow
    - syscalls: [socket]
      matchArgs:
`+entry(0, "Equal", "[AF_UNIX]")+`      action: Allow
    - syscalls: [socket]
      matchArgs:
`+entry(1, "Equal", "[SOCK_RAW]")+`      action: Errno
      argError: EPERM
    - syscalls: [socket]
      matchArgs:
`+entry(0, "Equal", "[AF_INET]")+`      action: Errno
      argError: EACCES
    - syscalls: [write]
      action: Allow
    - syscalls: [write]
      matchArgs:
`+entry(0, "Equal", "[1]")+`      action: Errno
      argError: EACCES
    - syscalls: [close]
      action: Errno
      argError: EACCES
    - syscalls: [close]
      matchArgs:
`+entry(0, "Equal", "[1]")+`      action: Allow
`, Target{Architectures: []string{"x86_64"}})

	byCall := map[string][]seccomp.Rule{}
	for _, r := range c.Policy.Rules {
		byCall[r.Syscall] = append(byCall[r.Syscall], r)
	}

	// close: the unconditional Errno beats the Allow that is conditional;
	// the Allow is dropped, and the rule that is the default... is not
	// needed either.
	if got := byCall["close"]; len(got) != 1 || len(got[0].Conds) != 0 || got[0].Action != seccomp.ActErrno(13) {
		t.Errorf("close: %+v", got)
	}

	// write: allowed except for a condition that denies it.
	if got := byCall["write"]; len(got) != 2 {
		t.Errorf("write: %+v", got)
	}

	// socket: three conditional rules; the one that repeats the default
	// action is kept because the Allow beside it is less restrictive.
	if got := byCall["socket"]; len(got) != 3 {
		t.Errorf("socket: %+v", got)
	}

	nr, _ := seccomp.ArchX86_64.Syscall("socket")
	d := func(fam, typ uint64) *seccomp.Data {
		return &seccomp.Data{NR: nr, Arch: seccomp.ArchX86_64.AuditArch(), Args: [6]uint64{fam, typ}}
	}

	// AF_UNIX allows, except SOCK_RAW (EPERM beats Allow).
	for _, tc := range []struct {
		d    *seccomp.Data
		want seccomp.Action
	}{
		{d(1, 1), seccomp.ActAllow},
		{d(1, 3), seccomp.ActErrno(1)},
		{d(2, 1), seccomp.ActErrno(13)},
		{d(10, 1), seccomp.ActErrno(1)},
	} {
		if got := c.Policy.Evaluate(seccomp.ArchX86_64, tc.d); got != tc.want {
			t.Errorf("socket%v = %v, want %v", tc.d.Args[:2], got, tc.want)
		}
	}

	if !slices.ContainsFunc(c.Sources, func(s Source) bool { return s.Index == 2 }) {
		t.Error("no compiled rule has the source of the third rule")
	}
}
