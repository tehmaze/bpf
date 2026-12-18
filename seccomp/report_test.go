package seccomp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/tehmaze/bpf"
)

// mustTable builds a syscall table or fails the test.
func mustTable(t testing.TB, tables map[Arch]map[string]int32) *SyscallTable {
	t.Helper()
	tbl, err := NewSyscallTable(tables)
	if err != nil {
		t.Fatal(err)
	}
	return tbl
}

// mustReport compiles p and checks that CompileWith gives the same program.
func mustReport(t testing.TB, p *Policy, opts CompileOptions) *Report {
	t.Helper()
	prog, rep, err := p.CompileReport(opts)
	if err != nil {
		t.Fatalf("CompileReport: %v", err)
	}
	want, err := p.CompileWith(opts)
	if err != nil {
		t.Fatalf("CompileWith: %v", err)
	}
	if !slices.Equal(prog, want) {
		t.Fatal("CompileReport and CompileWith return different programs")
	}
	return rep
}

func TestReportLayout(t *testing.T) {
	small := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64}, Rules: []Rule{{Syscall: "read", Action: ActAllow}}}
	for _, l := range []Layout{LayoutTree, LayoutCompact} {
		if got := mustReport(t, small, CompileOptions{Layout: l}).Layout; got != l {
			t.Errorf("small policy with %v: layout %v", l, got)
		}
	}

	// Syscalls that stand alone cost the binary search two comparisons each,
	// the compact layout one.
	names := map[string]int32{}
	big := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64}}
	for i := range 2000 {
		name := fmt.Sprintf("s%d", i)
		names[name] = int32(2 * i)
		big.Rules = append(big.Rules, Rule{Syscall: name, Action: ActAllow})
	}
	opts := CompileOptions{Syscalls: mustTable(t, map[Arch]map[string]int32{ArchX86_64: names}), NoOptimize: true}
	if _, err := big.CompileWith(CompileOptions{Syscalls: opts.Syscalls, NoOptimize: true, Layout: LayoutTree}); err != nil {
		t.Fatal(err)
	}
	rep := mustReport(t, big, opts)
	if rep.Layout != LayoutCompact {
		t.Errorf("big policy: layout %v, want fallback to compact", rep.Layout)
	}
}

func TestReportError(t *testing.T) {
	p := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64}, Rules: []Rule{{Syscall: "bogus", Action: ActAllow}}}
	prog, rep, err := p.CompileReport(CompileOptions{UnresolvedSyscalls: UnresolvedError})
	if !errors.Is(err, ErrUnknownSyscall) || prog != nil || rep != nil {
		t.Errorf("got %v, %v, %v", prog, rep, err)
	}
	_, rep, err = (&Policy{}).CompileReport(CompileOptions{})
	if err == nil || rep != nil {
		t.Errorf("empty policy: %v, %v", rep, err)
	}
}

func TestReportSkipped(t *testing.T) {
	two := []Arch{ArchX86_64, ArchAARCH64}
	tbl := mustTable(t, map[Arch]map[string]int32{ArchX86_64: {"read": 0, "write": 1}, ArchI386: {"read": 3}})
	tests := []struct {
		name  string
		p     *Policy
		opts  CompileOptions
		items []SkippedRule
	}{
		{
			name:  "open has no number on aarch64",
			p:     &Policy{Arches: two, Rules: []Rule{{Syscall: "read", Action: ActAllow}, {Syscall: "open", Action: ActAllow}}},
			items: []SkippedRule{{1, "open", ArchAARCH64}},
		},
		{
			name: "rule scoped to x86_64",
			p:    &Policy{Arches: two, Rules: []Rule{{Syscall: "open", Action: ActAllow, Arches: []Arch{ArchX86_64}}}},
		},
		{
			name:  "unknown everywhere, in policy order",
			p:     &Policy{Arches: []Arch{ArchAARCH64, ArchX86_64}, Rules: []Rule{{Syscall: "nope", Action: ActAllow}, {Syscall: "read", Action: ActAllow}, {Syscall: "nope2", Action: ActAllow}}},
			items: []SkippedRule{{0, "nope", ArchAARCH64}, {0, "nope", ArchX86_64}, {2, "nope2", ArchAARCH64}, {2, "nope2", ArchX86_64}},
		},
		{
			name:  "custom table without write on i386",
			p:     &Policy{Arches: []Arch{ArchX86_64, ArchI386}, Rules: []Rule{{Syscall: "write", Action: ActAllow}}},
			opts:  CompileOptions{Syscalls: tbl},
			items: []SkippedRule{{0, "write", ArchI386}},
		},
		{
			name: "multiplexed call without a direct number is not skipped",
			p:    &Policy{Arches: []Arch{ArchI386}, Rules: []Rule{{Syscall: "socket", Action: ActAllow}}},
			opts: CompileOptions{Syscalls: tbl},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.p.DefaultAction = ActErrno(1)
			rep := mustReport(t, tt.p, tt.opts)
			if !slices.Equal(rep.Skipped, tt.items) {
				t.Errorf("Skipped = %+v, want %+v", rep.Skipped, tt.items)
			}
		})
	}
}

func TestReportDuplicatesShadowed(t *testing.T) {
	const x, i = ArchX86_64, ArchI386
	eq := func(arg uint8, v uint64) []Cond { return []Cond{{Arg: arg, Op: OpEqual, Value: v}} }
	socketNR, ok := ArchI386.Syscall("socket")
	if !ok {
		t.Fatal("no socket on i386")
	}
	tests := []struct {
		name       string
		arches     []Arch
		rules      []Rule
		opts       CompileOptions
		duplicates []RulePair
		shadowed   []RulePair
	}{
		{
			name:       "same rule twice",
			arches:     []Arch{x},
			rules:      []Rule{{Syscall: "read", Action: ActAllow}, {Syscall: "read", Action: ActAllow}},
			duplicates: []RulePair{{1, 0, x, 0}},
		},
		{
			name:   "three equal rules are kept once",
			arches: []Arch{x},
			rules: []Rule{
				{Syscall: "read", Action: ActAllow, Conds: eq(0, 1)}, {Syscall: "read", Action: ActAllow, Conds: eq(0, 1)},
				{Syscall: "read", Action: ActAllow, Conds: eq(0, 1)},
			},
			duplicates: []RulePair{{1, 0, x, 0}, {2, 0, x, 0}},
		},
		{
			name:   "other syscalls, actions and conditions are not duplicates",
			arches: []Arch{x},
			rules: []Rule{
				{Syscall: "write", Action: ActAllow}, {Syscall: "write", Action: ActErrno(1), Conds: eq(0, 1)},
				{Syscall: "read", Action: ActAllow, Conds: eq(0, 1)}, {Syscall: "read", Action: ActAllow, Conds: eq(1, 1)},
				{Syscall: "read", Action: ActAllow, Conds: []Cond{{Arg: 0, Op: OpNotEqual, Value: 1}}},
			},
		},
		{
			name:   "aliases of one number meet",
			arches: []Arch{x},
			rules:  []Rule{{Syscall: "read", Action: ActAllow}, {Syscall: "read", Action: ActAllow}},
			opts:   CompileOptions{Syscalls: mustTable(t, map[Arch]map[string]int32{x: {"read": 5, "rd": 5}})},
			duplicates: []RulePair{
				{1, 0, x, 5},
			},
		},
		{
			name:     "same conditions, less restrictive action",
			arches:   []Arch{x},
			rules:    []Rule{{Syscall: "read", Action: ActAllow, Conds: eq(0, 1)}, {Syscall: "read", Action: ActErrno(1), Conds: eq(0, 1)}},
			shadowed: []RulePair{{0, 1, x, 0}},
		},
		{
			name:     "unconditional rules, less restrictive action",
			arches:   []Arch{x},
			rules:    []Rule{{Syscall: "read", Action: ActAllow}, {Syscall: "read", Action: ActErrno(1)}},
			shadowed: []RulePair{{0, 1, x, 0}},
		},
		{
			name:     "errno values order within the class",
			arches:   []Arch{x},
			rules:    []Rule{{Syscall: "read", Action: ActErrno(13)}, {Syscall: "read", Action: ActErrno(1)}},
			shadowed: []RulePair{{0, 1, x, 0}},
		},
		{
			name:     "unconditional rule beats a conditional one",
			arches:   []Arch{x},
			rules:    []Rule{{Syscall: "read", Action: ActAllow, Conds: eq(0, 1)}, {Syscall: "read", Action: ActErrno(1)}},
			shadowed: []RulePair{{0, 1, x, 0}},
		},
		{
			name:     "unconditional rule of the same action covers a conditional one",
			arches:   []Arch{x},
			rules:    []Rule{{Syscall: "read", Action: ActAllow, Conds: eq(0, 1)}, {Syscall: "read", Action: ActAllow}},
			shadowed: []RulePair{{0, 1, x, 0}},
		},
		{
			name:   "conditional rule beats an unconditional less restrictive one",
			arches: []Arch{x},
			rules:  []Rule{{Syscall: "read", Action: ActAllow}, {Syscall: "read", Action: ActErrno(1), Conds: eq(0, 1)}},
		},
		{
			name:   "different conditions do not shadow",
			arches: []Arch{x},
			rules:  []Rule{{Syscall: "read", Action: ActAllow, Conds: eq(0, 1)}, {Syscall: "read", Action: ActErrno(1), Conds: eq(0, 2)}},
		},
		{
			name:   "the winner is the most restrictive, unconditional first",
			arches: []Arch{x},
			rules: []Rule{
				{Syscall: "read", Action: ActAllow, Conds: eq(0, 1)}, {Syscall: "read", Action: ActErrno(1), Conds: eq(0, 1)},
				{Syscall: "read", Action: ActErrno(1)}, {Syscall: "read", Action: ActErrno(1)},
			},
			shadowed: []RulePair{{0, 2, x, 0}, {1, 2, x, 0}},
			// Rule 3 repeats rule 2, which is not shadowed.
			duplicates: []RulePair{{3, 2, x, 0}},
		},
		{
			name:     "a duplicate of a shadowed rule is shadowed, not a duplicate",
			arches:   []Arch{x},
			rules:    []Rule{{Syscall: "read", Action: ActAllow}, {Syscall: "read", Action: ActAllow}, {Syscall: "read", Action: ActKillThread}},
			shadowed: []RulePair{{0, 2, x, 0}, {1, 2, x, 0}},
		},
		{
			name:   "width 32 and 64 bit values equal on i386 only",
			arches: []Arch{x, i},
			rules: []Rule{
				{Syscall: "read", Action: ActAllow, Conds: eq(0, 1<<32|5)},
				{Syscall: "read", Action: ActAllow, Conds: eq(0, 5)},
			},
			duplicates: []RulePair{{1, 0, i, 3}},
		},
		{
			name:   "width 32 condition equals the plain one on i386 only",
			arches: []Arch{x, i},
			rules: []Rule{
				{Syscall: "read", Action: ActAllow, Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 5, Width: 32}}},
				{Syscall: "read", Action: ActAllow, Conds: eq(0, 5)},
			},
			duplicates: []RulePair{{1, 0, i, 3}},
		},
		{
			name:   "width 32 values that differ above bit 31 are equal on x86_64",
			arches: []Arch{x},
			rules: []Rule{
				{Syscall: "read", Action: ActAllow, Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 1<<32 | 5, Width: 32}}},
				{Syscall: "read", Action: ActAllow, Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 2<<32 | 5, Width: 32}}},
			},
			duplicates: []RulePair{{1, 0, x, 0}},
		},
		{
			name:   "masked datum bits outside the mask do not count",
			arches: []Arch{x},
			rules: []Rule{
				{Syscall: "read", Action: ActAllow, Conds: []Cond{{Arg: 0, Op: OpMaskedEqual, Value: 0xf0, ValueTwo: 0x10}}},
				{Syscall: "read", Action: ActAllow, Conds: []Cond{{Arg: 0, Op: OpMaskedEqual, Value: 0xf0, ValueTwo: 0x1f}}},
			},
			duplicates: []RulePair{{1, 0, x, 0}},
		},
		{
			name:   "per-rule architectures",
			arches: []Arch{x, i},
			rules: []Rule{
				{Syscall: "read", Action: ActAllow},
				{Syscall: "read", Action: ActAllow, Arches: []Arch{i}},
				{Syscall: "write", Action: ActAllow, Arches: []Arch{x}},
				{Syscall: "write", Action: ActAllow, Arches: []Arch{i}},
			},
			duplicates: []RulePair{{1, 0, i, 3}},
		},
		{
			name:   "architecture order of the policy",
			arches: []Arch{i, x},
			rules:  []Rule{{Syscall: "read", Action: ActAllow}, {Syscall: "read", Action: ActAllow}},
			duplicates: []RulePair{
				{1, 0, i, 3}, {1, 0, x, 0},
			},
		},
		{
			name:   "a multiplexed call is not a duplicate of itself",
			arches: []Arch{i},
			rules:  []Rule{{Syscall: "socket", Action: ActAllow}},
		},
		{
			name:       "multiplexed call twice: the multiplexer and the direct call",
			arches:     []Arch{i},
			rules:      []Rule{{Syscall: "socket", Action: ActAllow}, {Syscall: "socket", Action: ActAllow}},
			duplicates: []RulePair{{1, 0, i, i386Socketcall}, {1, 0, i, uint32(socketNR)}},
		},
		{
			name:     "an unconditional socketcall rule shadows the multiplexer entry only",
			arches:   []Arch{i},
			rules:    []Rule{{Syscall: "socket", Action: ActAllow}, {Syscall: "socketcall", Action: ActErrno(1)}},
			shadowed: []RulePair{{0, 1, i, i386Socketcall}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &Policy{DefaultAction: ActKillProcess, Arches: tt.arches, Rules: tt.rules}
			tt.opts.Multiplexed = MultiplexLibseccomp
			rep := mustReport(t, p, tt.opts)
			if !slices.Equal(rep.Duplicates, tt.duplicates) {
				t.Errorf("Duplicates = %+v, want %+v", rep.Duplicates, tt.duplicates)
			}
			if !slices.Equal(rep.Shadowed, tt.shadowed) {
				t.Errorf("Shadowed = %+v, want %+v", rep.Shadowed, tt.shadowed)
			}
		})
	}
}

// TestReportDowngrade checks that rules are compared by the action they get
// on the target kernel, and that their indexes stay those of the caller.
func TestReportDowngrade(t *testing.T) {
	p := &Policy{
		DefaultAction: ActErrno(1),
		Arches:        []Arch{ArchX86_64},
		Rules:         []Rule{{Syscall: "read", Action: ActLog}, {Syscall: "read", Action: ActNotify}, {Syscall: "read", Action: ActKillThread}},
	}
	opts := CompileOptions{Kernel: bpf.KernelVersion{Major: 4, Minor: 13}, ActionFallback: FallbackDowngrade}
	rep := mustReport(t, p, opts)
	// Log and notify both become kill-thread there.
	want := []RulePair{{1, 0, ArchX86_64, 0}, {2, 0, ArchX86_64, 0}}
	if !slices.Equal(rep.Duplicates, want) {
		t.Errorf("Duplicates = %+v, want %+v", rep.Duplicates, want)
	}
	if len(rep.Shadowed) != 0 {
		t.Errorf("Shadowed = %+v", rep.Shadowed)
	}
}

// numberCheck compares the report's idea of the unknown numbers with
// EvaluateWith: every range edge answers with the unknown action, and so does
// no number just outside, where the policy never returns it.
func numberCheck(t *testing.T, p *Policy, opts CompileOptions, rep *Report, want []NumberRange) {
	t.Helper()
	if !slices.Equal(rep.Unknown, want) {
		t.Fatalf("Unknown = %+v, want %+v", rep.Unknown, want)
	}
	unknown := opts.unknownAction()
	eval := func(a Arch, nr uint32) Action {
		got, err := p.EvaluateWith(a, &Data{NR: int32(nr)}, opts)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	for _, r := range rep.Unknown {
		in := []uint32{r.First, r.Last, r.First + (r.Last-r.First)/2}
		for _, nr := range in {
			if got := eval(r.Arch, nr); got != unknown {
				t.Errorf("%v number %#x in %+v: %v, want %v", r.Arch, nr, r, got, unknown)
			}
		}
		var out []uint32
		if r.First > 0 {
			out = append(out, r.First-1)
		}
		if r.Last < 0xffffffff {
			out = append(out, r.Last+1)
		}
		for _, nr := range out {
			if slices.ContainsFunc(rep.Unknown, func(o NumberRange) bool {
				return o.Arch.AuditArch() == r.Arch.AuditArch() && nr >= o.First && nr <= o.Last
			}) {
				continue
			}
			if got := eval(r.Arch, nr); got == unknown {
				t.Errorf("%v number %#x outside %+v: %v", r.Arch, nr, r, got)
			}
		}
	}
}

func TestReportUnknownErrno(t *testing.T) {
	rules := []Rule{{Syscall: "read", Action: ActAllow}, {Syscall: "write", Action: ActAllow}, {Syscall: "openat", Action: ActAllow}}
	const openat = 257
	t.Run("x86_64 allow list", func(t *testing.T) {
		p := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64}, Rules: rules}
		opts := CompileOptions{UnknownSyscalls: UnknownSyscallsErrno}
		rep := mustReport(t, p, opts)
		numberCheck(t, p, opts, rep, []NumberRange{
			{ArchX86_64, openat + 1, X32SyscallBit - 1},
			{ArchX86_64, 0x80000000, 0xbfffffff},
		})
		if len(rep.Stubbed) != 0 {
			t.Errorf("Stubbed = %+v", rep.Stubbed)
		}
	})
	t.Run("x86_64 and x32", func(t *testing.T) {
		p := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64, ArchX32}, Rules: rules}
		opts := CompileOptions{UnknownSyscalls: UnknownSyscallsErrno, UnknownSyscallErrno: 99}
		rep := mustReport(t, p, opts)
		x32Last := uint32(X32SyscallBit | 0x101)
		if nr, _ := ArchX32.Syscall("openat"); uint32(nr) != x32Last {
			t.Fatalf("openat on x32 is %#x", nr)
		}
		numberCheck(t, p, opts, rep, []NumberRange{
			{ArchX86_64, openat + 1, X32SyscallBit - 1},
			{ArchX86_64, 0x80000000, 0xbfffffff},
			{ArchX32, x32Last + 1, 0x7fffffff},
			{ArchX32, 0xc0000000, 0xffffffff},
		})
	})
	t.Run("x32 only", func(t *testing.T) {
		p := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchX32}, Rules: rules}
		opts := CompileOptions{UnknownSyscalls: UnknownSyscallsErrno}
		rep := mustReport(t, p, opts)
		numberCheck(t, p, opts, rep, []NumberRange{
			{ArchX32, X32SyscallBit | 0x102, 0x7fffffff},
			{ArchX32, 0xc0000000, 0xffffffff},
		})
	})
	t.Run("another architecture", func(t *testing.T) {
		p := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchAARCH64, ArchX86_64}, Rules: rules[:2]}
		opts := CompileOptions{UnknownSyscalls: UnknownSyscallsErrno}
		rep := mustReport(t, p, opts)
		a64, _ := ArchAARCH64.Syscall("write")
		numberCheck(t, p, opts, rep, []NumberRange{
			{ArchAARCH64, uint32(a64) + 1, 0xffffffff},
			{ArchX86_64, 2, X32SyscallBit - 1},
			{ArchX86_64, 0x80000000, 0xbfffffff},
		})
	})
	t.Run("nothing when the default allows or already is the errno", func(t *testing.T) {
		for _, def := range []Action{ActAllow, ActLog, ActTrace(1), ActErrno(38)} {
			p := &Policy{DefaultAction: def, Arches: []Arch{ArchX86_64}, Rules: rules}
			rep := mustReport(t, p, CompileOptions{UnknownSyscalls: UnknownSyscallsErrno})
			if rep.Unknown != nil {
				t.Errorf("default %v: Unknown = %+v", def, rep.Unknown)
			}
		}
		p := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64}, Rules: rules}
		if rep := mustReport(t, p, CompileOptions{}); rep.Unknown != nil {
			t.Errorf("mode off: Unknown = %+v", rep.Unknown)
		}
	})
}

func TestReportStubbed(t *testing.T) {
	t.Run("call newer than the target kernel", func(t *testing.T) {
		p := &Policy{
			DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64},
			Rules: []Rule{{Syscall: "read", Action: ActAllow}, {Syscall: "openat", Action: ActAllow}, {Syscall: "openat2", Action: ActAllow}, {Syscall: "clone3", Action: ActAllow}},
		}
		opts := CompileOptions{UnknownSyscalls: UnknownSyscallsErrno, Kernel: bpf.KernelVersion{Major: 5, Minor: 0}}
		rep := mustReport(t, p, opts)
		want := []StubbedRule{{2, "openat2", ArchX86_64, 437}, {3, "clone3", ArchX86_64, 435}}
		if !slices.Equal(rep.Stubbed, want) {
			t.Errorf("Stubbed = %+v, want %+v", rep.Stubbed, want)
		}
		for _, s := range rep.Stubbed {
			d := Data{NR: int32(s.Number)}
			got, err := p.EvaluateWith(s.Arch, &d, opts)
			if err != nil || got != ActErrno(38) {
				t.Errorf("%+v: %v, %v", s, got, err)
			}
		}
		// Without the target, the rules set the limit and nothing is stubbed.
		opts.Kernel = bpf.KernelVersion{}
		if rep := mustReport(t, p, opts); rep.Stubbed != nil {
			t.Errorf("latest kernel: Stubbed = %+v", rep.Stubbed)
		}
	})
	t.Run("multiplexer above the limit on i386", func(t *testing.T) {
		tbl := mustTable(t, map[Arch]map[string]int32{ArchI386: {"read": 3, "close": 6, "socketcall": 102}})
		p := &Policy{
			DefaultAction: ActErrno(1), Arches: []Arch{ArchI386},
			Rules: []Rule{{Syscall: "read", Action: ActAllow}, {Syscall: "socket", Action: ActAllow}, {Syscall: "close", Action: ActAllow}},
		}
		opts := CompileOptions{UnknownSyscalls: UnknownSyscallsErrno, Syscalls: tbl}
		rep := mustReport(t, p, opts)
		want := []StubbedRule{{1, "socket", ArchI386, i386Socketcall}}
		if !slices.Equal(rep.Stubbed, want) {
			t.Errorf("Stubbed = %+v, want %+v", rep.Stubbed, want)
		}
		numberCheck(t, p, opts, rep, []NumberRange{{ArchI386, 7, 0xffffffff}})
	})
}

func TestReportUnknownNotInTable(t *testing.T) {
	tbl := mustTable(t, map[Arch]map[string]int32{
		ArchX86_64: {"read": 0, "write": 1, "open": 2, "close": 5},
		ArchX32:    {"read": X32SyscallBit, "close": X32SyscallBit | 3},
		ArchI386:   {"read": 3},
		ArchARM:    {},
	})
	rules := []Rule{{Syscall: "read", Action: ActAllow}, {Syscall: "write", Action: ActAllow}}
	t.Run("holes and tail, x86_64 only leaves -1 alone", func(t *testing.T) {
		p := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64}, Rules: rules}
		opts := CompileOptions{UnknownSyscalls: UnknownSyscallsNotInTable, Syscalls: tbl}
		rep := mustReport(t, p, opts)
		numberCheck(t, p, opts, rep, []NumberRange{{ArchX86_64, 3, 4}, {ArchX86_64, 6, X32SyscallBit - 1}})
		if got, err := p.EvaluateWith(ArchX86_64, &Data{NR: -1}, opts); err != nil || got != ActErrno(1) {
			t.Errorf("number -1: %v, %v", got, err)
		}
	})
	t.Run("with x32", func(t *testing.T) {
		p := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64, ArchX32}, Rules: rules}
		opts := CompileOptions{UnknownSyscalls: UnknownSyscallsNotInTable, Syscalls: tbl, UnknownSyscallErrno: 7}
		rep := mustReport(t, p, opts)
		numberCheck(t, p, opts, rep, []NumberRange{
			{ArchX86_64, 3, 4}, {ArchX86_64, 6, X32SyscallBit - 1},
			{ArchX32, X32SyscallBit | 1, X32SyscallBit | 2}, {ArchX32, X32SyscallBit | 4, 0xffffffff},
		})
	})
	t.Run("a multiplexer number counts as known", func(t *testing.T) {
		p := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchI386}, Rules: []Rule{{Syscall: "read", Action: ActAllow}, {Syscall: "socket", Action: ActAllow}}}
		opts := CompileOptions{UnknownSyscalls: UnknownSyscallsNotInTable, Syscalls: tbl}
		rep := mustReport(t, p, opts)
		numberCheck(t, p, opts, rep, []NumberRange{{ArchI386, 0, 2}, {ArchI386, 4, i386Socketcall - 1}, {ArchI386, i386Socketcall + 1, 0xffffffff}})
	})
	t.Run("an architecture without entries is unknown throughout", func(t *testing.T) {
		p := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchARM}, Rules: rules}
		opts := CompileOptions{UnknownSyscalls: UnknownSyscallsNotInTable, Syscalls: tbl}
		rep := mustReport(t, p, opts)
		numberCheck(t, p, opts, rep, []NumberRange{{ArchARM, 0, 0xffffffff}})
	})
	t.Run("no ranges when the default is the errno", func(t *testing.T) {
		p := &Policy{DefaultAction: ActErrno(38), Arches: []Arch{ArchX86_64}, Rules: rules}
		rep := mustReport(t, p, CompileOptions{UnknownSyscalls: UnknownSyscallsNotInTable, Syscalls: tbl})
		if rep.Unknown != nil {
			t.Errorf("Unknown = %+v", rep.Unknown)
		}
	})
	t.Run("built-in table", func(t *testing.T) {
		p := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchAARCH64}, Rules: rules[:1]}
		opts := CompileOptions{UnknownSyscalls: UnknownSyscallsNotInTable}
		rep := mustReport(t, p, opts)
		if len(rep.Unknown) == 0 {
			t.Fatal("no unknown numbers")
		}
		numberCheck(t, p, opts, rep, rep.Unknown)
		if r := rep.Unknown[len(rep.Unknown)-1]; r.Last != 0xffffffff {
			t.Errorf("last range %+v does not reach the end", r)
		}
	})
}

// reportCase builds a random policy and options, as fuzzCheckTable does.
func reportCase(rng *rand.Rand, big bool) (*Policy, CompileOptions) {
	p := randomPolicy(rng)
	for i := range p.Rules {
		for j := range p.Rules[i].Conds {
			p.Rules[i].Conds[j].Width = []uint8{0, 0, 32, 64}[rng.IntN(4)]
		}
		if rng.IntN(4) == 0 {
			p.Rules[i].Arches = slices.DeleteFunc(slices.Clone(p.Arches), func(Arch) bool { return rng.IntN(2) == 0 })
		}
		// Repeat rules now and then, so that duplicates and shadowed rules
		// are common.
		if rng.IntN(3) == 0 {
			r := p.Rules[i]
			if rng.IntN(2) == 0 {
				r.Action = []Action{ActKillProcess, ActErrno(1), ActAllow}[rng.IntN(3)]
			}
			if rng.IntN(3) == 0 {
				r.Conds = nil
			}
			p.Rules = append(p.Rules, r)
		}
	}
	var order binary.ByteOrder = binary.LittleEndian
	if big {
		order = binary.BigEndian
	}
	opts := randomOptions(rng, order)
	opts.UnknownSyscalls = []UnknownSyscallMode{UnknownSyscallsDefault, UnknownSyscallsErrno, UnknownSyscallsNotInTable}[rng.IntN(3)]
	if rng.IntN(3) == 0 {
		opts.Syscalls = randomTable(rng)
	}
	if rng.IntN(5) == 0 {
		opts.NoOptimize = true
	}
	return p, opts
}

// withoutRules returns p without the rules for which drop reports true on
// every architecture and number the rule resolves to.
func withoutRules(p *Policy, opts CompileOptions, listed map[[3]uint32]bool) *Policy {
	q := *p
	q.Rules = nil
	for i, r := range p.Rules {
		drop, any := true, false
		for _, a := range p.Arches {
			for _, tg := range ruleTargets(a, r, opts.Syscalls) {
				any = true
				if !listed[[3]uint32{uint32(i), uint32(a), tg.nr}] {
					drop = false
				}
			}
		}
		if !drop || !any {
			q.Rules = append(q.Rules, r)
		}
	}
	return &q
}

func reportCheck(t *testing.T, seed1, seed2 uint64, big bool) {
	rng := rand.New(rand.NewPCG(seed1, seed2))
	p, opts := reportCase(rng, big)
	prog, rep, err := p.CompileReport(opts)
	want, wantErr := p.CompileWith(opts)
	if (err == nil) != (wantErr == nil) {
		t.Fatalf("policy %+v opts %+v: CompileReport error %v, CompileWith error %v", p, opts, err, wantErr)
	}
	if err != nil {
		if rep != nil || prog != nil || err.Error() != wantErr.Error() {
			t.Fatalf("policy %+v opts %+v: got %v, %v, %v; want error %v", p, opts, prog, rep, err, wantErr)
		}
		return
	}
	if !slices.Equal(prog, want) {
		t.Fatalf("policy %+v opts %+v: programs differ", p, opts)
	}

	// Shape of the lists.
	archPos := func(a Arch) int { return slices.Index(p.Arches, a) }
	for _, s := range [][]RulePair{rep.Duplicates, rep.Shadowed} {
		for k, x := range s {
			if x.Rule == x.Other || archPos(x.Arch) < 0 || x.Rule >= len(p.Rules) || x.Other >= len(p.Rules) {
				t.Fatalf("policy %+v: bad pair %+v", p, x)
			}
			if k > 0 && (s[k-1].Rule > x.Rule || s[k-1].Rule == x.Rule && archPos(s[k-1].Arch) > archPos(x.Arch)) {
				t.Fatalf("policy %+v: pairs not sorted: %+v", p, s)
			}
		}
	}
	for _, x := range rep.Duplicates {
		if x.Other > x.Rule {
			t.Fatalf("policy %+v: duplicate %+v of a later rule", p, x)
		}
	}
	for _, r := range rep.Unknown {
		if r.First > r.Last {
			t.Fatalf("empty range %+v", r)
		}
		for _, nr := range []uint32{r.First, r.Last} {
			got, err := p.EvaluateWith(r.Arch, &Data{NR: int32(nr)}, opts)
			if err != nil || got != opts.unknownAction() {
				t.Fatalf("policy %+v opts %+v: number %#x of %+v: %v, %v", p, opts, nr, r, got, err)
			}
		}
	}

	// Without the listed rules the program does the same.
	set := func(lists ...[]RulePair) map[[3]uint32]bool {
		m := map[[3]uint32]bool{}
		for _, l := range lists {
			for _, x := range l {
				m[[3]uint32{uint32(x.Rule), uint32(x.Arch), x.Number}] = true
			}
		}
		return m
	}
	rp, err := p.forTarget(opts)
	if err != nil {
		t.Fatal(err)
	}
	// The report is about the policy after the action fallback; remove from
	// that one so that rules compare as the compiler saw them.
	for name, q := range map[string]*Policy{
		"duplicates":        withoutRules(rp, opts, set(rep.Duplicates)),
		"duplicates+shadow": withoutRules(rp, opts, set(rep.Duplicates, rep.Shadowed)),
	} {
		got, err := q.CompileWith(opts)
		if err != nil {
			t.Fatalf("policy %+v opts %+v: without %s: %v", p, opts, name, err)
		}
		if name == "duplicates" && !slices.Equal(got, prog) {
			t.Fatalf("policy %+v opts %+v: dropping the duplicates changes the program", p, opts)
		}
		vm, err := NewFilter(prog, opts.ByteOrder)
		if err != nil {
			t.Fatal(err)
		}
		vq, err := NewFilter(got, opts.ByteOrder)
		if err != nil {
			t.Fatal(err)
		}
		for range 48 {
			arch, d := randomCall(rng, p)
			if names := p.Rules; len(names) > 0 && rng.IntN(3) == 0 {
				if nr, ok := opts.Syscalls.Number(arch, names[rng.IntN(len(names))].Syscall); ok {
					d.NR = nr
				}
			}
			a, err := vm.Run(&d)
			if err != nil {
				t.Fatal(err)
			}
			b, err := vq.Run(&d)
			if err != nil {
				t.Fatal(err)
			}
			if a != b {
				t.Fatalf("policy %+v opts %+v\nreport %+v\nwithout %s: arch %v call %+v: %v, then %v", p, opts, rep, name, arch, d, Action(a), Action(b))
			}
		}
	}
}

func TestReportRandom(t *testing.T) {
	for i := range uint64(400) {
		reportCheck(t, i, i*17+3, i%2 == 0)
	}
}

// FuzzCompileReport checks that CompileReport agrees with CompileWith and
// that dropping the rules it lists does not change the filter.
func FuzzCompileReport(f *testing.F) {
	f.Add(uint64(1), uint64(2), false)
	f.Add(uint64(99), uint64(7), true)
	f.Fuzz(func(t *testing.T, s1, s2 uint64, big bool) { reportCheck(t, s1, s2, big) })
}

// Sanity check that the generator reaches every list of the report.
func TestReportRandomCoverage(t *testing.T) {
	var dup, shadow, skip, stub, unknown int
	for i := range uint64(400) {
		rng := rand.New(rand.NewPCG(i, i*17+3))
		p, opts := reportCase(rng, i%2 == 0)
		_, rep, err := p.CompileReport(opts)
		if err != nil {
			continue
		}
		dup += len(rep.Duplicates)
		shadow += len(rep.Shadowed)
		skip += len(rep.Skipped)
		stub += len(rep.Stubbed)
		unknown += len(rep.Unknown)
	}
	for name, n := range map[string]int{"duplicates": dup, "shadowed": shadow, "skipped": skip, "stubbed": stub, "unknown": unknown} {
		if n == 0 {
			t.Errorf("random policies never produce %s", name)
		}
	}
}
