package seccomp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/tehmaze/bpf/cbpf"
)

// builtinMap copies the built-in table of a into a map.
func builtinMap(a Arch) map[string]int32 {
	m := map[string]int32{}
	for n, nr := range a.Syscalls() {
		m[n] = nr
	}
	return m
}

func TestSyscallTableRoundTrip(t *testing.T) {
	in := map[Arch]map[string]int32{}
	for _, a := range Arches() {
		in[a] = builtinMap(a)
	}
	tbl, err := NewSyscallTable(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range Arches() {
		t.Run(a.String(), func(t *testing.T) {
			if len(in[a]) == 0 {
				t.Fatal("empty built-in table")
			}
			var got, want []string
			for n, nr := range tbl.All(a) {
				got = append(got, fmt.Sprint(n, nr))
			}
			for n, nr := range DefaultSyscalls().All(a) {
				want = append(want, fmt.Sprint(n, nr))
			}
			if !slices.Equal(got, want) {
				t.Fatalf("All differs from the built-in table")
			}
			for n, nr := range in[a] {
				if g, ok := tbl.Number(a, n); !ok || g != nr {
					t.Fatalf("Number(%q) = %d, %v; want %d", n, g, ok, nr)
				}
				wn, _ := a.SyscallName(nr)
				if g, ok := tbl.Name(a, nr); !ok || g != wn {
					t.Fatalf("Name(%d) = %q, %v; want %q", nr, g, ok, wn)
				}
			}
			max1, ok1 := tbl.Max(a)
			max2, ok2 := DefaultSyscalls().Max(a)
			if max1 != max2 || !ok1 || !ok2 {
				t.Fatalf("Max = %d, %v; built-in %d, %v", max1, ok1, max2, ok2)
			}
		})
	}
}

func TestNewSyscallTableInvalid(t *testing.T) {
	tests := []struct {
		name string
		in   map[Arch]map[string]int32
		want string
	}{
		{"unknown arch", map[Arch]map[string]int32{Arch(0x1234): {"a": 1}}, "Arch(0x1234)"},
		{"empty name", map[Arch]map[string]int32{ArchI386: {"": 1}}, "empty system call name"},
		{"negative", map[Arch]map[string]int32{ArchAARCH64: {"neg": -1}}, `"neg"`},
		{"x32 without bit", map[Arch]map[string]int32{ArchX32: {"nobit": 5}}, `"nobit"`},
		{"x86_64 with bit", map[Arch]map[string]int32{ArchX86_64: {"withbit": X32SyscallBit | 5}}, `"withbit"`},
		{"i386 with bit", map[Arch]map[string]int32{ArchI386: {"withbit": X32SyscallBit}}, `"withbit"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewSyscallTable(tt.in)
			if !errors.Is(err, ErrInvalidSyscallTable) {
				t.Fatalf("err = %v, want ErrInvalidSyscallTable", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %q, want it to contain %q", err, tt.want)
			}
		})
	}
	// An architecture is named in the error.
	_, err := NewSyscallTable(map[Arch]map[string]int32{ArchARM: {"x": -5}})
	if err == nil || !strings.Contains(err.Error(), "arm") {
		t.Errorf("err = %v, want it to name arm", err)
	}
	// Accepted: empty input, empty arch table, ARM private calls, aliases.
	for _, in := range []map[Arch]map[string]int32{
		nil,
		{ArchX86_64: {}},
		{ArchARM: {"set_tls": 0xf0005}},
		{ArchX32: {"a": X32SyscallBit | 1, "b": X32SyscallBit | 1}},
	} {
		if _, err := NewSyscallTable(in); err != nil {
			t.Errorf("%v: %v", in, err)
		}
	}
}

func TestSyscallTableLookups(t *testing.T) {
	in := map[Arch]map[string]int32{
		ArchX86_64: {"zeta": 7, "alpha": 7, "mid": 3, "high": 900},
	}
	tbl, err := NewSyscallTable(in)
	if err != nil {
		t.Fatal(err)
	}
	// The table is a copy.
	in[ArchX86_64]["late"] = 1000
	delete(in[ArchX86_64], "high")
	if _, ok := tbl.Number(ArchX86_64, "late"); ok {
		t.Error("table sees a later change of its input")
	}
	if nr, ok := tbl.Number(ArchX86_64, "high"); !ok || nr != 900 {
		t.Errorf("Number(high) = %d, %v", nr, ok)
	}
	if n, ok := tbl.Name(ArchX86_64, 7); !ok || n != "alpha" {
		t.Errorf("Name(7) = %q, %v; want the lexically smallest, alpha", n, ok)
	}
	if _, ok := tbl.Name(ArchX86_64, 8); ok {
		t.Error("Name(8) found")
	}
	if nr, ok := tbl.Max(ArchX86_64); !ok || nr != 900 {
		t.Errorf("Max = %d, %v; want 900", nr, ok)
	}
	if _, ok := tbl.Max(ArchI386); ok {
		t.Error("Max of an arch without entries reports ok")
	}
	var got []string
	for n, nr := range tbl.All(ArchX86_64) {
		got = append(got, fmt.Sprint(n, "=", nr))
	}
	if want := []string{"mid=3", "alpha=7", "zeta=7", "high=900"}; !slices.Equal(got, want) {
		t.Errorf("All = %v, want %v", got, want)
	}
	// A nil table is the built-in one.
	var nilTbl *SyscallTable
	if nr, ok := nilTbl.Number(ArchX86_64, "read"); !ok || nr != 0 {
		t.Errorf("nil Number(read) = %d, %v", nr, ok)
	}
	if n, ok := nilTbl.Name(ArchX86_64, 1); !ok || n != "write" {
		t.Errorf("nil Name(1) = %q, %v", n, ok)
	}
	if m, ok := nilTbl.Max(ArchX86_64); !ok || m <= 400 {
		t.Errorf("nil Max = %d, %v", m, ok)
	}
}

// customTables returns tables for x86_64, x32 and aarch64 derived from the
// built-in ones: getpid is renumbered to 1000 (with X32SyscallBit on x32) and
// the name nr_471 is added at 471 (likewise).
func customTables(t testing.TB, getpid int32) *SyscallTable {
	t.Helper()
	in := map[Arch]map[string]int32{}
	for _, a := range []Arch{ArchX86_64, ArchX32, ArchAARCH64} {
		m := builtinMap(a)
		bit := int32(0)
		if a == ArchX32 {
			bit = X32SyscallBit
		}
		m["getpid"] = bit | getpid
		m["nr_471"] = bit | 471
		in[a] = m
	}
	tbl, err := NewSyscallTable(in)
	if err != nil {
		t.Fatal(err)
	}
	return tbl
}

type verdictCase struct {
	name string
	nr   int32
	want Action
}

// checkVerdicts compares the compiled filter and EvaluateWith with the
// verdicts written out by hand.
func checkVerdicts(t *testing.T, p *Policy, opts CompileOptions, arch Arch, cases []verdictCase) {
	t.Helper()
	prog, err := p.CompileWith(opts)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := NewFilter(prog, binary.NativeEndian)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		d := Data{NR: c.nr, Arch: arch.AuditArch()}
		got, err := vm.Run(&d)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := p.EvaluateWith(arch, &d, opts)
		if err != nil {
			t.Fatal(err)
		}
		if Action(got) != c.want || ev != c.want {
			t.Errorf("%v %s (nr %#x): filter %v, EvaluateWith %v, want %v", arch, c.name, uint32(c.nr), Action(got), ev, c.want)
		}
	}
}

func TestNotInTableCustomTable(t *testing.T) {
	enosys := ActErrno(38)
	tbl := customTables(t, 1000)
	p := &Policy{
		DefaultAction: ActAllow,
		BadArchAction: ActKillProcess,
		Arches:        []Arch{ArchX86_64, ArchX32, ArchAARCH64},
		Rules: []Rule{
			{Syscall: "ptrace", Action: ActErrno(1)},
			{Syscall: "getpid", Action: ActErrno(2)},
			{Syscall: "nr_471", Action: ActKillThread},
		},
	}
	const bit = X32SyscallBit
	cases := map[Arch][]verdictCase{
		ArchX86_64: {
			{"read, an entry without a rule", 0, ActAllow},
			{"ptrace, an entry with a rule", 101, ActErrno(1)},
			{"getpid at its old number", 39, enosys},
			{"getpid at its new number", 1000, ActErrno(2)},
			{"nr_471", 471, ActKillThread},
			{"hole in the range", 600, enosys},
			{"hole below the first gap", 1, ActAllow},
			{"max", 1000, ActErrno(2)},
			{"max+1", 1001, enosys},
			{"far number", 0x12345678, enosys},
			{"below the x32 bit", bit - 1, enosys},
			{"x32 read", bit, ActAllow},
			{"x32 far number", bit | 0x345678, enosys},
			{"bit 31", -0x80000000, enosys},
			{"-1", -1, enosys},
		},
		ArchX32: {
			{"read", bit, ActAllow},
			{"getpid at its old number", bit | 39, enosys},
			{"getpid at its new number", bit | 1000, ActErrno(2)},
			{"nr_471", bit | 471, ActKillThread},
			{"hole in the range", bit | 600, enosys},
			{"max+1", bit | 1001, enosys},
			{"x86_64 read", 0, ActAllow},
			{"x86_64 number below the bit", bit - 1, enosys},
			{"x86_64 getpid", 1000, ActErrno(2)},
			{"far number", bit | 0x345678, enosys},
			{"bit 31 and 30", -1, enosys},
		},
		ArchAARCH64: {
			{"read", 63, ActAllow},
			{"ptrace", 117, ActErrno(1)},
			{"getpid at its old number", 172, enosys},
			{"getpid at its new number", 1000, ActErrno(2)},
			{"nr_471", 471, ActKillThread},
			{"hole in the range", 700, enosys},
			{"max+1", 1001, enosys},
			{"bit 30", bit, enosys},
			{"far number", 0x7fffffff, enosys},
			{"-1", -1, enosys},
		},
	}
	for _, layout := range []Layout{LayoutTree, LayoutCompact} {
		for _, noOpt := range []bool{false, true} {
			opts := CompileOptions{UnknownSyscalls: UnknownSyscallsNotInTable, Syscalls: tbl, Layout: layout, NoOptimize: noOpt}
			for arch, cs := range cases {
				t.Run(fmt.Sprintf("%v/layout%d/noopt=%v", arch, layout, noOpt), func(t *testing.T) {
					checkVerdicts(t, p, opts, arch, cs)
				})
			}
		}
	}
}

// TestNotInTableOneABI checks the cases where only one of x86_64 and x32 is
// in the policy.
func TestNotInTableOneABI(t *testing.T) {
	const bit = X32SyscallBit
	rules := []Rule{{Syscall: "ptrace", Action: ActErrno(1)}}
	opts := CompileOptions{UnknownSyscalls: UnknownSyscallsNotInTable, UnknownSyscallErrno: 99}
	t.Run("x86_64 only", func(t *testing.T) {
		p := &Policy{DefaultAction: ActAllow, BadArchAction: ActKillProcess, Arches: []Arch{ArchX86_64}, Rules: rules}
		checkVerdicts(t, p, opts, ArchX86_64, []verdictCase{
			{"read", 0, ActAllow},
			{"ptrace", 101, ActErrno(1)},
			{"hole", 600, ActErrno(99)},
			{"far", 0x12345678, ActErrno(99)},
			{"below the bit", bit - 1, ActErrno(99)},
			{"x32 read", bit, ActKillProcess},
			{"bit 31", -0x80000000, ActKillProcess},
			{"x32 far", bit | 5, ActKillProcess},
			{"-1 as without the mode", -1, ActAllow},
		})
	})
	t.Run("x32 only", func(t *testing.T) {
		p := &Policy{DefaultAction: ActAllow, BadArchAction: ActKillProcess, Arches: []Arch{ArchX32}, Rules: rules}
		checkVerdicts(t, p, opts, ArchX32, []verdictCase{
			{"x32 read", bit, ActAllow},
			{"x32 hole", bit | 0x345678, ActErrno(99)},
			{"x86_64 read", 0, ActKillProcess},
			{"below the bit", bit - 1, ActKillProcess},
			{"-1", -1, ActErrno(99)},
		})
	})
}

// TestNotInTableDefaultErrno checks a policy whose default already is the
// unknown-syscall errno, and the empty table of an architecture.
func TestNotInTableDefaultErrno(t *testing.T) {
	p := &Policy{DefaultAction: ActErrno(38), BadArchAction: ActKillProcess, Arches: []Arch{ArchAARCH64}, Rules: []Rule{{Syscall: "read", Action: ActAllow}}}
	checkVerdicts(t, p, CompileOptions{UnknownSyscalls: UnknownSyscallsNotInTable}, ArchAARCH64, []verdictCase{
		{"read", 63, ActAllow},
		{"write", 64, ActErrno(38)},
		{"far", 100000, ActErrno(38)},
	})
	empty, err := NewSyscallTable(nil)
	if err != nil {
		t.Fatal(err)
	}
	q := &Policy{DefaultAction: ActAllow, BadArchAction: ActKillProcess, Arches: []Arch{ArchAARCH64}}
	checkVerdicts(t, q, CompileOptions{UnknownSyscalls: UnknownSyscallsNotInTable, Syscalls: empty}, ArchAARCH64, []verdictCase{
		{"read", 63, ActErrno(38)},
		{"zero", 0, ActErrno(38)},
	})
}

// TestNotInTableMultiplexer checks that a rule resolved through the i386
// multiplexer is not shadowed when the table lacks the multiplexer.
func TestNotInTableMultiplexer(t *testing.T) {
	tbl, err := NewSyscallTable(map[Arch]map[string]int32{ArchI386: {"read": 3}})
	if err != nil {
		t.Fatal(err)
	}
	p := &Policy{DefaultAction: ActAllow, BadArchAction: ActKillProcess, Arches: []Arch{ArchI386}, Rules: []Rule{{Syscall: "socket", Action: ActErrno(1)}}}
	opts := CompileOptions{UnknownSyscalls: UnknownSyscallsNotInTable, Syscalls: tbl, UnresolvedSyscalls: UnresolvedError}
	prog, err := p.CompileWith(opts)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := NewFilter(prog, binary.NativeEndian)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []Data{
		{NR: i386Socketcall, Arch: uint32(ArchI386), Args: [6]uint64{1}},
		{NR: i386Socketcall, Arch: uint32(ArchI386), Args: [6]uint64{2}},
		{NR: 3, Arch: uint32(ArchI386)},
		{NR: 4, Arch: uint32(ArchI386)},
	} {
		got, _ := vm.Run(&d)
		want, err := p.EvaluateWith(ArchI386, &d, opts)
		if err != nil {
			t.Fatal(err)
		}
		if Action(got) != want {
			t.Errorf("%+v: filter %v, EvaluateWith %v", d, Action(got), want)
		}
	}
	if got, _ := p.EvaluateWith(ArchI386, &Data{NR: i386Socketcall, Arch: uint32(ArchI386), Args: [6]uint64{1}}, opts); got != ActErrno(1) {
		t.Errorf("socket through socketcall = %v, want ERRNO(1)", got)
	}
}

func TestUnresolvedSyscalls(t *testing.T) {
	tbl := customTables(t, 1000)
	p := &Policy{
		DefaultAction: ActAllow,
		BadArchAction: ActKillProcess,
		Arches:        []Arch{ArchX86_64, ArchAARCH64},
		Rules: []Rule{
			{Syscall: "read", Action: ActErrno(1)},
			{Syscall: "no_such_call", Action: ActErrno(1)},
			{Syscall: "later_missing", Action: ActErrno(1)},
		},
	}
	opts := CompileOptions{Syscalls: tbl, UnresolvedSyscalls: UnresolvedError}
	check := func(err error, rule int, name string, arch Arch) {
		t.Helper()
		var ue *UnresolvedSyscallError
		if !errors.As(err, &ue) {
			t.Fatalf("err = %v, want *UnresolvedSyscallError", err)
		}
		if ue.Rule != rule || ue.Syscall != name || ue.Arch != arch {
			t.Errorf("error = %+v, want rule %d %q on %v", *ue, rule, name, arch)
		}
		if !errors.Is(err, ErrUnknownSyscall) {
			t.Errorf("err does not wrap ErrUnknownSyscall")
		}
	}
	_, err := p.CompileWith(opts)
	check(err, 1, "no_such_call", ArchX86_64)
	_, err = p.EvaluateWith(ArchX86_64, &Data{}, opts)
	check(err, 1, "no_such_call", ArchX86_64)
	_, err = CompileLayers(opts, p)
	check(err, 1, "no_such_call", ArchX86_64)

	// The default mode skips the rule.
	if _, err := p.CompileWith(CompileOptions{Syscalls: tbl}); err != nil {
		t.Errorf("default mode: %v", err)
	}

	// The built-in table: open is missing on aarch64.
	q := &Policy{DefaultAction: ActAllow, BadArchAction: ActKillProcess, Arches: []Arch{ArchX86_64, ArchAARCH64},
		Rules: []Rule{{Syscall: "open", Action: ActErrno(1)}}}
	_, err = q.CompileWith(CompileOptions{UnresolvedSyscalls: UnresolvedError})
	check(err, 0, "open", ArchAARCH64)
	q.Rules[0].Arches = []Arch{ArchX86_64}
	if _, err := q.CompileWith(CompileOptions{UnresolvedSyscalls: UnresolvedError}); err != nil {
		t.Errorf("scoped rule: %v", err)
	}

	// An i386 multiplexed name counts as resolved without a direct entry.
	only, err := NewSyscallTable(map[Arch]map[string]int32{ArchI386: {"socketcall": 102}})
	if err != nil {
		t.Fatal(err)
	}
	m := &Policy{DefaultAction: ActAllow, BadArchAction: ActKillProcess, Arches: []Arch{ArchI386},
		Rules: []Rule{{Syscall: "socket", Action: ActErrno(1)}}}
	if _, err := m.CompileWith(CompileOptions{Syscalls: only, UnresolvedSyscalls: UnresolvedError}); err != nil {
		t.Errorf("multiplexed name: %v", err)
	}
	if _, err := (&Policy{DefaultAction: ActAllow, Arches: []Arch{ArchI386}, Rules: []Rule{{Syscall: "read", Action: ActErrno(1)}}}).
		CompileWith(CompileOptions{Syscalls: only, UnresolvedSyscalls: UnresolvedError}); !errors.Is(err, ErrUnknownSyscall) {
		t.Errorf("read on a table without it: %v", err)
	}
	if _, err := p.CompileWith(CompileOptions{UnresolvedSyscalls: 9}); err == nil {
		t.Error("an unknown mode was accepted")
	}
}

// TestCompileTablesConcurrently compiles one policy with two tables from two
// goroutines; run with -race.
func TestCompileTablesConcurrently(t *testing.T) {
	p := &Policy{
		DefaultAction: ActAllow,
		BadArchAction: ActKillProcess,
		Arches:        []Arch{ArchX86_64, ArchAARCH64},
		Rules:         []Rule{{Syscall: "getpid", Action: ActErrno(1)}, {Syscall: "nr_471", Action: ActKillThread}},
	}
	tables := []*SyscallTable{customTables(t, 1000), customTables(t, 2000)}
	var want [2][]cbpf.RawInstruction
	opts := func(i int) CompileOptions {
		return CompileOptions{Syscalls: tables[i], UnknownSyscalls: UnknownSyscallsNotInTable, ByteOrder: binary.LittleEndian}
	}
	for i := range tables {
		prog, err := p.CompileWith(opts(i))
		if err != nil {
			t.Fatal(err)
		}
		want[i] = prog
	}
	if slices.Equal(want[0], want[1]) {
		t.Fatal("the two tables compile to the same program")
	}
	var wg sync.WaitGroup
	errs := make(chan error, len(tables))
	for i := range tables {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				prog, err := p.CompileWith(opts(i))
				if err != nil {
					errs <- err
					return
				}
				if !slices.Equal(prog, want[i]) {
					errs <- fmt.Errorf("table %d: the program changed", i)
					return
				}
				if _, err := p.EvaluateWith(ArchX86_64, &Data{NR: 1000}, opts(i)); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestDecompileSyscalls(t *testing.T) {
	tbl, err := NewSyscallTable(map[Arch]map[string]int32{
		ArchX86_64: {"alpha": 3, "alpha_alias": 3, "beta": 1000, "gamma": 7, "delta": 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	p := &Policy{
		DefaultAction: ActAllow,
		BadArchAction: ActKillProcess,
		Arches:        []Arch{ArchX86_64},
		Rules: []Rule{
			{Syscall: "alpha", Action: ActErrno(1)},
			{Syscall: "beta", Action: ActKillThread},
			{Syscall: "gamma", Action: ActErrno(5), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 4}}},
		},
	}
	opts := CompileOptions{Syscalls: tbl, ByteOrder: binary.LittleEndian}
	prog, err := p.CompileWith(opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decompile(prog); err == nil {
		t.Error("decompiling without the table succeeded, but alpha is unnamed in the built-in table")
	}
	q, err := Decompile(prog, DecompileSyscalls(tbl))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range q.Rules {
		names = append(names, r.Syscall)
	}
	slices.Sort(names)
	if want := []string{"alpha", "beta", "gamma"}; !slices.Equal(names, want) {
		t.Fatalf("rule names = %v, want %v", names, want)
	}
	prog2, err := q.CompileWith(opts)
	if err != nil {
		t.Fatal(err)
	}
	f1, _ := NewFilter(prog, binary.LittleEndian)
	f2, _ := NewFilter(prog2, binary.LittleEndian)
	for _, nr := range []int32{0, 3, 7, 8, 999, 1000, 1001, -1, X32SyscallBit} {
		for _, a0 := range []uint64{0, 4} {
			d := Data{NR: nr, Arch: uint32(ArchX86_64), Args: [6]uint64{a0}}
			v1, _ := f1.Run(&d)
			v2, _ := f2.Run(&d)
			if v1 != v2 {
				t.Errorf("nr %d arg %d: original %v, decompiled %v", nr, a0, Action(v1), Action(v2))
			}
		}
	}
}

// randomTable derives a table from the built-in ones: entries are dropped,
// renumbered and added at random.
func randomTable(rng *rand.Rand) *SyscallTable {
	in := map[Arch]map[string]int32{}
	for _, a := range Arches() {
		m := map[string]int32{}
		if rng.IntN(20) != 0 {
			bit := int32(0)
			if a == ArchX32 {
				bit = X32SyscallBit
			}
			for n, nr := range a.Syscalls() {
				if rng.IntN(4) == 0 {
					continue
				}
				if rng.IntN(5) == 0 {
					nr = bit | (nr&^X32SyscallBit + int32(rng.IntN(3000)))
				}
				m[n] = nr
			}
			for range rng.IntN(4) {
				nr := int32(rng.IntN(1 << (4 + rng.IntN(20))))
				m[fmt.Sprintf("nr_%d", nr)] = bit | nr&^X32SyscallBit
			}
		}
		in[a] = m
	}
	t, err := NewSyscallTable(in)
	if err != nil {
		panic(err)
	}
	return t
}

// fuzzCheckTable is fuzzCheck with a random syscall table, unknown-syscall
// mode and unresolved mode, and calls around the entries of the table.
func fuzzCheckTable(t *testing.T, seed1, seed2 uint64, big bool) {
	rng := rand.New(rand.NewPCG(seed1, seed2))
	p := randomPolicy(rng)
	for i := range p.Rules {
		if rng.IntN(4) == 0 {
			p.Rules[i].Arches = slices.DeleteFunc(slices.Clone(p.Arches), func(Arch) bool { return rng.IntN(2) == 0 })
		}
	}
	var order binary.ByteOrder = binary.LittleEndian
	if big {
		order = binary.BigEndian
	}
	opts := randomOptions(rng, order)
	opts.UnknownSyscalls = []UnknownSyscallMode{UnknownSyscallsDefault, UnknownSyscallsErrno, UnknownSyscallsNotInTable, UnknownSyscallsNotInTable}[rng.IntN(4)]
	if opts.UnknownSyscalls != UnknownSyscallsDefault && rng.IntN(3) == 0 {
		opts.UnknownSyscallErrno = uint16(1 + rng.IntN(200))
	}
	if rng.IntN(4) != 0 {
		opts.Syscalls = randomTable(rng)
	}
	if rng.IntN(4) == 0 {
		opts.UnresolvedSyscalls = UnresolvedError
	}
	prog, err := p.CompileWith(opts)
	_, evErr := p.EvaluateWith(p.Arches[0], &Data{}, opts)
	if (err == nil) != (evErr == nil) {
		t.Fatalf("policy %+v opts %+v: CompileWith err %v, EvaluateWith err %v", p, opts, err, evErr)
	}
	if err != nil {
		if !errors.Is(err, ErrActionUnsupported) && !errors.Is(err, ErrUnknownSyscall) {
			t.Fatalf("compile %+v opts %+v: %v", p, opts, err)
		}
		return
	}
	vm, err := NewFilter(prog, order)
	if err != nil {
		t.Fatal(err)
	}
	for range 64 {
		arch, d := randomCall(rng, p)
		nrs := opts.Syscalls.numbers(arch)
		switch rng.IntN(6) {
		case 0:
			if len(nrs) > 0 {
				d.NR = nrs[rng.IntN(len(nrs))] + int32(rng.IntN(3)) - 1
			}
		case 1:
			if m, ok := opts.Syscalls.Max(arch); ok {
				d.NR = m + int32(rng.IntN(3)) - 1
			}
		case 2:
			d.NR = []int32{-1, 0, X32SyscallBit - 1, X32SyscallBit, X32SyscallBit + 1, -0x80000000, -0x40000000, 0x7fffffff}[rng.IntN(8)]
		}
		want, err := p.EvaluateWith(arch, &d, opts)
		if err != nil {
			t.Fatal(err)
		}
		got, err := vm.Run(&d)
		if err != nil {
			t.Fatal(err)
		}
		if Action(got) != want {
			t.Fatalf("policy %+v opts %+v\nprog len %d arch %v call %+v order %v: filter %v, EvaluateWith %v", p, opts, len(prog), arch, d, order, Action(got), want)
		}
	}
}

func TestCompileTableRandom(t *testing.T) {
	for i := range uint64(400) {
		fuzzCheckTable(t, i, i*13+5, i%2 == 0)
	}
}

// FuzzCompileTable compiles a random policy with a random syscall table and
// checks the filter against [Policy.EvaluateWith].
func FuzzCompileTable(f *testing.F) {
	f.Add(uint64(1), uint64(2), false)
	f.Add(uint64(99), uint64(7), true)
	f.Fuzz(func(t *testing.T, s1, s2 uint64, big bool) { fuzzCheckTable(t, s1, s2, big) })
}
