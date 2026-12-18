package seccomp

import (
	"errors"
	"math/rand/v2"
	"sync"
	"testing"

	"github.com/tehmaze/bpf"
)

// evalTable is a small custom syscall table for every architecture, with
// holes: the pool names of the random policies at fixed numbers, and a
// "bogus" call at 999.
func evalTable(t testing.TB) *SyscallTable {
	t.Helper()
	tables := map[Arch]map[string]int32{}
	for _, a := range Arches() {
		m := map[string]int32{"bogus": 999}
		for i, n := range []string{"read", "write", "socket", "ptrace", "send", "socketcall"} {
			m[n] = int32(3 * i)
		}
		if a == ArchX32 {
			for n, nr := range m {
				m[n] = nr | X32SyscallBit
			}
		}
		tables[a] = m
	}
	tbl, err := NewSyscallTable(tables)
	if err != nil {
		t.Fatal(err)
	}
	return tbl
}

// evaluatorCheck compares the Evaluator of a random policy with
// Policy.EvaluateWith and with the compiled filter on random calls.
func evaluatorCheck(t *testing.T, seed1, seed2 uint64, big bool) {
	t.Helper()
	rng := rand.New(rand.NewPCG(seed1, seed2))
	p := equivPolicy(rng)
	order := orderOf(big)
	opts := randomOptions(rng, order)
	if rng.IntN(2) == 0 {
		opts.UnknownSyscalls = UnknownSyscallsNotInTable
		opts.UnknownSyscallErrno = uint16(rng.IntN(3) * 40)
	}
	if rng.IntN(3) == 0 {
		opts.Syscalls = evalTable(t)
	}
	ev, err := p.Evaluator(opts)
	_, evErr := p.EvaluateWith(p.Arches[0], &Data{}, opts)
	if (err == nil) != (evErr == nil) || (err != nil && err.Error() != evErr.Error()) {
		t.Fatalf("policy %+v opts %+v: Evaluator err %v, EvaluateWith err %v", p, opts, err, evErr)
	}
	if err != nil {
		return
	}
	prog, err := p.CompileWith(opts)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := NewFilter(prog, order)
	if err != nil {
		t.Fatal(err)
	}
	for range 64 {
		arch, d := randomCall(rng, p)
		switch rng.IntN(6) {
		case 0:
			d.NR = -1
		case 1:
			d.NR = int32(rng.IntN(1100))
		case 2:
			d.NR |= X32SyscallBit
		}
		want, err := p.EvaluateWith(arch, &d, opts)
		if err != nil {
			t.Fatal(err)
		}
		got := ev.Evaluate(arch, &d)
		if got.Action != want {
			t.Fatalf("policy %+v opts %+v arch %v call %+v: Evaluator %v, EvaluateWith %v", p, opts, arch, d, got, want)
		}
		if run, err := vm.Run(&d); err != nil || run != got.Action {
			t.Fatalf("policy %+v opts %+v arch %v call %+v: Evaluator %v, filter %v (%v)", p, opts, arch, d, got, run, err)
		}
		switch got.Source {
		case DecisionRule:
			if got.Rule < 0 || got.Rule >= len(p.Rules) {
				t.Fatalf("rule index %d out of range", got.Rule)
			}
		case DecisionDefault, DecisionBadArch, DecisionUnknown:
			if got.Rule != -1 {
				t.Fatalf("source %v with rule %d", got.Source, got.Rule)
			}
		default:
			t.Fatalf("source %v", got.Source)
		}
	}
}

func TestEvaluatorRandom(t *testing.T) {
	for i := range uint64(500) {
		evaluatorCheck(t, i, i*11+3, i%2 == 0)
	}
}

// FuzzEvaluator checks the Evaluator of a random policy against
// Policy.EvaluateWith and the compiled filter.
func FuzzEvaluator(f *testing.F) {
	f.Add(uint64(1), uint64(2), false)
	f.Add(uint64(99), uint64(7), true)
	f.Fuzz(func(t *testing.T, s1, s2 uint64, big bool) { evaluatorCheck(t, s1, s2, big) })
}

func TestEvaluatorDecisions(t *testing.T) {
	read, _ := ArchX86_64.Syscall("read")
	write, _ := ArchX86_64.Syscall("write")
	getpid, _ := ArchX86_64.Syscall("getpid")
	ptrace, _ := ArchX86_64.Syscall("ptrace")
	socketcall, _ := ArchI386.Syscall("socketcall")
	socket := func(a Arch) int32 { nr, _ := a.Syscall("socket"); return nr }
	readX32, _ := ArchX32.Syscall("read")

	p := &Policy{
		DefaultAction: ActErrno(1),
		BadArchAction: ActKillProcess,
		Arches:        []Arch{ArchX86_64, ArchX32, ArchI386},
		Rules: []Rule{
			/* 0 */ {Syscall: "read", Action: ActAllow},
			/* 1 */ {Syscall: "read", Action: ActErrno(5), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 7}}},
			/* 2 */ {Syscall: "write", Action: ActErrno(13)},
			/* 3 */ {Syscall: "write", Action: ActErrno(5)},
			/* 4 */ {Syscall: "write", Action: ActErrno(5)},
			/* 5 */ {Syscall: "ptrace", Action: ActKillProcess, Conds: []Cond{{Arg: 0, Op: OpGreaterThan, Value: 3}}},
			/* 6 */ {Syscall: "ptrace", Action: ActTrap},
			/* 7 */ {Syscall: "socket", Action: ActTrap, Conds: []Cond{{Arg: 1, Op: OpEqual, Value: 2}}},
		},
	}
	opts := CompileOptions{Multiplexed: MultiplexLibseccomp}
	ev, err := p.Evaluator(opts)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		arch Arch
		d    *Data
		want Decision
	}{
		{"one rule", ArchX86_64, ArchX86_64.Data(read, 1), Decision{ActAllow, DecisionRule, 0}},
		{"more restrictive of two", ArchX86_64, ArchX86_64.Data(read, 7), Decision{ActErrno(5), DecisionRule, 1}},
		{"smaller errno in the class, then lowest index of duplicates", ArchX86_64, ArchX86_64.Data(write), Decision{ActErrno(5), DecisionRule, 3}},
		{"condition holds", ArchX86_64, ArchX86_64.Data(ptrace, 4), Decision{ActKillProcess, DecisionRule, 5}},
		{"condition fails", ArchX86_64, ArchX86_64.Data(ptrace, 3), Decision{ActTrap, DecisionRule, 6}},
		{"default", ArchX86_64, ArchX86_64.Data(getpid), Decision{ActErrno(1), DecisionDefault, -1}},
		{"bad arch", ArchAARCH64, ArchAARCH64.Data(read), Decision{ActKillProcess, DecisionBadArch, -1}},
		{"x32 number", ArchX86_64, ArchX86_64.Data(readX32), Decision{ActAllow, DecisionRule, 0}},
		{"x32 arch, native number", ArchX32, ArchX32.Data(read), Decision{ActAllow, DecisionRule, 0}},
		{"i386 multiplexer", ArchI386, ArchI386.Data(socketcall, 1, 2), Decision{ActTrap, DecisionRule, 7}},
		{"i386 direct", ArchI386, ArchI386.Data(socket(ArchI386), 0, 2), Decision{ActTrap, DecisionRule, 7}},
		{"i386 direct, condition fails", ArchI386, ArchI386.Data(socket(ArchI386), 0, 3), Decision{ActErrno(1), DecisionDefault, -1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ev.Evaluate(tt.arch, tt.d)
			if got != tt.want {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
			want, err := p.EvaluateWith(tt.arch, tt.d, opts)
			if err != nil || want != got.Action {
				t.Errorf("EvaluateWith gives %v (%v)", want, err)
			}
		})
	}
}

func TestEvaluatorUnknown(t *testing.T) {
	read, _ := ArchX86_64.Syscall("read")
	write, _ := ArchX86_64.Syscall("write")
	p := &Policy{
		DefaultAction: ActKillThread,
		BadArchAction: ActKillProcess,
		Arches:        []Arch{ArchX86_64},
		Rules: []Rule{
			{Syscall: "read", Action: ActAllow},
			{Syscall: "write", Action: ActAllow},
		},
	}
	t.Run("stub", func(t *testing.T) {
		opts := CompileOptions{UnknownSyscalls: UnknownSyscallsErrno, UnknownSyscallErrno: 99}
		ev, err := p.Evaluator(opts)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := ev.Evaluate(ArchX86_64, ArchX86_64.Data(write+1)), (Decision{ActErrno(99), DecisionUnknown, -1}); got != want {
			t.Errorf("above the highest: got %+v, want %+v", got, want)
		}
		if got, want := ev.Evaluate(ArchX86_64, ArchX86_64.Data(write)), (Decision{ActAllow, DecisionRule, 1}); got != want {
			t.Errorf("at the highest: got %+v, want %+v", got, want)
		}
		// Below the highest number the default decides.
		if got, want := ev.Evaluate(ArchX86_64, ArchX86_64.Data(read-1)), (Decision{ActKillThread, DecisionDefault, -1}); read > 0 && got != want {
			t.Errorf("below: got %+v, want %+v", got, want)
		}
	})
	t.Run("not in table", func(t *testing.T) {
		tbl, err := NewSyscallTable(map[Arch]map[string]int32{ArchX86_64: {"read": 0, "write": 1, "close": 3, "extra": 5}})
		if err != nil {
			t.Fatal(err)
		}
		opts := CompileOptions{UnknownSyscalls: UnknownSyscallsNotInTable, Syscalls: tbl}
		ev, err := p.Evaluator(opts)
		if err != nil {
			t.Fatal(err)
		}
		for _, tt := range []struct {
			nr   int32
			want Decision
		}{
			{0, Decision{ActAllow, DecisionRule, 0}},
			{2, Decision{ActErrno(38), DecisionUnknown, -1}}, // a hole
			{3, Decision{ActKillThread, DecisionDefault, -1}},
			{6, Decision{ActErrno(38), DecisionUnknown, -1}},
			{-1, Decision{ActKillThread, DecisionDefault, -1}}, // left to the default on an x86_64-only policy
		} {
			d := ArchX86_64.Data(tt.nr)
			if got := ev.Evaluate(ArchX86_64, d); got != tt.want {
				t.Errorf("nr %d: got %+v, want %+v", tt.nr, got, tt.want)
			}
			if want, err := p.EvaluateWith(ArchX86_64, d, opts); err != nil || want != ev.Evaluate(ArchX86_64, d).Action {
				t.Errorf("nr %d: EvaluateWith %v (%v)", tt.nr, want, err)
			}
		}
	})
	t.Run("action fallback", func(t *testing.T) {
		q := clonePolicy(p)
		q.Rules[1].Action = ActKillProcess
		q.Rules = append([]Rule{{Syscall: "getpid", Action: ActAllow}}, q.Rules...)
		opts := CompileOptions{Kernel: bpf.KernelVersion{Major: 4, Minor: 13}, ActionFallback: FallbackDowngrade}
		ev, err := q.Evaluator(opts)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := ev.Evaluate(ArchX86_64, ArchX86_64.Data(write)), (Decision{ActKillThread, DecisionRule, 2}); got != want {
			t.Errorf("got %+v, want %+v", got, want)
		}
	})
}

func TestEvaluatorErrors(t *testing.T) {
	good := &Policy{DefaultAction: ActAllow, BadArchAction: ActKillProcess, Arches: []Arch{ArchX86_64, ArchI386}}
	mux := clonePolicy(good)
	mux.Rules = []Rule{{Syscall: "socket", Action: ActAllow, Conds: []Cond{{Arg: 1, Op: OpEqual, Value: 1}}}}
	unresolved := clonePolicy(good)
	unresolved.Rules = []Rule{{Syscall: "no_such_call", Action: ActAllow}}
	newAct := clonePolicy(good)
	newAct.Rules = []Rule{{Syscall: "read", Action: ActNotify}}
	invalid := &Policy{}
	tests := []struct {
		name string
		p    *Policy
		opts CompileOptions
		is   error
		as   any
	}{
		{"invalid policy", invalid, CompileOptions{}, nil, nil},
		{"invalid option", good, CompileOptions{UnknownSyscalls: 9}, nil, nil},
		{"multiplexed", mux, CompileOptions{}, ErrMultiplexedConds, nil},
		{"unresolved", unresolved, CompileOptions{UnresolvedSyscalls: UnresolvedError}, ErrUnknownSyscall, new(*UnresolvedSyscallError)},
		{"action unsupported", newAct, CompileOptions{Kernel: bpf.KernelVersion{Major: 4, Minor: 19}}, ErrActionUnsupported, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.p.Evaluator(tt.opts)
			_, want := tt.p.EvaluateWith(ArchX86_64, &Data{}, tt.opts)
			if err == nil || want == nil || err.Error() != want.Error() {
				t.Fatalf("Evaluator: %v, EvaluateWith: %v", err, want)
			}
			if tt.is != nil && !errors.Is(err, tt.is) {
				t.Errorf("got %v, want %v", err, tt.is)
			}
			if tt.as != nil && !errors.As(err, tt.as) {
				t.Errorf("got %v, want %T", err, tt.as)
			}
		})
	}
}

func TestEvaluatorIsolated(t *testing.T) {
	p := &Policy{
		DefaultAction: ActErrno(1), BadArchAction: ActKillProcess, Arches: []Arch{ArchX86_64},
		Rules: []Rule{{Syscall: "read", Action: ActAllow, Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 1}}}},
	}
	ev, err := p.Evaluator(CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p.DefaultAction = ActKillProcess
	p.Arches[0] = ArchAARCH64
	p.Rules[0].Conds[0].Value = 2
	p.Rules[0].Action = ActTrap
	got := ev.Evaluate(ArchX86_64, ArchX86_64.Data(0, 1))
	if want := (Decision{ActAllow, DecisionRule, 0}); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if got := ev.Evaluate(ArchX86_64, ArchX86_64.Data(100)); got.Action != ActErrno(1) {
		t.Errorf("default: %+v", got)
	}
}

func evalBenchPolicy() (*Policy, CompileOptions) {
	p := &Policy{
		DefaultAction: ActErrno(1), BadArchAction: ActKillProcess,
		Arches: []Arch{ArchX86_64, ArchX32, ArchI386, ArchAARCH64},
	}
	for _, n := range []string{"read", "write", "open", "socket", "ptrace", "getpid", "clone", "mmap", "send", "shmget", "exit_group", "futex", "close", "openat", "brk"} {
		p.Rules = append(p.Rules, Rule{Syscall: n, Action: ActAllow})
	}
	p.Rules = append(p.Rules,
		Rule{Syscall: "socket", Action: ActErrno(13), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 17}}},
		Rule{Syscall: "clone", Action: ActKillProcess, Conds: []Cond{{Arg: 0, Op: OpMaskedEqual, Value: 0x7e020000}}},
	)
	return p, CompileOptions{Multiplexed: MultiplexLibseccomp, UnknownSyscalls: UnknownSyscallsNotInTable}
}

func TestEvaluatorNoAllocs(t *testing.T) {
	p, opts := evalBenchPolicy()
	ev, err := p.Evaluator(opts)
	if err != nil {
		t.Fatal(err)
	}
	read, _ := ArchX86_64.Syscall("read")
	sock, _ := ArchI386.Syscall("socketcall")
	calls := []struct {
		arch Arch
		d    *Data
	}{
		{ArchX86_64, ArchX86_64.Data(read)},
		{ArchX86_64, ArchX86_64.Data(41, 17)},
		{ArchX86_64, ArchX86_64.Data(56, 0x7e020000)},
		{ArchX86_64, ArchX86_64.Data(100000)},
		{ArchX86_64, ArchX86_64.Data(-1)},
		{ArchX86_64, ArchX86_64.Data(X32SyscallBit | 3)},
		{ArchI386, ArchI386.Data(sock, 1, 2)},
		{ArchRISCV64, ArchRISCV64.Data(0)},
	}
	var sink Decision
	if n := testing.AllocsPerRun(100, func() {
		for _, c := range calls {
			sink = ev.Evaluate(c.arch, c.d)
		}
	}); n != 0 {
		t.Errorf("%v allocations per run, want 0", n)
	}
	_ = sink
}

func TestEvaluatorConcurrent(t *testing.T) {
	p, opts := evalBenchPolicy()
	ev, err := p.Evaluator(opts)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(uint64(g), 1))
			for range 2000 {
				arch, d := randomCall(rng, p)
				want, err := p.EvaluateWith(arch, &d, opts)
				if err != nil {
					t.Error(err)
					return
				}
				if got := ev.Evaluate(arch, &d); got.Action != want {
					t.Errorf("arch %v call %+v: %v, want %v", arch, d, got, want)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestDecisionSourceString(t *testing.T) {
	for s, want := range map[DecisionSource]string{DecisionRule: "rule", DecisionDefault: "default", DecisionBadArch: "bad-arch", DecisionUnknown: "unknown", 0: "DecisionSource(0)"} {
		if got := s.String(); got != want {
			t.Errorf("%d: %q, want %q", s, got, want)
		}
	}
}

func TestArchData(t *testing.T) {
	d := ArchX32.Data(X32SyscallBit|1, 1, 2, 3, 4, 5, 6, 7)
	want := Data{NR: X32SyscallBit | 1, Arch: uint32(ArchX86_64), Args: [6]uint64{1, 2, 3, 4, 5, 6}}
	if *d != want {
		t.Errorf("got %+v, want %+v", *d, want)
	}
	if d := ArchAARCH64.Data(5); d.Arch != uint32(ArchAARCH64) || d.NR != 5 || d.Args != [6]uint64{} {
		t.Errorf("got %+v", d)
	}
}

func BenchmarkEvaluator(b *testing.B) {
	p, opts := evalBenchPolicy()
	ev, err := p.Evaluator(opts)
	if err != nil {
		b.Fatal(err)
	}
	for _, c := range []struct {
		name string
		nr   int32
		args []uint64
	}{{"read", 0, nil}, {"socket", 41, []uint64{17}}, {"unknown", 9999, nil}} {
		d := ArchX86_64.Data(c.nr, c.args...)
		b.Run("Evaluator/"+c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_ = ev.Evaluate(ArchX86_64, d)
			}
		})
		b.Run("EvaluateWith/"+c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := p.EvaluateWith(ArchX86_64, d, opts); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
