package seccomp

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/internal/testenv"
)

var orders = []binary.ByteOrder{binary.LittleEndian, binary.BigEndian}

// runProg runs prog on d under order.
func runProg(t testing.TB, prog []cbpf.RawInstruction, order binary.ByteOrder, d *Data) Action {
	t.Helper()
	vm, err := NewFilter(prog, order)
	if err != nil {
		t.Fatalf("NewRaw: %v", err)
	}
	v, err := vm.Run(d)
	if err != nil {
		t.Fatalf("Filter.Run: %v", err)
	}
	return Action(v)
}

// checkAgainstEvaluate runs d through the compiled policy for both byte
// orders and compares with Evaluate.
func checkAgainstEvaluate(t testing.TB, p *Policy, arch Arch, d Data) {
	t.Helper()
	d.Arch = arch.AuditArch()
	want := p.Evaluate(arch, &d)
	for _, order := range orders {
		prog, err := p.CompileWith(CompileOptions{ByteOrder: order, Multiplexed: MultiplexLibseccomp})
		if err != nil {
			t.Fatal(err)
		}
		if got := runProg(t, prog, order, &d); got != want {
			t.Fatalf("%v nr=%d args=%#x order=%v: filter returned %v, Evaluate %v", arch, d.NR, d.Args, order, got, want)
		}
	}
}

func TestRealTablesPresent(t *testing.T) {
	if nr, ok := ArchX86_64.Syscall("read"); !ok || nr != 0 {
		t.Fatalf("x86_64 read = %d, %v; syscall tables missing", nr, ok)
	}
}

var edgeValues = []uint64{
	0, 1, 2, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffffe, 0xffffffff,
	1 << 32, 1<<32 + 1, 1<<32 - 1 + 1<<32, 0x7fffffffffffffff, 1 << 63, 1<<63 + 1,
	0xfffffffeffffffff, 0xffffffff00000000, 0xffffffff00000001, 0xfffffffffffffffe, 0xffffffffffffffff,
	0x00000001ffffffff, 0x0000000200000000, 0x123456789abcdef0,
}

// TestArgComparisonsExhaustive tests every operator at edge values for the
// condition value and the argument, against the Go semantics.
func TestArgComparisonsExhaustive(t *testing.T) {
	ops := []Op{OpNotEqual, OpLessThan, OpLessEqual, OpEqual, OpGreaterEqual, OpGreaterThan}
	for _, op := range ops {
		for _, v := range edgeValues {
			p := &Policy{
				DefaultAction: ActErrno(1),
				Arches:        []Arch{ArchX86_64},
				Rules:         []Rule{{Syscall: "read", Action: ActAllow, Conds: []Cond{{Arg: 3, Op: op, Value: v}}}},
			}
			for _, order := range orders {
				prog, err := p.CompileWith(CompileOptions{ByteOrder: order})
				if err != nil {
					t.Fatal(err)
				}
				for _, arg := range edgeValues {
					d := Data{NR: 0, Arch: uint32(ArchX86_64)}
					d.Args[3] = arg
					want := ActErrno(1)
					if condHolds(Cond{Op: op, Value: v}, arg) {
						want = ActAllow
					}
					if got := runProg(t, prog, order, &d); got != want {
						t.Fatalf("op %d value %#x arg %#x order %v: got %v want %v", op, v, arg, order, got, want)
					}
					if ev := p.Evaluate(ArchX86_64, &d); ev != want {
						t.Fatalf("Evaluate op %d value %#x arg %#x: got %v want %v", op, v, arg, ev, want)
					}
				}
			}
		}
	}
}

func TestMaskedEqualExhaustive(t *testing.T) {
	masks := []uint64{0, 1, 0xffffffff, 0xffffffff00000000, 0xffffffffffffffff, 0x80000000, 1 << 63, 0xf0f0f0f00f0f0f0f}
	for _, m := range masks {
		for _, v := range edgeValues {
			for _, dv := range []uint64{v & m, v, 0, m, 1} {
				p := &Policy{
					DefaultAction: ActKillProcess,
					Arches:        []Arch{ArchX86_64},
					Rules:         []Rule{{Syscall: "read", Action: ActAllow, Conds: []Cond{{Arg: 5, Op: OpMaskedEqual, Value: m, ValueTwo: dv}}}},
				}
				for _, order := range orders {
					prog, err := p.CompileWith(CompileOptions{ByteOrder: order})
					if err != nil {
						t.Fatal(err)
					}
					for _, arg := range []uint64{v, dv, v ^ 1, 0, ^uint64(0)} {
						d := Data{NR: 0, Arch: uint32(ArchX86_64)}
						d.Args[5] = arg
						want := ActKillProcess
						if arg&m == dv&m {
							want = ActAllow
						}
						if got := runProg(t, prog, order, &d); got != want {
							t.Fatalf("mask %#x datum %#x arg %#x order %v: got %v want %v", m, dv, arg, order, got, want)
						}
					}
				}
			}
		}
	}
}

func TestMultipleConditionsAnd(t *testing.T) {
	p := &Policy{
		DefaultAction: ActErrno(13),
		Arches:        []Arch{ArchX86_64},
		Rules: []Rule{{Syscall: "socket", Action: ActAllow, Conds: []Cond{
			{Arg: 0, Op: OpEqual, Value: 2},
			{Arg: 1, Op: OpMaskedEqual, Value: 0xf, ValueTwo: 1},
			{Arg: 2, Op: OpLessThan, Value: 1 << 40},
		}}},
	}
	nr, _ := ArchX86_64.Syscall("socket")
	for _, a0 := range []uint64{1, 2} {
		for _, a1 := range []uint64{1, 0x11, 2} {
			for _, a2 := range []uint64{0, 1 << 40, 1<<40 - 1} {
				checkAgainstEvaluate(t, p, ArchX86_64, Data{NR: nr, Args: [6]uint64{a0, a1, a2}})
			}
		}
	}
}

func TestPrecedence(t *testing.T) {
	p := &Policy{
		DefaultAction: ActAllow,
		Arches:        []Arch{ArchX86_64},
		Rules: []Rule{
			{Syscall: "read", Action: ActAllow},
			{Syscall: "read", Action: ActErrno(13), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 1}}},
			{Syscall: "read", Action: ActErrno(1), Conds: []Cond{{Arg: 0, Op: OpGreaterEqual, Value: 1}}},
			{Syscall: "read", Action: ActLog},
			{Syscall: "read", Action: ActKillProcess, Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 7}}},
			{Syscall: "read", Action: ActTrap, Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 5}}},
			{Syscall: "write", Action: ActKillThread},
		},
	}
	cases := []struct {
		nr   int32
		arg0 uint64
		want Action
	}{
		{0, 0, ActLog},                 // Log beats Allow
		{0, 1, ActErrno(1)},            // smaller errno wins in the class
		{0, 2, ActErrno(1)},            //
		{0, 5, ActTrap},                // Trap beats Errno
		{0, 7, ActKillProcess},         // KillProcess beats all
		{1, 0, ActKillThread},          // default is Allow, the rule is stricter
		{2, 0, ActAllow},               // open: default
		{-1, 0, ActAllow},              // -1 (tracer skip) is native: default
		{0x40000000, 0, ActKillThread}, // x32 number on an x86_64-only policy
	}
	for _, tc := range cases {
		d := Data{NR: tc.nr, Arch: uint32(ArchX86_64), Args: [6]uint64{tc.arg0}}
		if got := p.Evaluate(ArchX86_64, &d); got != tc.want {
			t.Errorf("Evaluate nr=%d arg0=%d = %v, want %v", tc.nr, tc.arg0, got, tc.want)
		}
		checkAgainstEvaluate(t, p, ArchX86_64, d)
	}
}

func TestBadArch(t *testing.T) {
	p := &Policy{
		DefaultAction: ActAllow,
		BadArchAction: ActErrno(38),
		Arches:        []Arch{ArchX86_64, ArchAARCH64},
		Rules:         []Rule{{Syscall: "read", Action: ActKillProcess}},
	}
	prog, err := p.Compile()
	if err != nil {
		t.Fatal(err)
	}
	d := Data{NR: 0, Arch: uint32(ArchARM)}
	if got := runProg(t, prog, binary.NativeEndian, &d); got != ActErrno(38) {
		t.Errorf("bad arch = %v", got)
	}
	// Zero BadArchAction is KILL_THREAD, libseccomp's default.
	p.BadArchAction = 0
	prog, _ = p.Compile()
	if got := runProg(t, prog, binary.NativeEndian, &d); got != ActKillThread {
		t.Errorf("zero bad arch action = %v", got)
	}
	if got := p.Evaluate(ArchARM, &d); got != ActKillThread {
		t.Errorf("Evaluate bad arch = %v", got)
	}
}

func TestMultiArchX32(t *testing.T) {
	rules := []Rule{
		{Syscall: "read", Action: ActKillProcess},
		{Syscall: "write", Action: ActErrno(7)},
		{Syscall: "getpid", Action: ActAllow},
	}
	mk := func(arches ...Arch) *Policy {
		return &Policy{DefaultAction: ActLog, BadArchAction: ActTrap, Arches: arches, Rules: rules}
	}
	for _, arches := range [][]Arch{
		{ArchX86_64}, {ArchX32}, {ArchX86_64, ArchX32}, {ArchX32, ArchX86_64, ArchI386},
		{ArchX32, ArchAARCH64}, Arches(),
	} {
		p := mk(arches...)
		for _, arch := range Arches() {
			for _, name := range []string{"read", "write", "getpid", "open", "nosuchcall"} {
				nr, ok := arch.Syscall(name)
				if !ok {
					nr = 9999
				}
				for _, n := range []int32{nr, nr ^ 0x40000000, nr + 1, -1, 0, 1 << 30, int32(-1 << 31)} {
					checkAgainstEvaluate(t, p, arch, Data{NR: n})
				}
			}
		}
	}
	// Spot checks of the documented behaviour.
	x64, _ := ArchX86_64.Syscall("read")
	x32, _ := ArchX32.Syscall("read")
	if x32&X32SyscallBit == 0 {
		t.Fatalf("x32 read = %#x lacks the x32 bit", x32)
	}
	run := func(p *Policy, nr int32) Action {
		prog, err := p.Compile()
		if err != nil {
			t.Fatal(err)
		}
		return runProg(t, prog, binary.NativeEndian, &Data{NR: nr, Arch: uint32(ArchX86_64)})
	}
	if got := run(mk(ArchX86_64), x32); got != ActTrap {
		t.Errorf("x32 call on x86_64-only policy = %v, want bad-arch action", got)
	}
	if got := run(mk(ArchX32), x64); got != ActTrap {
		t.Errorf("x86_64 call on x32-only policy = %v, want bad-arch action", got)
	}
	if got := run(mk(ArchX86_64, ArchX32), x32); got != ActKillProcess {
		t.Errorf("x32 read = %v", got)
	}
	if got := run(mk(ArchX86_64, ArchX32), x64); got != ActKillProcess {
		t.Errorf("x86_64 read = %v", got)
	}
}

func TestI386Multiplexed(t *testing.T) {
	p := &Policy{
		DefaultAction: ActAllow,
		Arches:        []Arch{ArchI386},
		Rules: []Rule{
			{Syscall: "socket", Action: ActErrno(97), Conds: []Cond{{Arg: 0, Op: OpEqual, Value: 10}}},
			{Syscall: "shmget", Action: ActKillProcess},
			{Syscall: "send", Action: ActTrap},
		},
	}
	call := func(nr int32, args ...uint64) Data {
		d := Data{NR: nr, Arch: uint32(ArchI386)}
		copy(d.Args[:], args)
		return d
	}
	direct, _ := ArchI386.Syscall("socket")
	cases := []struct {
		d    Data
		want Action
	}{
		{call(direct, 10), ActErrno(97)},
		{call(direct, 2), ActAllow},
		{call(i386Socketcall, 1), ActErrno(97)}, // SYS_SOCKET; user's arg0 cond is replaced
		{call(i386Socketcall, 9), ActTrap},      // SYS_SEND
		{call(i386Socketcall, 2), ActAllow},
		{call(i386IPC, 23), ActKillProcess}, // SHMGET
		{call(i386IPC, 21), ActAllow},
	}
	for _, tc := range cases {
		if got := p.Evaluate(ArchI386, &tc.d); got != tc.want {
			t.Errorf("Evaluate nr=%d args=%v = %v, want %v", tc.d.NR, tc.d.Args[0], got, tc.want)
		}
		checkAgainstEvaluate(t, p, ArchI386, tc.d)
	}
}

func TestValidateErrors(t *testing.T) {
	ok := Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64}}
	cases := []struct {
		name string
		mod  func(p *Policy)
	}{
		{"no arches", func(p *Policy) { p.Arches = nil }},
		{"unknown arch", func(p *Policy) { p.Arches = []Arch{0x1234} }},
		{"duplicate arch", func(p *Policy) { p.Arches = []Arch{ArchARM, ArchARM} }},
		{"bad default", func(p *Policy) { p.DefaultAction = 0x12340000 }},
		{"bad badarch", func(p *Policy) { p.BadArchAction = ActAllow | 1 }},
		{"empty name", func(p *Policy) { p.Rules = []Rule{{Action: ActAllow}} }},
		{"bad rule action", func(p *Policy) { p.Rules = []Rule{{Syscall: "read", Action: 0x00010000}} }},
		{"arg index", func(p *Policy) {
			p.Rules = []Rule{{Syscall: "read", Action: ActAllow, Conds: []Cond{{Arg: 6, Op: OpEqual}}}}
		}},
		{"op zero", func(p *Policy) {
			p.Rules = []Rule{{Syscall: "read", Action: ActAllow, Conds: []Cond{{Op: 0}}}}
		}},
		{"op high", func(p *Policy) {
			p.Rules = []Rule{{Syscall: "read", Action: ActAllow, Conds: []Cond{{Op: 8}}}}
		}},
	}
	for _, tc := range cases {
		p := ok
		tc.mod(&p)
		if _, err := p.Compile(); err == nil {
			t.Errorf("%s: no error", tc.name)
		} else {
			t.Logf("%s: %v", tc.name, err)
		}
	}
	if _, err := ok.CompileWith(CompileOptions{ByteOrder: weirdOrder{binary.LittleEndian}}); err == nil {
		t.Error("odd byte order accepted")
	}
	if _, err := ok.Compile(); err != nil {
		t.Errorf("valid policy: %v", err)
	}
}

type weirdOrder struct{ binary.ByteOrder }

func (weirdOrder) Uint32([]byte) uint32 { return 0x01000000 }

func TestTooLong(t *testing.T) {
	// Each distinct conditional rule needs its own instructions: exceed 4096.
	p := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64}}
	k := uint64(0)
	for name := range ArchX86_64.Syscalls() {
		k++
		for i := range uint64(10) {
			p.Rules = append(p.Rules, Rule{Syscall: name, Action: ActErrno(uint16(i + 1)), Conds: []Cond{
				{Arg: 0, Op: OpMaskedEqual, Value: 0xf0f0f0f0f0f0f0f0 >> i, ValueTwo: 0},
				{Arg: 1, Op: OpGreaterThan, Value: k<<32 + i},
			}})
		}
	}
	_, err := p.Compile()
	if !errors.Is(err, bpf.ErrInvalidProgram) {
		t.Fatalf("err = %v, want ErrInvalidProgram", err)
	}
}

// TestLongJumps builds policies that need far jumps: a chain longer than 255
// instructions between a condition and its failure target, and a wide tree.
func TestLongJumps(t *testing.T) {
	testenv.SkipUnderRace(t)
	var rules []Rule
	// Many conditional rules on one syscall: the first rule's failure jump
	// has to skip a very long chain tail? No: failures go to the next rule,
	// but the last rule's and early conditions' targets cross big blocks.
	for i := range uint64(60) {
		rules = append(rules, Rule{Syscall: "read", Action: ActErrno(uint16(100 + i)), Conds: []Cond{
			{Arg: 0, Op: OpMaskedEqual, Value: 0xffff0000ffff0000, ValueTwo: i << 16},
			{Arg: 1, Op: OpLessEqual, Value: i<<33 | 5},
			{Arg: 2, Op: OpNotEqual, Value: i},
		}})
	}
	// Alternating actions for every syscall: many intervals.
	n := 0
	for name := range ArchX86_64.Syscalls() {
		act := ActAllow
		if n%2 == 0 {
			act = ActErrno(uint16(n%5 + 1))
		}
		rules = append(rules, Rule{Syscall: name, Action: act, Conds: []Cond{{Arg: 0, Op: OpEqual, Value: uint64(n % 3)}}})
		n++
	}
	p := &Policy{DefaultAction: ActKillProcess, Arches: []Arch{ArchX86_64, ArchX32}, Rules: rules}
	prog, err := p.Compile()
	if err != nil {
		t.Fatal(err)
	}
	longJA := 0
	for _, in := range prog {
		if in.Op == opJA && in.K > 255 {
			longJA++
		}
	}
	t.Logf("%d instructions, %d JA with offset > 255", len(prog), longJA)
	if longJA == 0 {
		t.Error("policy did not force any long jump")
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 300 {
		arch := p.Arches[rng.IntN(len(p.Arches))]
		var d Data
		d.NR = int32(rng.IntN(500))
		if arch == ArchX32 {
			d.NR |= X32SyscallBit
		}
		for i := range d.Args {
			d.Args[i] = edgeValues[rng.IntN(len(edgeValues))]
		}
		d.Args[0] = uint64(rng.IntN(3))
		if rng.IntN(2) == 0 {
			d.Args[0] = uint64(rng.IntN(60)) << 16
		}
		checkAgainstEvaluate(t, p, arch, d)
	}
}

func TestAssemblerRelaxation(t *testing.T) {
	// A conditional jump over 300 instructions on both sides.
	var a assembler
	tl, fl := a.newLabel(), a.newLabel()
	a.ldAbs(0)
	a.jmp(opJEQ, 5, tl, fl)
	for range 300 {
		a.ldAbs(4)
	}
	a.bind(tl)
	a.ret(1)
	a.bind(fl)
	a.ret(2)
	prog, err := a.assemble()
	if err != nil {
		t.Fatal(err)
	}
	if len(prog) != 1+3+300+2 {
		t.Fatalf("len = %d", len(prog))
	}
	if err := ValidateFilter(prog); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		nr   int32
		want Action
	}{{5, 1}, {6, 2}} {
		vm, _ := NewFilter(prog, binary.NativeEndian)
		got, err := vm.Run(&Data{NR: c.nr})
		if err != nil || got != c.want {
			t.Errorf("nr %d: got %d, %v; want %d", c.nr, got, err, c.want)
		}
	}
	// One far side only, each way.
	for _, farTrue := range []bool{true, false} {
		var a assembler
		near, far := a.newLabel(), a.newLabel()
		a.ldAbs(0)
		if farTrue {
			a.jmp(opJEQ, 5, far, near)
		} else {
			a.jmp(opJEQ, 5, near, far)
		}
		a.bind(near)
		a.ret(1)
		for range 300 {
			a.ldAbs(4)
		}
		a.bind(far)
		a.ret(2)
		prog, err := a.assemble()
		if err != nil {
			t.Fatal(err)
		}
		if len(prog) != 1+2+1+300+1 {
			t.Fatalf("len = %d", len(prog))
		}
		vm, _ := NewFilter(prog, binary.NativeEndian)
		for _, nr := range []int32{5, 6} {
			got, _ := vm.Run(&Data{NR: nr})
			want := Action(1)
			if (nr == 5) == farTrue {
				want = 2
			}
			if got != want {
				t.Errorf("farTrue=%v nr=%d got %d want %d", farTrue, nr, got, want)
			}
		}
	}
}

func TestUnknownNamesSkipped(t *testing.T) {
	p := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64},
		Rules: []Rule{{Syscall: "definitely_not_a_syscall", Action: ActKillProcess}}}
	prog, err := p.Compile()
	if err != nil {
		t.Fatal(err)
	}
	for nr := range int32(500) {
		d := Data{NR: nr, Arch: uint32(ArchX86_64)}
		if got := runProg(t, prog, binary.NativeEndian, &d); got != ActAllow {
			t.Fatalf("nr %d: %v", nr, got)
		}
	}
}

// randomPolicy builds a policy from rng over a small syscall pool.
func randomPolicy(rng *rand.Rand) *Policy {
	pool := []string{"read", "write", "open", "socket", "ptrace", "getpid", "clone", "mmap", "send", "shmget", "socketcall", "bogus"}
	acts := []Action{ActKillProcess, ActKillThread, ActTrap, ActErrno(1), ActErrno(13), ActNotify, ActTrace(3), ActLog, ActAllow}
	p := &Policy{DefaultAction: acts[rng.IntN(len(acts))], BadArchAction: acts[rng.IntN(len(acts))]}
	all := Arches()
	rng.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	p.Arches = all[:1+rng.IntN(len(all))]
	vals := func() uint64 {
		if rng.IntN(3) == 0 {
			return rng.Uint64()
		}
		return edgeValues[rng.IntN(len(edgeValues))]
	}
	for range rng.IntN(14) {
		r := Rule{Syscall: pool[rng.IntN(len(pool))], Action: acts[rng.IntN(len(acts))]}
		for range rng.IntN(4) {
			r.Conds = append(r.Conds, Cond{
				Arg: uint8(rng.IntN(3)), Op: Op(1 + rng.IntN(7)), Value: vals(), ValueTwo: vals(),
			})
		}
		p.Rules = append(p.Rules, r)
	}
	return p
}

func randomCall(rng *rand.Rand, p *Policy) (Arch, Data) {
	arch := p.Arches[rng.IntN(len(p.Arches))]
	var d Data
	if rng.IntN(8) == 0 {
		arch = Arches()[rng.IntN(len(Arches()))]
	}
	d.Arch = arch.AuditArch()
	if len(p.Rules) > 0 && rng.IntN(4) != 0 {
		r := p.Rules[rng.IntN(len(p.Rules))]
		if nr, ok := arch.Syscall(r.Syscall); ok {
			d.NR = nr
		} else if m, ok := i386Mux[r.Syscall]; ok && arch == ArchI386 {
			d.NR = int32(m.nr)
		}
		if rng.IntN(10) == 0 {
			d.NR ^= X32SyscallBit
		}
	} else {
		d.NR = int32(rng.Uint32() >> (rng.IntN(3) * 10))
	}
	for i := range d.Args {
		d.Args[i] = edgeValues[rng.IntN(len(edgeValues))]
		if rng.IntN(5) == 0 {
			d.Args[i] = rng.Uint64()
		}
	}
	// Steer arg0 to the i386 sub-call numbers now and then.
	if rng.IntN(3) == 0 {
		d.Args[0] = uint64(rng.IntN(25))
	}
	// Reuse the values rules compare against.
	if len(p.Rules) > 0 && rng.IntN(2) == 0 {
		r := p.Rules[rng.IntN(len(p.Rules))]
		for _, cd := range r.Conds {
			switch rng.IntN(3) {
			case 0:
				d.Args[cd.Arg] = cd.Value
			case 1:
				d.Args[cd.Arg] = cd.Value + 1
			default:
				d.Args[cd.Arg] = cd.Value - 1
			}
		}
	}
	return arch, d
}

// randomOptions picks a target kernel, an action fallback and unknown-syscall
// options.
func randomOptions(rng *rand.Rand, order binary.ByteOrder) CompileOptions {
	kernels := []bpf.KernelVersion{{}, {Major: 3, Minor: 5}, {Major: 4, Minor: 13}, {Major: 4, Minor: 14}, {Major: 4, Minor: 19}, {Major: 5, Minor: 0}, {Major: 5, Minor: 2}, {Major: 6, Minor: 1}}
	o := CompileOptions{ByteOrder: order, Multiplexed: MultiplexLibseccomp, Kernel: kernels[rng.IntN(len(kernels))]}
	if rng.IntN(2) == 0 {
		o.ActionFallback = FallbackDowngrade
	}
	if rng.IntN(2) == 0 {
		o.UnknownSyscalls = UnknownSyscallsErrno
		if rng.IntN(3) == 0 {
			o.UnknownSyscallErrno = uint16(1 + rng.IntN(200))
		}
	}
	return o
}

// fuzzCheck compiles a random policy for a random target and checks the
// filter against EvaluateWith on random calls, including ones near the
// limit of the unknown-syscall stub.
func fuzzCheck(t *testing.T, seed1, seed2 uint64, big bool) {
	rng := rand.New(rand.NewPCG(seed1, seed2))
	p := randomPolicy(rng)
	// Give some conditions a width, and limit some rules to a random subset
	// of the policy's architectures.
	for i := range p.Rules {
		for j := range p.Rules[i].Conds {
			p.Rules[i].Conds[j].Width = []uint8{0, 0, 32, 64}[rng.IntN(4)]
		}
		if rng.IntN(4) == 0 {
			p.Rules[i].Arches = slices.DeleteFunc(slices.Clone(p.Arches), func(Arch) bool { return rng.IntN(2) == 0 })
		}
	}
	var order binary.ByteOrder = binary.LittleEndian
	if big {
		order = binary.BigEndian
	}
	opts := randomOptions(rng, order)
	prog, err := p.CompileWith(opts)
	_, evErr := p.EvaluateWith(p.Arches[0], &Data{}, opts)
	if (err == nil) != (evErr == nil) {
		t.Fatalf("policy %+v opts %+v: CompileWith err %v, EvaluateWith err %v", p, opts, err, evErr)
	}
	if err != nil {
		if !errors.Is(err, ErrActionUnsupported) || opts.ActionFallback != FallbackError || opts.Kernel.IsZero() {
			t.Fatalf("compile %+v opts %+v: %v", p, opts, err)
		}
		return
	}
	vm, err := NewFilter(prog, order)
	if err != nil {
		t.Fatal(err)
	}
	for range 32 {
		arch, d := randomCall(rng, p)
		if rng.IntN(3) == 0 {
			// Around the numbers of the policy's syscalls and of clone3.
			names := []string{"clone3", "openat2", "exit_group", "read"}
			if len(p.Rules) > 0 {
				names = append(names, p.Rules[rng.IntN(len(p.Rules))].Syscall)
			}
			if nr, ok := arch.Syscall(names[rng.IntN(len(names))]); ok {
				d.NR = nr + int32(rng.IntN(3)) - 1
			}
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

func TestCompileRandom(t *testing.T) {
	for i := range uint64(400) {
		fuzzCheck(t, i, i*7+1, i%2 == 0)
	}
}

// FuzzCompile compiles a random policy and checks the filter against
// [Policy.Evaluate] on random calls.
func FuzzCompile(f *testing.F) {
	f.Add(uint64(1), uint64(2), false)
	f.Add(uint64(99), uint64(7), true)
	f.Fuzz(func(t *testing.T, s1, s2 uint64, big bool) { fuzzCheck(t, s1, s2, big) })
}

func TestActionString(t *testing.T) {
	for a, want := range map[Action]string{
		ActAllow: "ALLOW", ActErrno(13): "ERRNO(13)", ActKillProcess: "KILL_PROCESS", ActTrace(2): "TRACE(2)", ActErrno(0): "ERRNO(0)",
	} {
		if a.String() != want {
			t.Errorf("%#x = %q, want %q", uint32(a), a.String(), want)
		}
	}
}

// TestNarrowArchitectures checks that the 32-bit ABIs compare only the low
// word of arguments and values, as libseccomp does.
func TestNarrowArchitectures(t *testing.T) {
	for _, arch := range []Arch{ArchI386, ArchARM, ArchX32, ArchX86_64} {
		nr, ok := arch.Syscall("read")
		if !ok {
			t.Fatalf("%v: no read", arch)
		}
		narrow := is32bit(arch)
		for _, op := range []Op{OpNotEqual, OpLessThan, OpLessEqual, OpEqual, OpGreaterEqual, OpGreaterThan, OpMaskedEqual} {
			for _, v := range []uint64{0, 1, 0x80000000, 0xffffffff, 0x100000000, 0x100000001, 0xffffffff00000001, 1 << 63} {
				cd := Cond{Arg: 1, Op: op, Value: v}
				if op == OpMaskedEqual {
					cd.ValueTwo = v >> 1
				}
				p := &Policy{DefaultAction: ActKillProcess, Arches: []Arch{arch}, Rules: []Rule{{Syscall: "read", Action: ActAllow, Conds: []Cond{cd}}}}
				for _, arg := range edgeValues {
					d := Data{NR: nr, Arch: arch.AuditArch(), Args: [6]uint64{0, arg}}
					rv, ra := cd, arg
					if narrow {
						rv.Value, rv.ValueTwo, ra = uint64(uint32(cd.Value)), uint64(uint32(cd.ValueTwo)), uint64(uint32(arg))
					}
					want := ActKillProcess
					if condHolds(Cond{Op: op, Value: rv.Value, ValueTwo: rv.ValueTwo & rv.Value}, ra) {
						want = ActAllow
					}
					if got := p.Evaluate(arch, &d); got != want {
						t.Fatalf("%v op %d value %#x arg %#x: Evaluate %v, want %v", arch, op, v, arg, got, want)
					}
					checkAgainstEvaluate(t, p, arch, d)
				}
			}
		}
	}
	// socketcall arg0 with a high word still selects SYS_SOCKET on i386.
	p := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchI386}, Rules: []Rule{{Syscall: "socket", Action: ActErrno(1)}}}
	d := Data{NR: i386Socketcall, Arch: uint32(ArchI386), Args: [6]uint64{0x100000001}}
	if got := p.Evaluate(ArchI386, &d); got != ActErrno(1) {
		t.Errorf("socketcall with high bits = %v", got)
	}
	checkAgainstEvaluate(t, p, ArchI386, d)
}

// TestMinusOneNative checks libseccomp's treatment of number -1: native on an
// x86_64-only filter, bad architecture for x32 numbers otherwise.
func TestMinusOneNative(t *testing.T) {
	for _, arches := range [][]Arch{{ArchX86_64}, {ArchX32}, {ArchX86_64, ArchX32}} {
		p := &Policy{DefaultAction: ActAllow, BadArchAction: ActTrap, Arches: arches}
		for _, nr := range []int32{-1, -2, 0x40000000, 0x40000001, 0} {
			checkAgainstEvaluate(t, p, ArchX86_64, Data{NR: nr})
		}
		d := Data{NR: -1, Arch: uint32(ArchX86_64)}
		want := ActAllow
		if len(arches) == 1 && arches[0] == ArchX32 {
			want = ActAllow // -1 is >= the x32 bit: x32 tree, no rules
		}
		if got := p.Evaluate(ArchX86_64, &d); got != want {
			t.Errorf("%v: nr -1 = %v, want %v", arches, got, want)
		}
		d.NR = 0x40000001
		if got := p.Evaluate(ArchX86_64, &d); (got == ActTrap) != (len(arches) == 1 && arches[0] == ArchX86_64) {
			t.Errorf("%v: x32 number = %v", arches, got)
		}
	}
}
