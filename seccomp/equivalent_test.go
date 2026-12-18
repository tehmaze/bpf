package seccomp

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/cbpf"
)

// equivPolicy builds a random policy the way fuzzCheck does: widths on some
// conditions and per-rule architecture limits on some rules.
func equivPolicy(rng *rand.Rand) *Policy {
	p := randomPolicy(rng)
	for i := range p.Rules {
		for j := range p.Rules[i].Conds {
			p.Rules[i].Conds[j].Width = []uint8{0, 0, 32, 64}[rng.IntN(4)]
		}
		if rng.IntN(4) == 0 {
			p.Rules[i].Arches = slices.DeleteFunc(slices.Clone(p.Arches), func(Arch) bool { return rng.IntN(2) == 0 })
		}
	}
	return p
}

// clonePolicy copies p deeply enough to change it.
func clonePolicy(p *Policy) *Policy {
	q := *p
	q.Arches = slices.Clone(p.Arches)
	q.Rules = slices.Clone(p.Rules)
	for i := range q.Rules {
		q.Rules[i].Conds = slices.Clone(q.Rules[i].Conds)
		q.Rules[i].Arches = slices.Clone(q.Rules[i].Arches)
	}
	return &q
}

// mutate changes one aspect of a copy of p.
func mutate(rng *rand.Rand, p *Policy) *Policy {
	q := clonePolicy(p)
	acts := []Action{ActKillProcess, ActKillThread, ActTrap, ActErrno(1), ActErrno(13), ActNotify, ActTrace(3), ActLog, ActAllow}
	switch rng.IntN(6) {
	case 0:
		q.DefaultAction = acts[rng.IntN(len(acts))]
	case 1:
		q.BadArchAction = acts[rng.IntN(len(acts))]
	case 2:
		if len(q.Arches) > 1 {
			i := rng.IntN(len(q.Arches))
			q.Arches = slices.Delete(q.Arches, i, i+1)
		}
	case 3:
		if len(q.Rules) > 0 {
			i := rng.IntN(len(q.Rules))
			q.Rules[i].Action = acts[rng.IntN(len(acts))]
		}
	case 4:
		if len(q.Rules) > 0 {
			r := &q.Rules[rng.IntN(len(q.Rules))]
			if len(r.Conds) > 0 {
				c := &r.Conds[rng.IntN(len(r.Conds))]
				c.Value += uint64(1 + rng.IntN(3))
			}
		}
	default:
		if len(q.Rules) > 0 {
			r := &q.Rules[rng.IntN(len(q.Rules))]
			if len(r.Conds) > 0 {
				c := &r.Conds[rng.IntN(len(r.Conds))]
				c.Width = map[uint8]uint8{0: 32, 32: 64, 64: 32}[c.Width]
			}
		}
	}
	return q
}

func orderOf(big bool) binary.ByteOrder {
	if big {
		return binary.BigEndian
	}
	return binary.LittleEndian
}

// equivCheck compiles one random policy in different ways, which must be
// equivalent, and a mutated copy, which Equivalent must tell apart whenever
// the policies evaluate differently on the witness.
func equivCheck(t *testing.T, seed1, seed2 uint64, big bool) {
	t.Helper()
	rng := rand.New(rand.NewPCG(seed1, seed2))
	p := equivPolicy(rng)
	order := orderOf(big)
	opts := randomOptions(rng, order)
	opts.NoOptimize = false
	opts.Layout = LayoutTree
	base, err := p.CompileWith(opts)
	if err != nil {
		return // an action the target kernel lacks
	}
	deco := DecompileByteOrder(order)
	for _, v := range []struct {
		name       string
		noOptimize bool
		layout     Layout
	}{{"unoptimized", true, LayoutTree}, {"compact", false, LayoutCompact}, {"compact unoptimized", true, LayoutCompact}} {
		o := opts
		o.NoOptimize, o.Layout = v.noOptimize, v.layout
		other, err := p.CompileWith(o)
		if err != nil {
			t.Fatalf("policy %+v opts %+v: %s: %v", p, o, v.name, err)
		}
		eq, w, err := Equivalent(base, other, deco)
		if err != nil {
			t.Fatalf("policy %+v opts %+v: %s: %v", p, o, v.name, err)
		}
		if !eq {
			t.Fatalf("policy %+v opts %+v: %s differs from the default compile on %+v", p, o, v.name, w)
		}
	}

	q := mutate(rng, p)
	mutated, err := q.CompileWith(opts)
	if err != nil {
		return
	}
	eq, w, err := Equivalent(base, mutated, deco)
	if err != nil {
		t.Fatalf("policy %+v mutated %+v opts %+v: %v", p, q, opts, err)
	}
	if !eq {
		want, err := p.EvaluateWith(Arch(w.Arch), w, opts)
		if err != nil {
			t.Fatal(err)
		}
		got, err := q.EvaluateWith(Arch(w.Arch), w, opts)
		if err != nil {
			t.Fatal(err)
		}
		if want == got {
			t.Fatalf("policy %+v mutated %+v opts %+v: witness %+v gives %v from both", p, q, opts, w, want)
		}
		return
	}
	// Equal: the policies must agree on random calls.
	fa, err := NewFilter(base, order)
	if err != nil {
		t.Fatal(err)
	}
	fb, err := NewFilter(mutated, order)
	if err != nil {
		t.Fatal(err)
	}
	for range 64 {
		_, d := randomCall(rng, p)
		x, _ := fa.Run(&d)
		y, _ := fb.Run(&d)
		if x != y {
			t.Fatalf("policy %+v mutated %+v opts %+v: reported equal, but %+v gives %v and %v", p, q, opts, d, x, y)
		}
	}
}

func TestEquivalentRandom(t *testing.T) {
	for i := range uint64(300) {
		equivCheck(t, i, i*13+5, i%2 == 1)
	}
}

// FuzzEquivalent compiles a random policy in several ways and a mutated copy,
// and checks what Equivalent says against them.
func FuzzEquivalent(f *testing.F) {
	f.Add(uint64(1), uint64(2), false)
	f.Add(uint64(99), uint64(7), true)
	f.Fuzz(func(t *testing.T, s1, s2 uint64, big bool) { equivCheck(t, s1, s2, big) })
}

func TestEquivalentIdentical(t *testing.T) {
	for _, name := range fixtureNames(t) {
		prog := loadBin(t, name)
		eq, w, err := Equivalent(prog, slices.Clone(prog))
		if err != nil || !eq || w != nil {
			t.Errorf("%s: got %v %v %v, want equal", name, eq, w, err)
		}
	}
}

// handPolicy is the base of the one-change tests: two architectures, a plain
// rule, a rule with a 64-bit condition and a masked one.
func handPolicy() *Policy {
	return &Policy{
		DefaultAction: ActErrno(1),
		BadArchAction: ActKillProcess,
		Arches:        []Arch{ArchX86_64, ArchAARCH64, ArchI386},
		Rules: []Rule{
			{Syscall: "read", Action: ActAllow},
			{Syscall: "write", Action: ActAllow, Conds: []Cond{{Arg: 1, Op: OpEqual, Value: 0x1_0000_0001}}},
			{Syscall: "mmap", Action: ActErrno(13), Conds: []Cond{{Arg: 2, Op: OpMaskedEqual, Value: 0xf0, ValueTwo: 0x30}}},
			{Syscall: "ptrace", Action: ActKillProcess, Conds: []Cond{{Arg: 0, Op: OpGreaterThan, Value: 7}}},
		},
	}
}

func TestEquivalentOneChange(t *testing.T) {
	tests := []struct {
		name   string
		change func(p *Policy)
	}{
		{"rule action", func(p *Policy) { p.Rules[0].Action = ActErrno(1) }},
		{"errno value", func(p *Policy) { p.Rules[2].Action = ActErrno(14) }},
		{"condition value", func(p *Policy) { p.Rules[3].Conds[0].Value = 8 }},
		{"condition high bits", func(p *Policy) { p.Rules[1].Conds[0].Value = 0x2_0000_0001 }},
		{"mask datum", func(p *Policy) { p.Rules[2].Conds[0].ValueTwo = 0x70 }},
		{"width 32", func(p *Policy) { p.Rules[1].Conds[0].Width = 32 }},
		{"arch removed", func(p *Policy) { p.Arches = p.Arches[:2] }},
		{"default action", func(p *Policy) { p.DefaultAction = ActErrno(2) }},
		{"bad arch action", func(p *Policy) { p.BadArchAction = ActKillThread }},
		{"rule removed", func(p *Policy) { p.Rules = p.Rules[1:] }},
	}
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		opts := CompileOptions{ByteOrder: order, Multiplexed: MultiplexLibseccomp}
		base := handPolicy()
		a, err := base.CompileWith(opts)
		if err != nil {
			t.Fatal(err)
		}
		if eq, w, err := Equivalent(a, a, DecompileByteOrder(order)); err != nil || !eq || w != nil {
			t.Fatalf("self: %v %v %v", eq, w, err)
		}
		for _, tt := range tests {
			t.Run(tt.name+"/"+order.String(), func(t *testing.T) {
				q := handPolicy()
				tt.change(q)
				b, err := q.CompileWith(opts)
				if err != nil {
					t.Fatal(err)
				}
				eq, w, err := Equivalent(a, b, DecompileByteOrder(order))
				if err != nil {
					t.Fatal(err)
				}
				if eq || w == nil {
					t.Fatalf("got equal=%v witness=%v, want a witness", eq, w)
				}
				want, err := base.EvaluateWith(Arch(w.Arch), w, opts)
				if err != nil {
					t.Fatal(err)
				}
				got, err := q.EvaluateWith(Arch(w.Arch), w, opts)
				if err != nil {
					t.Fatal(err)
				}
				if want == got {
					t.Errorf("witness %+v gives %v from both policies", w, want)
				}
			})
		}
	}
}

// TestEquivalentHighHalf checks that the byte order decides which half of an
// argument the witness fills: the programs differ in the high word only.
func TestEquivalentHighHalf(t *testing.T) {
	mk := func(v uint64) *Policy {
		return &Policy{
			DefaultAction: ActKillProcess, Arches: []Arch{ArchX86_64},
			Rules: []Rule{{Syscall: "read", Action: ActAllow, Conds: []Cond{{Arg: 0, Op: OpEqual, Value: v}}}},
		}
	}
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		opts := CompileOptions{ByteOrder: order}
		a, err := mk(0x1_0000_0005).CompileWith(opts)
		if err != nil {
			t.Fatal(err)
		}
		b, err := mk(0x2_0000_0005).CompileWith(opts)
		if err != nil {
			t.Fatal(err)
		}
		eq, w, err := Equivalent(a, b, DecompileByteOrder(order))
		if err != nil || eq {
			t.Fatalf("%v: got %v %v", order, eq, err)
		}
		if hi := w.Args[0] >> 32; hi != 1 && hi != 2 || w.Args[0]&max32 != 5 {
			t.Errorf("%v: witness arg0 %#x, want 0x1_00000005 or 0x2_00000005", order, w.Args[0])
		}
	}
}

// TestEquivalentUnknownArch: two programs that agree on every architecture
// they name but differ on the rest are told apart.
func TestEquivalentUnknownArch(t *testing.T) {
	mk := func(bad Action) []cbpf.RawInstruction {
		p := &Policy{DefaultAction: ActAllow, BadArchAction: bad, Arches: []Arch{ArchAARCH64}}
		prog, err := p.Compile()
		if err != nil {
			t.Fatal(err)
		}
		return prog
	}
	eq, w, err := Equivalent(mk(ActKillProcess), mk(ActKillThread))
	if err != nil || eq {
		t.Fatalf("got %v %v", eq, err)
	}
	if w.Arch == uint32(ArchAARCH64) {
		t.Errorf("witness arch %#x is the known one", w.Arch)
	}
}

// TestEquivalentDataBits: the return value is compared in full.
func TestEquivalentDataBits(t *testing.T) {
	a := []ins{ret(uint32(ActErrno(1)))}
	b := []ins{ret(uint32(ActErrno(2)))}
	eq, w, err := Equivalent(a, b)
	if err != nil || eq || w == nil {
		t.Fatalf("got %v %v %v", eq, w, err)
	}
}

// TestEquivalentInstructionPointer: the instruction pointer words are part of
// the input, and a program that tests them is modelled.
func TestEquivalentInstructionPointer(t *testing.T) {
	a := []ins{ldAbs(offIP + 4), jeq(0, 1, 0), ret(uint32(ActAllow)), ret(uint32(ActKillThread))}
	b := []ins{ret(uint32(ActKillThread))}
	eq, w, err := Equivalent(a, b)
	if err != nil || eq {
		t.Fatalf("got %v %v", eq, err)
	}
	if w.InstructionPointer>>32 == 0 {
		t.Errorf("witness %+v does not take the branch", w)
	}
	if eq, _, err := Equivalent(a, a); err != nil || !eq {
		t.Errorf("self: %v %v", eq, err)
	}
}

// TestEquivalentBitTests: bit tests, masked equality, X-register comparisons
// and arithmetic on constants are modelled and compared exactly.
func TestEquivalentBitTests(t *testing.T) {
	// A: allow when nr has bit 30 set. B: allow when nr >= 1<<30 (and below
	// 1<<31); they differ for negative numbers.
	a := []ins{ldAbs(offNR), jset(0x40000000, 0, 1), ret(uint32(ActAllow)), ret(uint32(ActKillThread))}
	b := []ins{
		ldAbs(offNR), jgt(0x3fffffff, 0, 3), // 0,1
		ldAbs(offNR), jgt(0x7fffffff, 1, 0), // 2,3
		ret(uint32(ActAllow)), ret(uint32(ActKillThread)), // 4,5
	}
	eq, w, err := Equivalent(a, b)
	if err != nil || eq {
		t.Fatalf("got %v %v", eq, err)
	}
	if nr := uint32(w.NR); nr&0x40000000 == 0 || nr < 1<<31 {
		t.Errorf("witness nr %#x: want bit 30 and bit 31 set", nr)
	}
}

func TestEquivalentErrors(t *testing.T) {
	ok := []ins{ret(0)}
	if _, _, err := Equivalent(nil, ok); err == nil {
		t.Error("empty program accepted")
	}
	if _, _, err := Equivalent(ok, []ins{{Op: 0x28, K: 0}, ret(0)}); err == nil || errors.Is(err, ErrNotRepresentable) {
		t.Errorf("a program the kernel rejects: %v", err)
	}
	if _, _, err := Equivalent(ok, ok, DecompileByteOrder(nil)); err == nil {
		t.Error("nil byte order accepted")
	}
	bad := []struct {
		name string
		prog []ins
		pc   int
	}{
		{"alu on argument", []ins{ldAbs(offArg0), {Op: 0x04, K: 1}, jeq(5, 0, 1), ret(0), ret(1)}, 2},
		{"return value from input", []ins{ldAbs(offArg0), {Op: 0x16}}, 1},
		{"two input words", []ins{ldAbs(offArg0), {Op: 0x07}, ldAbs(offArg0 + 8), {Op: 0x1d, Jt: 0, Jf: 1}, ret(0), ret(1)}, 3},
		{"masked ordering", []ins{ldAbs(offArg0), {Op: 0x54, K: 0xf0}, jgt(0x20, 0, 1), ret(0), ret(1)}, 2},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			for _, ab := range [][2][]ins{{tt.prog, ok}, {ok, tt.prog}, {tt.prog, tt.prog}} {
				eq, w, err := Equivalent(ab[0], ab[1])
				var de *DecompileError
				if !errors.Is(err, ErrNotRepresentable) || !errors.As(err, &de) || de.PC != tt.pc {
					t.Fatalf("got %v %v %v, want a DecompileError at pc %d", eq, w, err, tt.pc)
				}
			}
		})
	}
}

func TestEquivalentBudget(t *testing.T) {
	var prog []ins
	for i := range 12 {
		prog = append(prog, ldAbs(uint32(offArg0+4*i)), jeq(uint32(i), 0, 1), ldAbs(uint32(offArg0+4*i)))
	}
	prog = append(prog, ret(uint32(ActAllow)))
	if _, _, err := Equivalent(prog, prog, DecompileBudget(1000)); !errors.Is(err, ErrDecompileBudget) {
		t.Fatalf("got %v, want ErrDecompileBudget", err)
	}
	if eq, _, err := Equivalent(prog, prog); err != nil || !eq {
		t.Fatalf("default budget: %v %v", eq, err)
	}
}

// TestEquivalentDivByZeroX: a division by a zero X register ends the program
// with the result 0, as the VM does.
func TestEquivalentDivByZeroX(t *testing.T) {
	a := []ins{{Op: 0x87}, {Op: 0x3c}, ret(uint32(ActAllow))} // TXA; DIV X; RET allow
	b := []ins{ret(0)}
	eq, w, err := Equivalent(a, b)
	if err != nil || !eq {
		t.Fatalf("got %v %v %v", eq, w, err)
	}
}

// TestEquivalentLibseccomp compares libseccomp's programs with ours, compiled
// from the OCI description and from the decompiled policy, over every input.
func TestEquivalentLibseccomp(t *testing.T) {
	opts := CompileOptions{ByteOrder: binary.LittleEndian, Multiplexed: MultiplexLibseccomp}
	for _, name := range fixtureNames(t) {
		t.Run(name, func(t *testing.T) {
			prog := loadBin(t, name)
			data, err := os.ReadFile(filepath.Join(fixtureDir, name+".oci.json"))
			if err != nil {
				t.Fatal(err)
			}
			oci, err := ParseOCI(data)
			if err != nil {
				t.Fatal(err)
			}
			dec, err := Decompile(prog)
			if err != nil && strings.Contains(err.Error(), "version bits") {
				dec, err = Decompile(prog, DecompileLossy())
			}
			if err != nil {
				t.Fatal(err)
			}
			for what, p := range map[string]*Policy{"ParseOCI": oci, "Decompile": dec} {
				out, err := p.CompileWith(opts)
				if err != nil {
					t.Fatal(err)
				}
				eq, w, err := Equivalent(prog, out)
				if err != nil {
					t.Fatalf("%s: %v", what, err)
				}
				if !eq {
					t.Errorf("%s: differs from libseccomp's program on %+v", what, w)
				}
			}
		})
	}
}

// TestEquivalentSystemd compares the filters systemd's distros installed for
// a unit with our compile of the unit's policy, where the unit installs one
// filter: with several (one per architecture) the policy is their stack, not
// any one program.
func TestEquivalentSystemd(t *testing.T) {
	checked := 0
	for _, o := range loadSystemdOracles(t) {
		files, err := filepath.Glob(filepath.Join(o.dir, o.machine, "*.filters"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			unit := strings.TrimSuffix(filepath.Base(f), ".filters")
			progs, err := readDump(f)
			if err != nil {
				t.Fatal(err)
			}
			if len(progs) != 1 {
				continue
			}
			conf, _ := readUnit(t, unit)
			p, err := ParseSystemd([]byte(conf), SystemdOptions{Release: o.release, Build: o.build, Native: o.native, Kernel: o.kernel})
			if err != nil {
				t.Fatal(err)
			}
			out, err := p.CompileWith(CompileOptions{ByteOrder: binary.LittleEndian, Multiplexed: MultiplexLibseccomp})
			if err != nil {
				t.Fatal(err)
			}
			eq, w, err := Equivalent(progs[0], out)
			if err != nil || !eq {
				t.Errorf("%s %s: got %v %+v %v", o.name(), unit, eq, w, err)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Skip("no single-filter systemd goldens")
	}
}

// TestEquivalentWitnessSearch exercises the search for a value of one word.
func TestEquivalentWitnessSearch(t *testing.T) {
	w := newWC()
	w.requireNe(0xffff0000, 0)
	w.requireNe(0x1, 0)
	if !w.requireNe(max32, 0x10001) {
		t.Fatal("constraint empty")
	}
	v, ok, err := w.pick()
	if err != nil || !ok || v&0xffff0000 == 0 || v&1 == 0 || v == 0x10001 {
		t.Fatalf("got %#x %v %v", v, ok, err)
	}
	// Excluding every value leaves nothing.
	e := newWC()
	e.requireNe(0x80000000, 0)
	if e.requireNe(0x80000000, 0x80000000) {
		t.Fatal("excluding both values of a bit left a value")
	}
	// Several bits whose exclusions leave nothing between them.
	g := newWC()
	g.requireNe(0xa, 0)
	g.requireNe(0x8, 0x8)
	if g.requireNe(0x2, 0x2) {
		t.Fatal("excluding both values of two bits left a value")
	}
}
