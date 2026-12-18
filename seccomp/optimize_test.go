package seccomp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/cbpf"
)

// opJSET is the JMP JSET K opcode, which libseccomp's programs use.
const opJSET = 0x45

// stepRun runs a seccomp program over d and returns its verdict and the
// number of instructions it executed. It knows the instructions the
// compiler emits and those of libseccomp's programs.
func stepRun(t testing.TB, prog []cbpf.RawInstruction, order binary.ByteOrder, d *Data) (Action, int) {
	var buf [DataSize]byte
	d.put(buf[:], order == binary.BigEndian)
	var a uint32
	for pc, steps := 0, 1; pc < len(prog); steps++ {
		in := prog[pc]
		pc++
		switch in.Op {
		case opLdAbsW:
			a = order.Uint32(buf[in.K:])
		case opAndK:
			a &= in.K
		case opJA:
			pc += int(in.K)
		case opJEQ, opJGT, opJGE, opJSET:
			var ok bool
			switch in.Op {
			case opJEQ:
				ok = a == in.K
			case opJGT:
				ok = a > in.K
			case opJGE:
				ok = a >= in.K
			default:
				ok = a&in.K != 0
			}
			if ok {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case opRetK:
			return Action(in.K), steps
		default:
			t.Fatalf("stepRun: opcode %#x at %d", in.Op, pc-1)
		}
	}
	t.Fatal("stepRun: ran off the end")
	return 0, 0
}

// critical returns the values next to every constant of the programs: the
// programs compare the syscall number with constants only, so all numbers
// between two neighbouring critical values take the same path through each
// of them. Testing the critical values covers every number.
func critical(progs ...[]cbpf.RawInstruction) []uint32 {
	set := map[uint32]bool{0: true, 1: true, 0xffffffff: true, 0xfffffffe: true}
	for _, prog := range progs {
		for _, in := range prog {
			switch in.Op {
			case opJEQ, opJGT, opJGE, opJSET, opAndK:
				set[in.K] = true
				set[in.K-1] = true
				set[in.K+1] = true
			}
		}
	}
	out := make([]uint32, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

// variant is one way to compile a policy.
type variant struct {
	name string
	prog []cbpf.RawInstruction
}

// variants compiles p four ways: both layouts, with and without the
// optimizer. The first is the reference, the program as the compiler lays
// it out.
func variants(t testing.TB, p *Policy, opts CompileOptions) []variant {
	t.Helper()
	var out []variant
	for _, v := range []struct {
		name   string
		layout Layout
		noOpt  bool
	}{{"tree", LayoutTree, true}, {"tree+opt", LayoutTree, false}, {"compact", LayoutCompact, true}, {"compact+opt", LayoutCompact, false}} {
		o := opts
		o.Layout, o.NoOptimize = v.layout, v.noOpt
		prog, err := p.CompileWith(o)
		if err != nil {
			t.Fatalf("%s: %v", v.name, err)
		}
		out = append(out, variant{v.name, prog})
	}
	return out
}

// argValues are the argument values the equivalence checks try: the edge
// values of the width and comparison tests and the neighbours of every
// constant the programs compare an argument word with, in the low word, the
// high word and both.
func argValues(progs ...[]cbpf.RawInstruction) []uint64 {
	set := map[uint64]bool{}
	for _, v := range edgeValues {
		set[v] = true
	}
	for _, prog := range progs {
		off := uint32(0) // the word last loaded, in program order
		for _, in := range prog {
			switch in.Op {
			case opLdAbsW:
				off = in.K
			case opJEQ, opJGT, opJGE, opJSET, opAndK:
				if off < 16 {
					continue
				}
				for _, k := range []uint32{in.K - 1, in.K, in.K + 1} {
					set[uint64(k)] = true
					set[uint64(k)<<32] = true
					set[uint64(k)<<32|uint64(k)] = true
					set[0xffffffff00000000|uint64(k)] = true
				}
			}
		}
	}
	out := make([]uint64, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

// checkEquivalent compiles p every way and checks that all variants give
// the same verdict as the unoptimized tree on every syscall number of
// every architecture (through the critical values) with a few argument
// vectors, and on the numbers the rules name with each argument set to
// every value of argValues. It also checks that the optimized tree never
// runs more instructions than the unoptimized one.
func checkEquivalent(t *testing.T, p *Policy, opts CompileOptions) {
	t.Helper()
	order := opts.ByteOrder
	vs := variants(t, p, opts)
	var progs [][]cbpf.RawInstruction
	for _, v := range vs {
		progs = append(progs, v.prog)
	}
	nrs := critical(progs...)
	vals := argValues(progs...)
	bad := 0
	var st stepStats
	check := func(d Data) {
		want, wantSteps := stepRun(t, vs[0].prog, order, &d)
		for _, v := range vs[1:] {
			got, steps := stepRun(t, v.prog, order, &d)
			if got != want {
				if bad++; bad <= 5 {
					t.Errorf("%s: arch %#x nr %#x args %#x: %v, unoptimized tree %v", v.name, d.Arch, uint32(d.NR), d.Args, got, want)
				}
			}
			if v.name == "tree+opt" {
				st.add(wantSteps, steps)
			}
		}
	}
	defer func() { st.check(t) }()
	audits := []uint32{0, 0xc0000000, uint32(ArchX86_64)}
	for _, a := range p.Arches {
		audits = append(audits, a.AuditArch())
	}
	bases := [][6]uint64{{}, {^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}, {1, 2, 0x80000000, 1 << 32, 0xffffffff, 1<<63 + 1}}
	for _, audit := range audits {
		for _, nr := range nrs {
			for _, args := range bases {
				check(Data{Arch: audit, NR: int32(nr), Args: args})
			}
		}
	}
	// The numbers with argument tests: every value in every argument.
	for _, a := range p.Arches {
		seen := map[uint32]bool{}
		for _, r := range p.Rules {
			for _, tg := range ruleTargets(a, r, nil) {
				if len(tg.conds) == 0 || seen[tg.nr] {
					continue
				}
				seen[tg.nr] = true
				for i := range 6 {
					for _, v := range vals {
						for _, base := range bases {
							d := Data{Arch: a.AuditArch(), NR: int32(tg.nr), Args: base}
							d.Args[i] = v
							check(d)
						}
					}
				}
			}
		}
	}
	if bad > 5 {
		t.Errorf("%d mismatches in total", bad)
	}
}

// stepStats compares the instructions the optimized tree executes with the
// unoptimized one, input by input.
type stepStats struct {
	n, worse, better, maxExcess int
	raw, opt                    int
}

func (s *stepStats) add(raw, opt int) {
	s.n++
	s.raw += raw
	s.opt += opt
	switch {
	case opt > raw:
		s.worse++
		s.maxExcess = max(s.maxExcess, opt-raw)
	case opt < raw:
		s.better++
	}
}

// check allows an input one instruction more, the JA trampoline of a
// block shared by distant jumps, and asks that on average the optimized
// tree be no slower.
func (s *stepStats) check(t testing.TB) {
	t.Helper()
	if s.n == 0 {
		return
	}
	t.Logf("%d inputs: %d faster, %d slower (at most +%d), mean %.2f -> %.2f instructions", s.n, s.better, s.worse, s.maxExcess, float64(s.raw)/float64(s.n), float64(s.opt)/float64(s.n))
	if s.maxExcess > 1 || s.opt > s.raw {
		t.Errorf("optimized tree runs slower: %d of %d inputs, at most +%d, %d instructions in total against %d", s.worse, s.n, s.maxExcess, s.opt, s.raw)
	}
}

// fixturePolicy is a policy from testdata with the options it compiles
// with.
type fixturePolicy struct {
	name string
	p    *Policy
	opts CompileOptions
}

func fixturePolicies(t testing.TB) []fixturePolicy {
	t.Helper()
	var out []fixturePolicy
	read := func(path string) []byte {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var files []string
	for _, pat := range []string{"testdata/libseccomp/*.oci.json", "testdata/containers/*.oci.json", "testdata/spo/*.oci.json"} {
		m, _ := filepath.Glob(pat)
		if len(m) == 0 {
			t.Fatalf("no fixtures match %s", pat)
		}

		files = append(files, m...)
	}
	for _, f := range files {
		p, err := ParseOCI(read(f))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if len(p.Arches) == 0 {
			p.Arches = []Arch{ArchX86_64, ArchAARCH64}
		}
		out = append(out, fixturePolicy{f, p, CompileOptions{Multiplexed: MultiplexLibseccomp}})
	}
	docker := read("testdata/docker-default.json")
	for _, a := range []Arch{ArchX86_64, ArchAARCH64} {
		p, err := ParseDocker(docker, DockerOptions{Arch: a, Caps: DockerDefaultCapabilities()})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, fixturePolicy{"docker-default " + a.String(), p, CompileOptions{Multiplexed: MultiplexLibseccomp, UnknownSyscalls: UnknownSyscallsErrno}})
	}
	return out
}

// TestOptimizeEquivalent checks every fixture policy, compiled every way
// and for both byte orders, for identical verdicts.
func TestOptimizeEquivalent(t *testing.T) {
	for _, f := range fixturePolicies(t) {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()
			if testing.Short() && !strings.Contains(f.name, "libseccomp") {
				t.Skip("short")
			}
			for _, order := range orders {
				o := f.opts
				o.ByteOrder = order
				checkEquivalent(t, f.p, o)
			}
		})
	}
}

// optimizeCheck compiles a random policy every way and compares the
// verdicts on random calls and on every critical syscall number.
func optimizeCheck(t *testing.T, seed1, seed2 uint64) {
	rng := rand.New(rand.NewPCG(seed1, seed2))
	p := randomPolicy(rng)
	for i := range p.Rules {
		for j := range p.Rules[i].Conds {
			p.Rules[i].Conds[j].Width = []uint8{0, 0, 32, 64}[rng.IntN(4)]
		}
	}
	order := orders[rng.IntN(2)]
	opts := randomOptions(rng, order)
	opts.ActionFallback = FallbackDowngrade
	vs := variants(t, p, opts)
	var progs [][]cbpf.RawInstruction
	for _, v := range vs {
		progs = append(progs, v.prog)
	}
	nrs := critical(progs...)
	for range 64 {
		arch, d := randomCall(rng, p)
		if rng.IntN(2) == 0 {
			d.NR = int32(nrs[rng.IntN(len(nrs))])
		}
		want, wantSteps := stepRun(t, vs[0].prog, order, &d)
		for _, v := range vs[1:] {
			got, steps := stepRun(t, v.prog, order, &d)
			if got != want {
				t.Fatalf("policy %+v opts %+v\n%s: arch %v call %+v: %v, unoptimized tree %v", p, opts, v.name, arch, d, got, want)
			}
			if v.name == "tree+opt" && steps > wantSteps+1 {
				t.Fatalf("policy %+v opts %+v\n%s: arch %v call %+v: %d instructions, unoptimized tree %d", p, opts, v.name, arch, d, steps, wantSteps)
			}
		}
	}
}

func TestOptimizeRandom(t *testing.T) {
	for i := range uint64(500) {
		optimizeCheck(t, i, i*13+5)
	}
}

// FuzzOptimize compiles random policies with and without the optimizer,
// in both layouts, and compares the verdicts on random calls.
func FuzzOptimize(f *testing.F) {
	f.Add(uint64(1), uint64(2))
	f.Add(uint64(42), uint64(7))
	f.Fuzz(optimizeCheck)
}

// TestOptimizeSizes checks that the optimizer never makes a fixture's
// program longer and that the compact layout is no longer than
// libseccomp's, and logs the sizes.
func TestOptimizeSizes(t *testing.T) {
	for _, name := range fixtureNames(t) {
		data, err := os.ReadFile(filepath.Join(fixtureDir, name+".oci.json"))
		if err != nil {
			t.Fatal(err)
		}
		p, err := ParseOCI(data)
		if err != nil {
			t.Fatal(err)
		}
		vs := variants(t, p, CompileOptions{ByteOrder: binary.LittleEndian, Multiplexed: MultiplexLibseccomp})
		lib := loadBin(t, name)
		t.Logf("%-15s tree %4d  tree+opt %4d  compact %4d  compact+opt %4d  libseccomp %4d", name, len(vs[0].prog), len(vs[1].prog), len(vs[2].prog), len(vs[3].prog), len(lib))
		if len(vs[1].prog) > len(vs[0].prog) || len(vs[3].prog) > len(vs[2].prog) {
			t.Errorf("%s: the optimizer made the program longer", name)
		}
		if len(vs[3].prog) > len(lib) {
			t.Errorf("%s: compact layout %d instructions, libseccomp %d", name, len(vs[3].prog), len(lib))
		}
	}
}

// TestOptimizeExecuted logs the instructions a few common calls and a
// denied one execute, per fixture and variant, next to libseccomp's
// program.
func TestOptimizeExecuted(t *testing.T) {
	calls := []string{"read", "write", "futex", "epoll_wait", "openat"}
	for _, name := range fixtureNames(t) {
		data, err := os.ReadFile(filepath.Join(fixtureDir, name+".oci.json"))
		if err != nil {
			t.Fatal(err)
		}
		p, err := ParseOCI(data)
		if err != nil {
			t.Fatal(err)
		}
		arch := p.Arches[0]
		if slices.Contains(p.Arches, ArchX86_64) {
			arch = ArchX86_64
		}
		vs := variants(t, p, CompileOptions{ByteOrder: binary.LittleEndian, Multiplexed: MultiplexLibseccomp})
		vs = append(vs, variant{"libseccomp", loadBin(t, name)})
		var nrs []int32
		var labels []string
		for _, c := range calls {
			if nr, ok := arch.Syscall(c); ok {
				nrs = append(nrs, nr)
				labels = append(labels, c)
			}
		}
		for _, c := range []string{"ptrace", "reboot", "mount", "kexec_load", "getuid", "getpid"} {
			nr, ok := arch.Syscall(c)
			if !ok {
				continue
			}
			d := Data{Arch: arch.AuditArch(), NR: nr}
			if p.Evaluate(arch, &d) != ActAllow {
				nrs = append(nrs, nr)
				labels = append(labels, "denied:"+c)
				break
			}
		}
		for _, v := range vs {
			var sb strings.Builder
			for i, nr := range nrs {
				d := Data{Arch: arch.AuditArch(), NR: nr}
				_, steps := stepRun(t, v.prog, binary.LittleEndian, &d)
				fmt.Fprintf(&sb, " %s=%d", labels[i], steps)
			}
			t.Logf("%-15s %-8v %-12s%s", name, arch, v.name, sb.String())
		}
	}
}

// TestLayoutFallback builds a policy whose tree is over the 4096
// instruction limit and whose compact layout is not: CompileWith falls
// back to the compact layout, and without the optimizer it fails.
func TestLayoutFallback(t *testing.T) {
	p := &Policy{DefaultAction: ActAllow, Arches: Arches()}
	for _, a := range Arches() {
		for name, nr := range a.Syscalls() {
			if nr%2 == 0 {
				p.Rules = append(p.Rules, Rule{Syscall: name, Action: ActErrno(uint16(nr/2%4 + 1)), Arches: []Arch{a}})
			}
		}
	}
	for i := range uint64(600) {
		p.Rules = append(p.Rules, Rule{Syscall: "write", Action: ActLog, Arches: []Arch{ArchX86_64}, Conds: []Cond{{Arg: 1, Op: OpEqual, Value: i<<32 | i}}})
	}
	opts := CompileOptions{ByteOrder: binary.LittleEndian}
	prog, err := p.CompileWith(opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.Layout = LayoutCompact
	compact, err := p.CompileWith(opts)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(prog, compact) {
		t.Errorf("default layout gave %d instructions, not the compact program of %d", len(prog), len(compact))
	}
	opts.Layout, opts.NoOptimize = LayoutTree, true
	if _, err := p.CompileWith(opts); !errors.Is(err, bpf.ErrInvalidProgram) || !strings.Contains(err.Error(), "the limit is 4096") {
		t.Errorf("unoptimized: err = %v, want the length limit", err)
	}
	rng := rand.New(rand.NewPCG(3, 4))
	for range 2000 {
		arch, d := randomCall(rng, p)
		if rng.IntN(2) == 0 {
			d.Args[1] = uint64(rng.IntN(700)) * (1<<32 + 1)
		}
		want := p.Evaluate(arch, &d)
		if got, _ := stepRun(t, prog, binary.LittleEndian, &d); got != want {
			t.Fatalf("arch %v call %+v: %v, Evaluate %v", arch, d, got, want)
		}
	}
}

func TestUnknownLayout(t *testing.T) {
	p := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64}}
	if _, err := p.CompileWith(CompileOptions{Layout: LayoutCompact + 1}); err == nil {
		t.Fatal("unknown layout accepted")
	}
}

// TestCompactChainBackground has more numbers with argument rules than
// without, so the compact layout's fall-through is a rule chain.
func TestCompactChainBackground(t *testing.T) {
	p := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64, ArchAARCH64}}
	cond := []Cond{{Arg: 0, Op: OpGreaterThan, Value: 7}}
	for _, name := range []string{"read", "open", "fstat", "poll", "mmap", "munmap", "rt_sigaction"} {
		p.Rules = append(p.Rules, Rule{Syscall: name, Action: ActAllow, Conds: cond})
	}
	for _, name := range []string{"write", "close"} {
		p.Rules = append(p.Rules, Rule{Syscall: name, Action: ActAllow})
	}
	for _, order := range orders {
		checkEquivalent(t, p, CompileOptions{ByteOrder: order})
	}
}

// TestOptimizeRejects feeds the optimizer code it does not handle: it
// leaves it to the plain assembler.
func TestOptimizeRejects(t *testing.T) {
	var empty assembler
	if _, ok, _ := empty.optimize(); ok {
		t.Error("empty program optimized")
	}
	var back assembler
	l := back.newLabel()
	back.bind(l)
	back.ldAbs(0)
	back.jmp(opJEQ, 1, l, fall)
	back.ret(0)
	if _, ok, _ := back.optimize(); ok {
		t.Error("backward jump optimized")
	}
	var odd assembler
	odd.emit(asmItem{op: 0x07}) // TAX
	odd.ret(0)
	if _, ok, _ := odd.optimize(); ok {
		t.Error("unknown opcode optimized")
	}
	var unbound assembler
	unbound.ja(unbound.newLabel())
	if _, ok, _ := unbound.optimize(); ok {
		t.Error("jump to an unbound label optimized")
	}
}
