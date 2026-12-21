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
	"github.com/tehmaze/bpf/internal/testenv"
)

// compileLayersFor compiles each layer to a program; ok is false for a layer
// that does not compile.
func compileLayersFor(order binary.ByteOrder, layers ...*Policy) ([][]cbpf.RawInstruction, bool) {
	out, err := CompileLayers(CompileOptions{ByteOrder: order, Multiplexed: MultiplexLibseccomp}, layers...)
	if err != nil {
		return nil, false
	}
	return out, true
}

// checkEquivalentStack runs EquivalentStack and checks the answer by brute
// force: a witness must give different verdicts when every program is run and
// the verdicts combined, and for stacks reported equal the sample inputs must
// agree. It returns the answer; ok is false when the engine ran out of budget.
func checkEquivalentStack(t testing.TB, a, b [][]cbpf.RawInstruction, order binary.ByteOrder, sample func() Data) (equal, ok bool) {
	t.Helper()
	eq, w, err := EquivalentStack(a, b, DecompileByteOrder(order))
	if errors.Is(err, ErrDecompileBudget) {
		return false, false
	}
	if err != nil {
		t.Fatalf("EquivalentStack: %v", err)
	}
	if !eq {
		if w == nil {
			t.Fatal("not equal and no witness")
		}
		ra, err := runStack(a, w, order)
		if err != nil {
			t.Fatal(err)
		}
		rb, err := runStack(b, w, order)
		if err != nil {
			t.Fatal(err)
		}
		if ra == rb {
			t.Fatalf("witness %+v gives %v from both stacks", *w, ra)
		}
		return false, true
	}
	if w != nil {
		t.Fatalf("equal with a witness %+v", *w)
	}
	for range 128 {
		d := sample()
		ra, err := runStack(a, &d, order)
		if err != nil {
			t.Fatal(err)
		}
		rb, err := runStack(b, &d, order)
		if err != nil {
			t.Fatal(err)
		}
		if ra != rb {
			t.Fatalf("reported equal, but %+v gives %v and %v", d, ra, rb)
		}
	}
	return true, true
}

// policySampler returns inputs aimed at the rules of the layers.
func policySampler(rng *rand.Rand, layers ...*Policy) func() Data {
	return func() Data {
		_, d := randomCall(rng, layers[rng.IntN(len(layers))])
		return d
	}
}

// randomStack makes two to four random layers and the programs of each.
func randomStack(rng *rand.Rand, order binary.ByteOrder) ([]*Policy, [][]cbpf.RawInstruction, bool) {
	arches := [][]Arch{{ArchX86_64}, {ArchX86_64, ArchX32, ArchI386}, {ArchAARCH64, ArchARM}}[rng.IntN(3)]
	layers := make([]*Policy, 2+rng.IntN(3))
	for i := range layers {
		layers[i] = randomLayer(rng, arches)
	}
	progs, ok := compileLayersFor(order, layers...)
	return layers, progs, ok
}

func TestEquivalentStackEdges(t *testing.T) {
	allow := []cbpf.RawInstruction{{Op: 0x06, K: uint32(ActAllow)}}
	kill := []cbpf.RawInstruction{{Op: 0x06, K: uint32(ActKillProcess)}}
	errno := []cbpf.RawInstruction{{Op: 0x06, K: uint32(ActErrno(1))}}
	sample := func() Data { return Data{NR: 3} }

	for _, tc := range []struct {
		name string
		a, b [][]cbpf.RawInstruction
		want bool
	}{
		{"both empty", nil, nil, true},
		{"empty and allow", nil, [][]cbpf.RawInstruction{allow}, true},
		{"empty and three allows", [][]cbpf.RawInstruction{}, [][]cbpf.RawInstruction{allow, allow, allow}, true},
		{"empty and kill", nil, [][]cbpf.RawInstruction{kill}, false},
		{"depth differs, same verdict", [][]cbpf.RawInstruction{kill}, [][]cbpf.RawInstruction{kill, allow, errno}, true},
		{"depth differs, other verdict", [][]cbpf.RawInstruction{errno}, [][]cbpf.RawInstruction{errno, kill}, false},
		{"identical", [][]cbpf.RawInstruction{errno, allow}, [][]cbpf.RawInstruction{errno, allow}, true},
		{"errno order", [][]cbpf.RawInstruction{errno, kill}, [][]cbpf.RawInstruction{kill, errno}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eq, ok := checkEquivalentStack(t, tc.a, tc.b, binary.LittleEndian, sample)
			if !ok || eq != tc.want {
				t.Fatalf("got %v (ok %v), want %v", eq, ok, tc.want)
			}
		})
	}

	t.Run("invalid program", func(t *testing.T) {
		bad := []cbpf.RawInstruction{{Op: 0x00, K: 0}}
		if _, _, err := EquivalentStack([][]cbpf.RawInstruction{allow, bad}, nil); err == nil {
			t.Error("a program without a return was accepted")
		}
		if _, _, err := EquivalentStack(nil, [][]cbpf.RawInstruction{{}}); err == nil {
			t.Error("an empty program was accepted")
		}
	})

	t.Run("budget", func(t *testing.T) {
		rng := rand.New(rand.NewPCG(3, 4))
		var progs [][]cbpf.RawInstruction
		for len(progs) < 3 {
			p := randomLayer(rng, []Arch{ArchX86_64})
			if out, ok := compileLayersFor(binary.LittleEndian, p); ok && len(out[0]) > 20 {
				progs = append(progs, out[0])
			}
		}
		for _, o := range []struct {
			opt  DecompileOption
			name string
		}{{DecompileBudget(10), "DecompileBudget"}, {DecompilePaths(1), "DecompilePaths"}, {DecompileMemory(100), "DecompileMemory"}} {
			_, _, err := EquivalentStack(progs, progs[:2], o.opt)
			if !errors.Is(err, ErrDecompileBudget) {
				t.Errorf("%s: got %v", o.name, err)
			} else if msg := err.Error(); !strings.Contains(msg, o.name) {
				t.Errorf("%s: the error does not name the limit: %v", o.name, err)
			}
		}
	})
}

// TestEquivalentStackMerge: a stack equals the one program Stack and Compile
// make of its layers.
func TestEquivalentStackMerge(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 8))
	n := 120
	if testing.Short() {
		n = 30
	}
	merged := 0
	for range n {
		layers := []*Policy{randomLayer(rng, []Arch{ArchX86_64}), randomLayer(rng, []Arch{ArchX86_64})}
		if rng.IntN(2) == 0 {
			layers = append(layers, randomLayer(rng, []Arch{ArchX86_64}))
		}
		progs, ok := compileLayersFor(binary.LittleEndian, layers...)
		if !ok {
			continue
		}
		st, err := Stack(layers...)
		if err != nil {
			continue
		}
		one, err := st.CompileWith(CompileOptions{Multiplexed: MultiplexLibseccomp})
		if err != nil {
			continue
		}
		eq, ok := checkEquivalentStack(t, progs, [][]cbpf.RawInstruction{one}, binary.LittleEndian, policySampler(rng, layers...))
		if ok && !eq {
			t.Fatalf("layers %+v differ from their stack %+v", layers, st)
		}
		if ok {
			merged++
		}
	}
	if merged < n/3 {
		t.Errorf("only %d of %d stacks compared", merged, n)
	}
}

// TestEquivalentStackReorder: programs that return different action classes
// can be installed in any order.
func TestEquivalentStackReorder(t *testing.T) {
	rng := rand.New(rand.NewPCG(9, 10))
	classes := []Action{ActKillProcess, ActKillThread, ActTrap, ActErrno(5), ActNotify, ActTrace(2), ActLog}
	for range 60 {
		var layers []*Policy
		for _, i := range rng.Perm(len(classes))[:3+rng.IntN(3)] {
			p := randomLayer(rng, []Arch{ArchX86_64})
			p.DefaultAction, p.BadArchAction = ActAllow, ActAllow
			for j := range p.Rules {
				if p.Rules[j].Action != ActAllow {
					p.Rules[j].Action = classes[i]
				}
			}
			layers = append(layers, p)
		}
		progs, ok := compileLayersFor(binary.LittleEndian, layers...)
		if !ok {
			continue
		}
		rev := slices.Clone(progs)
		rng.Shuffle(len(rev), func(i, j int) { rev[i], rev[j] = rev[j], rev[i] })
		eq, ok := checkEquivalentStack(t, progs, rev, binary.LittleEndian, policySampler(rng, layers...))
		if ok && !eq {
			t.Fatalf("a reordered stack differs: %+v", layers)
		}
	}
}

// TestEquivalentStackChanged: one layer changed makes the stacks differ
// whenever a call tells them apart; the witness is one.
func TestEquivalentStackChanged(t *testing.T) {
	rng := rand.New(rand.NewPCG(11, 12))
	n := 300
	if testing.Short() {
		n = 60
	}
	differ, same := 0, 0
	for range n {
		layers, progs, ok := randomStack(rng, binary.LittleEndian)
		if !ok {
			continue
		}
		other := slices.Clone(layers)
		i := rng.IntN(len(other))
		other[i] = mutate(rng, other[i])
		changed, ok := compileLayersFor(binary.LittleEndian, other...)
		if !ok {
			continue
		}
		eq, ok := checkEquivalentStack(t, progs, changed, binary.LittleEndian, policySampler(rng, slices.Concat(layers, other)...))
		switch {
		case !ok:
		case eq:
			same++
		default:
			differ++
		}
	}
	if differ < n/10 || same == 0 {
		t.Errorf("%d differ, %d same of %d", differ, same, n)
	}
}

// FuzzEquivalentStack compares two random stacks (the second a changed copy of
// the first, or an unrelated one) and checks the answer on the witness.
func FuzzEquivalentStack(f *testing.F) {
	f.Add(uint64(1), uint64(2), uint8(0), false)
	f.Add(uint64(5), uint64(9), uint8(1), true)
	f.Fuzz(func(t *testing.T, s1, s2 uint64, mode uint8, big bool) {
		rng := rand.New(rand.NewPCG(s1, s2))
		order := orderOf(big)
		layers, progs, ok := randomStack(rng, order)
		if !ok {
			return
		}
		other := slices.Clone(layers)
		switch mode % 4 {
		case 0: // one layer changed
			i := rng.IntN(len(other))
			other[i] = mutate(rng, other[i])
		case 1: // the layers reversed
			slices.Reverse(other)
		case 2: // one layer dropped
			i := rng.IntN(len(other))
			other = slices.Delete(other, i, i+1)
		case 3: // an unrelated stack
			other = []*Policy{randomLayer(rng, layers[0].Arches)}
		}
		changed, ok := compileLayersFor(order, other...)
		if !ok {
			return
		}
		checkEquivalentStack(t, progs, changed, order, policySampler(rng, slices.Concat(layers, other)...))
	})
}

// fixtureStacks lists the stacks of the systemd oracle dumps of x86_64: the
// filters of one unit, as the kernel ran them.
func fixtureStacks(t testing.TB) (names []string, stacks [][][]cbpf.RawInstruction) {
	t.Helper()
	for _, o := range loadSystemdOracles(t) {
		if o.machine != "x86_64" {
			continue
		}
		files, err := filepath.Glob(filepath.Join(o.dir, o.machine, "*.filters"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			progs, err := readDump(f)
			if err != nil {
				t.Fatal(err)
			}
			names = append(names, f)
			stacks = append(stacks, progs)
		}
	}
	if len(stacks) == 0 {
		t.Skip("no systemd goldens")
	}
	return names, stacks
}

// callSampler returns random calls on x86_64 with the numbers of its table
// and edge-valued arguments.
func callSampler(rng *rand.Rand) func() Data {
	return func() Data {
		d := Data{Arch: ArchX86_64.AuditArch(), NR: int32(rng.IntN(460))}
		if rng.IntN(20) == 0 {
			d.NR = int32(rng.Uint32())
		}
		for i := range d.Args {
			d.Args[i] = edgeValues[rng.IntN(len(edgeValues))]
		}
		return d
	}
}

func TestEquivalentStackSystemd(t *testing.T) {
	testenv.SkipUnderRace(t)
	names, stacks := fixtureStacks(t)
	rng := rand.New(rand.NewPCG(21, 22))
	multi := 0
	for i, s := range stacks {
		if len(s) > 1 {
			multi++
		}
		if eq, ok := checkEquivalentStack(t, s, slices.Clone(s), binary.LittleEndian, callSampler(rng)); !ok || !eq {
			t.Errorf("%s: a stack differs from itself (ok %v)", names[i], ok)
		}
		// Another unit's stack on top of this one: the sides differ unless
		// the other adds nothing.
		other := stacks[rng.IntN(len(stacks))]
		extra := slices.Concat(s, other)
		if _, ok := checkEquivalentStack(t, s, extra, binary.LittleEndian, callSampler(rng)); !ok {
			t.Errorf("%s: out of budget", names[i])
		}
		if len(s) > 1 {
			if _, ok := checkEquivalentStack(t, s, s[:len(s)-1], binary.LittleEndian, callSampler(rng)); !ok {
				t.Errorf("%s: out of budget", names[i])
			}
		}
	}
	t.Logf("%d stacks, %d with more than one filter", len(stacks), multi)
}

// TestEquivalentStackDockerSystemd stacks Docker's default profile with the
// filter of a systemd unit, as a container started by a unit has them.
func TestEquivalentStackDockerSystemd(t *testing.T) {
	data, err := os.ReadFile("testdata/docker-default.json")
	if err != nil {
		t.Fatal(err)
	}
	docker, err := ParseDocker(data, DockerOptions{Arch: ArchX86_64, Caps: DockerDefaultCapabilities()})
	if err != nil {
		t.Fatal(err)
	}
	dprog, err := docker.CompileWith(CompileOptions{Multiplexed: MultiplexLibseccomp, UnknownSyscalls: UnknownSyscallsErrno})
	if err != nil {
		t.Fatal(err)
	}
	_, stacks := fixtureStacks(t)
	rng := rand.New(rand.NewPCG(31, 32))
	for range 12 {
		sd := stacks[rng.IntN(len(stacks))]
		a := slices.Concat([][]cbpf.RawInstruction{dprog}, sd)
		eq, ok := checkEquivalentStack(t, a, slices.Clone(a), binary.LittleEndian, callSampler(rng))
		if !ok || !eq {
			t.Fatalf("docker plus systemd differs from itself (ok %v)", ok)
		}
		// Without the Docker layer the stacks differ unless the unit already
		// denies everything Docker does.
		if _, ok := checkEquivalentStack(t, a, sd, binary.LittleEndian, callSampler(rng)); !ok {
			t.Fatal("out of budget")
		}
	}
}

// TestEquivalentStackDepth16 compares stacks of sixteen of the largest systemd
// programs, as a process with sixteen filters has them, against themselves and
// against a copy with one program replaced, within the default limits.
func TestEquivalentStackDepth16(t *testing.T) {
	_, stacks := fixtureStacks(t)
	var progs [][]cbpf.RawInstruction
	for _, s := range stacks {
		progs = append(progs, s...)
	}
	slices.SortStableFunc(progs, func(a, b []cbpf.RawInstruction) int { return len(b) - len(a) })
	a := slices.Clone(progs[:16])
	variant := slices.Clone(a)
	deny := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64}, Rules: []Rule{{Syscall: "read", Action: ActKillProcess}}}
	prog, err := deny.Compile()
	if err != nil {
		t.Fatal(err)
	}
	variant[7] = prog
	for name, b := range map[string][][]cbpf.RawInstruction{"self": slices.Clone(a), "variant": variant} {
		eq, w, cnt, err := equivalentStack(a, b, newDecompileConfig(nil))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Logf("%s: equal %v, %d steps, %d paths, %d bytes of state", name, eq, cnt.steps, cnt.paths, cnt.peak)
		if (name == "self") != eq {
			t.Errorf("%s: equal is %v", name, eq)
		}
		if !eq {
			ra, _ := runStack(a, w, binary.LittleEndian)
			rb, _ := runStack(b, w, binary.LittleEndian)
			if ra == rb {
				t.Errorf("%s: witness %+v gives %v from both", name, *w, ra)
			}
		}
	}
}
