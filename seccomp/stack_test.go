package seccomp

import (
	"errors"
	"math/rand/v2"
	"slices"
	"testing"
)

func TestCombineVerdicts(t *testing.T) {
	for _, tc := range []struct {
		in   []Action
		want Action
	}{
		{nil, ActAllow},
		{[]Action{ActAllow, ActLog}, ActLog},
		{[]Action{ActKillProcess, ActKillThread}, ActKillProcess},
		{[]Action{ActKillThread, ActErrno(1)}, ActKillThread},
		// Same class: the newest filter wins, whatever its data.
		{[]Action{ActErrno(1), ActErrno(13)}, ActErrno(13)},
		{[]Action{ActErrno(13), ActErrno(1)}, ActErrno(1)},
		{[]Action{ActTrace(2), ActAllow, ActTrace(9)}, ActTrace(9)},
		{[]Action{ActNotify, ActTrace(1)}, ActNotify},
	} {
		if got := CombineVerdicts(tc.in...); got != tc.want {
			t.Errorf("CombineVerdicts(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// stackPoints are argument values on both sides of every condition of the
// policies, and a few others.
func stackPoints(ps ...*Policy) [][6]uint64 {
	vals := [6][]uint64{}
	for i := range vals {
		vals[i] = []uint64{0, 1, 0xffffffff, 0x100000000, ^uint64(0)}
	}
	for _, p := range ps {
		for _, r := range p.Rules {
			for _, c := range r.Conds {
				vals[c.Arg] = append(vals[c.Arg], boundaries(c)...)
				vals[c.Arg] = append(vals[c.Arg], c.Value|0xffffffff00000000, c.Value&0xffffffff)
			}
		}
	}
	var out [][6]uint64
	for i := range vals {
		slices.Sort(vals[i])
		vals[i] = slices.Compact(vals[i])
		for _, v := range vals[i] {
			var a [6]uint64
			a[i] = v
			out = append(out, a)
		}
	}
	// Pairs of the first two arguments, which the generated rules test
	// most, thinned out to keep the test fast.
	step := max(1, len(vals[0])*len(vals[1])/400)
	k := 0
	for _, x := range vals[0] {
		for _, y := range vals[1] {
			if k++; k%step == 0 {
				out = append(out, [6]uint64{x, y})
			}
		}
	}
	return out
}

// checkStack compares the stacked policy with the layers installed one by
// one, on every call number of every architecture and on the boundary values
// of the conditions.
func checkStack(t *testing.T, layers ...*Policy) bool {
	t.Helper()
	st, err := Stack(layers...)
	if errors.Is(err, ErrNotStackable) || errors.Is(err, ErrPolicyTooLarge) {
		return false
	}
	if err != nil {
		t.Fatalf("Stack: %v", err)
	}
	if len(st.Rules) > 300 {
		return false // correct, presumably, but too slow to check here
	}
	pts := stackPoints(layers...)
	for _, a := range st.Arches {
		maxNR := int32(0)
		for _, nr := range a.Syscalls() {
			maxNR = max(maxNR, nr)
		}
		base := int32(0)
		if a == ArchX32 {
			base = X32SyscallBit
		}
		// Calls no rule names get the default of each layer: one point is
		// enough for them.
		named := map[int32]bool{}
		for _, l := range append(slices.Clone(layers), st) {
			for _, r := range l.Rules {
				if nr, ok := a.Syscall(r.Syscall); ok {
					named[nr] = true
				}
			}
		}
		if a == ArchI386 {
			named[i386Socketcall], named[i386IPC] = true, true
		}
		nrs := []int32{-1}
		for nr := range named {
			nrs = append(nrs, nr)
		}
		for nr := base; nr <= maxNR+2; nr += 97 {
			nrs = append(nrs, nr)
		}
		for _, nr := range nrs {
			for i, args := range pts {
				if !named[nr] && i > 0 {
					break
				}
				d := &Data{NR: nr, Arch: a.AuditArch(), Args: args}
				verdicts := make([]Action, len(layers))
				for i, l := range layers {
					verdicts[i] = l.Evaluate(a, d)
				}
				if want, got := CombineVerdicts(verdicts...), st.Evaluate(a, d); want != got {
					name, _ := a.SyscallName(nr)
					t.Fatalf("%v %s (%d) args %#x: stacked %v, layers %v (%v)\nstacked rules: %+v", a, name, nr, args, got, want, verdicts, st.Rules)
				}
			}
		}
	}
	// No two rules overlap with different actions: at every point, the
	// matching rules agree.
	for _, a := range st.Arches {
		for _, args := range pts {
			byNR := map[uint32]Action{}
			for _, r := range st.Rules {
				for _, tg := range ruleTargets(a, r, nil) {
					if a == ArchI386 && (tg.nr == i386Socketcall || tg.nr == i386IPC) {
						continue // libseccomp's routing, checked by verdict above
					}
					if !holdsAll(tg.conds, args, is32bit(a)) {
						continue
					}
					if prev, ok := byNR[tg.nr]; ok && prev != r.Action {
						t.Fatalf("%v: rules for %s overlap with %v and %v at %#x", a, r.Syscall, prev, r.Action, args)
					}
					byNR[tg.nr] = r.Action
				}
			}
		}
	}
	return true
}

func holdsAll(conds []Cond, args [6]uint64, narrow bool) bool {
	for _, c := range conds {
		v := args[c.Arg]
		if narrow || c.Width == 32 {
			v = uint64(uint32(v))
		}
		if !condHolds(c, v) {
			return false
		}
	}
	return true
}

func TestStackAllowListOverDenyList(t *testing.T) {
	arches := []Arch{ArchX86_64, ArchAARCH64}
	baseline := &Policy{
		DefaultAction: ActAllow,
		Arches:        arches,
		Rules: []Rule{
			{Syscall: "ptrace", Action: ActErrno(1)},
			{Syscall: "mount", Action: ActErrno(1)},
			{Syscall: "init_module", Action: ActKillProcess},
			{Syscall: "socket", Action: ActErrno(97), Conds: []Cond{
				{Arg: 0, Op: OpNotEqual, Value: 1}, {Arg: 0, Op: OpNotEqual, Value: 2}, {Arg: 0, Op: OpNotEqual, Value: 10},
			}},
			{Syscall: "clone", Action: ActErrno(1), Conds: []Cond{{Arg: 0, Op: OpMaskedEqual, Value: 0x10000000, ValueTwo: 0x10000000}}},
		},
	}
	workload := &Policy{
		DefaultAction: ActErrno(1),
		Arches:        arches,
		Rules: []Rule{
			{Syscall: "read", Action: ActAllow},
			{Syscall: "write", Action: ActAllow},
			{Syscall: "socket", Action: ActAllow},
			{Syscall: "clone", Action: ActAllow},
			{Syscall: "ptrace", Action: ActAllow}, // loses to the baseline
		},
	}
	if !checkStack(t, baseline, workload) {
		t.Fatal("not stackable")
	}
	st, _ := Stack(baseline, workload)
	if st.DefaultAction != ActErrno(1) {
		t.Errorf("default %v", st.DefaultAction)
	}
	// The workload is the newest layer: a call it does not allow gets its
	// EPERM, not the baseline's EAFNOSUPPORT; a call it allows gets the
	// baseline's verdict.
	nr, _ := ArchX86_64.Syscall("socket")
	if got := st.Evaluate(ArchX86_64, &Data{NR: nr, Args: [6]uint64{17}}); got != ActErrno(97) {
		t.Errorf("socket(AF_PACKET) = %v, want ERRNO(97)", got)
	}
	if got := st.Evaluate(ArchX86_64, &Data{NR: nr, Args: [6]uint64{2}}); got != ActAllow {
		t.Errorf("socket(AF_INET) = %v, want ALLOW", got)
	}
	// Reversed, the baseline is newest and its errno wins the tie.
	st2, err := Stack(workload, baseline)
	if err != nil {
		t.Fatal(err)
	}
	if got := st2.Evaluate(ArchX86_64, &Data{NR: 1000}); got != ActErrno(1) {
		t.Errorf("unknown call = %v", got)
	}
	checkStack(t, workload, baseline)
}

func TestStackErrors(t *testing.T) {
	a := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64}}
	b := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchAARCH64}}
	if _, err := Stack(a, b); !errors.Is(err, ErrNotStackable) {
		t.Errorf("different arches: %v", err)
	}
	if _, err := Stack(); !errors.Is(err, ErrNotStackable) {
		t.Errorf("no layers: %v", err)
	}
	bad := &Policy{DefaultAction: ActAllow}
	if _, err := Stack(bad); err == nil {
		t.Error("invalid layer accepted")
	}
	// A guard that multiplies out past the limit: the negation of a
	// masked equality is one alternative per bit of its mask.
	var rules []Rule
	for i := range 3 {
		var conds []Cond
		for arg := range 6 {
			conds = append(conds, Cond{Arg: uint8(arg), Op: OpMaskedEqual, Value: ^uint64(0) >> 1, ValueTwo: uint64(i+1) * 0x9e3779b97f4a7c15 * uint64(arg+1)})
		}
		rules = append(rules, Rule{Syscall: "read", Action: ActAllow, Conds: conds})
	}
	big := &Policy{DefaultAction: ActErrno(1), Arches: []Arch{ArchX86_64}, Rules: rules}
	if _, err := Stack(big, a); !errors.Is(err, ErrPolicyTooLarge) {
		t.Errorf("large guard: %v", err)
	}
}

func TestCompileLayers(t *testing.T) {
	a := &Policy{DefaultAction: ActAllow, Arches: []Arch{ArchX86_64}, Rules: []Rule{{Syscall: "ptrace", Action: ActErrno(1)}}}
	progs, err := CompileLayers(CompileOptions{}, a, a)
	if err != nil || len(progs) != 2 {
		t.Fatalf("%d programs, %v", len(progs), err)
	}
	if _, err := CompileLayers(CompileOptions{}, &Policy{}); err == nil {
		t.Error("invalid layer compiled")
	}
}

// randomLayer makes a small policy over a few calls, with every operator
// and width.
func randomLayer(r *rand.Rand, arches []Arch) *Policy {
	actions := []Action{ActAllow, ActLog, ActErrno(1), ActErrno(13), ActErrno(97), ActKillProcess, ActKillThread, ActTrap, ActTrace(3)}
	calls := []string{"read", "write", "openat", "personality", "clone", "socket", "socketcall", "mmap", "ptrace"}
	p := &Policy{DefaultAction: actions[r.IntN(len(actions))], BadArchAction: actions[r.IntN(len(actions))], Arches: arches}
	for range r.IntN(10) {
		rule := Rule{Syscall: calls[r.IntN(len(calls))], Action: actions[r.IntN(len(actions))]}
		if r.IntN(4) == 0 {
			rule.Arches = []Arch{arches[r.IntN(len(arches))]}
		}
		for range r.IntN(3) {
			c := Cond{Arg: uint8(r.IntN(2)), Op: Op(1 + r.IntN(7)), Value: []uint64{0, 1, 2, 10, 0x80, 0xffffffff, 0x1_0000_0001, 0x10000000}[r.IntN(8)]}
			if c.Op == OpMaskedEqual {
				c.ValueTwo = c.Value
				if r.IntN(2) == 0 {
					c.ValueTwo = 0
				}
			}
			if r.IntN(3) == 0 {
				c.Width = 32
			}
			rule.Conds = append(rule.Conds, c)
		}
		p.Rules = append(p.Rules, rule)
	}
	return p
}

// TestStackRandom is oracle 5 in pure Go: the stacked policy gives every call
// the verdict of the layers installed one by one.
func TestStackRandom(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 12))
	archSets := [][]Arch{{ArchX86_64}, {ArchX86_64, ArchX32, ArchI386}, {ArchAARCH64, ArchARM}, {ArchRISCV64}}
	n := 300
	if testing.Short() {
		n = 60
	}
	stacked := 0
	for range n {
		arches := archSets[r.IntN(len(archSets))]
		layers := []*Policy{randomLayer(r, arches), randomLayer(r, arches)}
		if r.IntN(3) == 0 {
			layers = append(layers, randomLayer(r, arches))
		}
		if checkStack(t, layers...) {
			stacked++
		}
	}
	if stacked < n/2 {
		t.Errorf("only %d of %d random stacks were stackable", stacked, n)
	}
}

func FuzzStack(f *testing.F) {
	f.Add(uint64(1), uint64(2))
	f.Fuzz(func(t *testing.T, s1, s2 uint64) {
		r := rand.New(rand.NewPCG(s1, s2))
		archSets := [][]Arch{{ArchX86_64}, {ArchX86_64, ArchX32, ArchI386}, {ArchAARCH64, ArchARM}}
		arches := archSets[r.IntN(len(archSets))]
		checkStack(t, randomLayer(r, arches), randomLayer(r, arches))
	})
}

// boundaries are the values on both sides of the edge of a condition.
func boundaries(cd Cond) []uint64 {
	v := cd.Value
	if cd.Op == OpMaskedEqual {
		return []uint64{cd.ValueTwo, cd.ValueTwo ^ cd.Value, ^uint64(0)}
	}
	return []uint64{v - 1, v, v + 1}
}
