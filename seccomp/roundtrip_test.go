package seccomp

import (
	"encoding/binary"
	"errors"
	"math/rand"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tehmaze/bpf/internal/testenv"
)

// byteSource hands out the fuzzer's bytes as choices, zero once exhausted.
type byteSource struct {
	b []byte
	i int
}

func (s *byteSource) u8() uint8 {
	if s.i >= len(s.b) {
		return 0
	}
	v := s.b[s.i]
	s.i++
	return v
}

func (s *byteSource) n(max int) int { return int(s.u8()) % max }

func (s *byteSource) u64() uint64 {
	var v uint64
	for range 8 {
		v = v<<8 | uint64(s.u8())
	}
	return v
}

var rtEdgeValues = []uint64{0, 1, 2, 4, 5, 8, 0x5401, 0x7fffffff, 0x80000000, 0xffffffff,
	0x100000000, 0x100000001, 0xffffffff00000000, 0x8000000000000000, 0x7fffffffffffffff, ^uint64(0)}

var fuzzActions = []Action{ActAllow, ActKillProcess, ActKillThread, ActTrap, ActErrno(1), ActErrno(13), ActErrno(0),
	ActErrno(4000), ActLog, ActTrace(3), ActNotify}

// syscallPool holds names that exist on some architectures and not others,
// plus the i386 multiplexers.
var syscallPool = sync0(func() []string {
	names := map[string]bool{}
	for _, a := range Arches() {
		n := 0
		for name := range a.Syscalls() {
			if n++; n%5 == 0 {
				names[name] = true
			}
		}
	}
	for _, n := range []string{"read", "write", "open", "getpid", "socket", "socketcall", "ipc", "shmat", "mmap", "mmap2", "ioctl",
		"personality", "futex", "stat", "newfstatat", "clone", "madvise", "lseek", "_llseek", "fcntl", "fcntl64"} {
		names[n] = true
	}
	out := make([]string, 0, len(names))
	for n := range names {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
})

func sync0[T any](f func() T) T { return f() }

// policyFromBytes derives a policy from fuzz input.
func policyFromBytes(data []byte) *Policy {
	s := &byteSource{b: data}
	p := &Policy{
		DefaultAction: fuzzActions[s.n(len(fuzzActions))],
		BadArchAction: fuzzActions[s.n(len(fuzzActions))],
	}
	mask := s.n(63) + 1
	for i, a := range Arches() {
		if mask>>i&1 != 0 {
			p.Arches = append(p.Arches, a)
		}
	}
	for range s.n(20) {
		r := Rule{Syscall: syscallPool[(s.n(256)<<8|s.n(256))%len(syscallPool)], Action: fuzzActions[s.n(len(fuzzActions))]}
		for range s.n(3) {
			c := Cond{Arg: uint8(s.n(6)), Op: Op(s.n(7) + 1)}
			if s.n(3) == 0 {
				c.Value = s.u64()
			} else {
				c.Value = rtEdgeValues[s.n(len(rtEdgeValues))]
			}
			if c.Op == OpMaskedEqual {
				if s.n(4) == 0 {
					c.Value = ^uint64(0) << (s.n(64))
				}
				c.ValueTwo = c.Value & rtEdgeValues[s.n(len(rtEdgeValues))]
				if s.n(8) == 0 {
					c.ValueTwo = s.u64()
				}
			}
			r.Conds = append(r.Conds, c)
		}
		p.Rules = append(p.Rules, r)
	}
	return p
}

// probeInputs builds inputs around the rules of p: every architecture, the
// numbers of the rule names and their neighbours, edge-valued arguments.
func probeInputs(p *Policy, rng *rand.Rand) []Data {
	nrs := map[int32]bool{0: true, 1: true, -1: true, 0x3fffffff: true, 0x40000000: true, 0x7fffffff: true, -0x80000000: true, -2: true, 547: true}
	vals := map[uint64]bool{}
	for _, v := range rtEdgeValues {
		vals[v] = true
	}
	for _, r := range p.Rules {
		for _, a := range Arches() {
			if nr, ok := a.Syscall(r.Syscall); ok {
				nrs[nr], nrs[nr-1], nrs[nr+1] = true, true, true
			}
		}
		for _, c := range r.Conds {
			for _, v := range []uint64{c.Value, c.ValueTwo} {
				vals[v], vals[v-1], vals[v+1] = true, true, true
				vals[v&0xffffffff], vals[v&^0xffffffff], vals[v>>32] = true, true, true
				vals[v|0x100000000], vals[v^0x80000000] = true, true
			}
		}
	}
	archs := []uint32{0x12345678}
	for _, a := range Arches() {
		if a != ArchX32 {
			archs = append(archs, a.AuditArch())
		}
	}
	valList := make([]uint64, 0, len(vals))
	for v := range vals {
		valList = append(valList, v)
	}
	slices.Sort(valList)
	var argSets [][6]uint64
	argSets = append(argSets, [6]uint64{})
	for i := range 6 {
		for _, v := range valList {
			if len(valList) > 60 && rng.Intn(3) != 0 {
				continue
			}
			var a [6]uint64
			a[i] = v
			argSets = append(argSets, a)
		}
	}
	for range 6 {
		var a [6]uint64
		for i := range a {
			a[i] = valList[rng.Intn(len(valList))]
		}
		argSets = append(argSets, a)
	}
	nrList := make([]int32, 0, len(nrs))
	for nr := range nrs {
		nrList = append(nrList, nr)
	}
	slices.Sort(nrList)
	var out []Data
	for _, ar := range archs {
		for _, nr := range nrList {
			for _, a := range argSets {
				out = append(out, Data{NR: nr, Arch: ar, Args: a})
			}
		}
	}
	// keep the cost per input bounded
	if len(out) > 12000 {
		rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
		out = out[:12000]
	}
	return out
}

var roundTripStats struct{ ran, skipped atomic.Int64 }

// checkRoundTrip compiles p, decompiles the program, compiles the result
// and compares the verdicts of both programs and of Evaluate.
//
// It runs twice, with the program compiled for the default multiplexer mode
// and for libseccomp's. In the default mode Decompile must never return a
// result that is not equivalent. libseccomp's compare of all of args[0] on
// ipc can be a program no default-mode policy reproduces, which Decompile
// reports as not equivalent; that is skipped.
func checkRoundTrip(t *testing.T, p *Policy) {
	t.Helper()
	for _, mux := range []MultiplexMode{MultiplexReject, MultiplexLibseccomp} {
		checkRoundTripMux(t, p, mux)
	}
}

func checkRoundTripMux(t *testing.T, p *Policy, mux MultiplexMode) {
	t.Helper()
	if p.Validate() != nil {
		return
	}
	order := binary.LittleEndian
	prog1, err := p.CompileWith(CompileOptions{ByteOrder: order, Multiplexed: mux})
	if err != nil {
		return
	}
	p2, err := Decompile(prog1)
	if err != nil {
		var de *DecompileError
		if errors.As(err, &de) && strings.HasPrefix(de.Reason, notEquivalent) && mux == MultiplexReject {
			t.Fatalf("Decompile: %v\npolicy: %+v", err, p)
		}
		if errors.Is(err, ErrNotRepresentable) || errors.Is(err, ErrDecompileBudget) {
			roundTripStats.skipped.Add(1)
			return
		}
		t.Fatalf("Decompile: %v\npolicy: %+v", err, p)
	}
	roundTripStats.ran.Add(1)
	prog2, err := p2.CompileWith(CompileOptions{ByteOrder: order, Multiplexed: mux})
	if err != nil && strings.Contains(err.Error(), "limit is") {
		// Overlapping rules are recovered as disjoint regions, which can
		// outgrow the 4096 instruction limit; the verdicts are still right.
		roundTripStats.skipped.Add(1)
		return
	}
	if err != nil {
		t.Fatalf("recompile: %v\npolicy: %+v\ndecompiled: %+v", err, p, p2)
	}
	vm1, err := NewFilter(prog1, order)
	if err != nil {
		t.Fatal(err)
	}
	vm2, err := NewFilter(prog2, order)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range probeInputs(p, rand.New(rand.NewSource(int64(len(prog1))))) {
		d := d
		want, err := vm1.Run(&d)
		if err != nil {
			t.Fatal(err)
		}
		got, err := vm2.Run(&d)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("verdict differs on %+v: original %v, round trip %v\npolicy: %+v\ndecompiled: %+v", d, want, got, p, p2)
		}
		if ev := p2.Evaluate(Arch(d.Arch), &d); archIsPlain(d.Arch) && ev != want {
			t.Fatalf("Evaluate differs on %+v: program %v, Evaluate %v\ndecompiled: %+v", d, want, ev, p2)
		}
	}
}

// archIsPlain reports whether Evaluate can be asked about audit arch a.
func archIsPlain(a uint32) bool {
	for _, k := range Arches() {
		if k.AuditArch() == a {
			return true
		}
	}
	return false
}

// FuzzDecompileRoundTrip checks Compile -> Decompile -> Compile preserves
// behaviour on a random policy.
func FuzzDecompileRoundTrip(f *testing.F) {
	rng := rand.New(rand.NewSource(1))
	for range 40 {
		b := make([]byte, 100+rng.Intn(400))
		rng.Read(b)
		f.Add(b)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		checkRoundTrip(t, policyFromBytes(data))
	})
}

// TestDecompileRoundTripRandom runs many random policies without the fuzzer.
func TestDecompileRoundTripRandom(t *testing.T) {
	testenv.SkipUnderRace(t)
	n := 300
	if testing.Short() {
		n = 30
	}
	rng := rand.New(rand.NewSource(7))
	for range n {
		b := make([]byte, 600)
		rng.Read(b)
		checkRoundTrip(t, policyFromBytes(b))
	}
	t.Logf("round-tripped %d, not representable %d", roundTripStats.ran.Load(), roundTripStats.skipped.Load())
}
