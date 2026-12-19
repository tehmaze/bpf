package seccomp

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/cbpf"
)

// diamondFilter checks the architecture, then tests n bits of the arguments
// with a jump whose two targets are the same, and allows. A path-splitting
// engine sees 2^n paths that rejoin at once.
func diamondFilter(n int) []ins {
	prog := []ins{ldAbs(offArch), jeq(uint32(ArchX86_64), 1, 0), ret(uint32(ActKillProcess))}
	for i := range n {
		prog = append(prog, ldAbs(uint32(offArg0+4*(i%12))), jset(1<<(i%32), 0, 0))
	}
	return append(prog, ret(uint32(ActAllow)))
}

// splitFilter is like diamondFilter, but the two outcomes of each test leave
// different constraints behind (one runs a filler instruction), so the 2^n
// paths are real.
func splitFilter(n int) []ins {
	prog := []ins{ldAbs(offArch), jeq(uint32(ArchX86_64), 1, 0), ret(uint32(ActKillProcess))}
	for i := range n {
		w := uint32(offArg0 + 4*(i%12))
		prog = append(prog, ldAbs(w), jset(1<<(i%32), 0, 1), ldAbs(w))
	}
	return append(prog, ret(uint32(ActAllow)))
}

// amplifyFilter has m numbered rules before d diamonds, so that every
// diamond sits behind m instructions of context.
func amplifyFilter(m, d int, diamond func(int) []ins) []ins {
	prog := []ins{ldAbs(offArch), jeq(uint32(ArchX86_64), 1, 0), ret(uint32(ActKillProcess)), ldAbs(offNR)}
	for i := range m {
		prog = append(prog, jeq(uint32(3*i), 0, 1), ret(uint32(ActErrno(uint16(i%200+1)))))
	}
	// Drop the architecture check of the diamond filter and keep its body.
	return append(prog, diamond(d)[3:]...)
}

func TestDecompileDiamondIsLinear(t *testing.T) {
	for _, prog := range [][]ins{diamondFilter(60), amplifyFilter(1000, 18, diamondFilter)} {
		pol, err := Decompile(prog, DecompileLossy())
		if err != nil {
			t.Fatal(err)
		}
		if pol == nil {
			t.Fatal("no policy")
		}
	}
	eq, _, err := Equivalent(diamondFilter(60), diamondFilter(61))
	if err != nil || !eq {
		t.Fatalf("diamonds: %v %v", eq, err)
	}
}

func TestDecompileLimits(t *testing.T) {
	const n = 20 // 2^20 real paths
	tests := []struct {
		name string
		opt  DecompileOption
		want string
	}{
		{"steps", DecompileBudget(5000), "steps"},
		{"paths", DecompilePaths(100), "paths"},
		{"memory", DecompileMemory(4096), "bytes"},
	}
	for _, tt := range tests {
		for _, prog := range [][]ins{splitFilter(n), amplifyFilter(50, n, splitFilter)} {
			_, err := Decompile(prog, tt.opt)
			if !errors.Is(err, ErrDecompileBudget) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Decompile %s: got %v", tt.name, err)
			}
			_, _, err = Equivalent(prog, prog, tt.opt)
			if !errors.Is(err, ErrDecompileBudget) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Equivalent %s: got %v", tt.name, err)
			}
		}
	}
}

// TestDecompileDefaultsStopSplits checks that the defaults end an exponential
// filter with a budget error and not with a process out of memory.
func TestDecompileDefaultsStopSplits(t *testing.T) {
	if testing.Short() {
		t.Skip("explores up to a default budget")
	}
	prog := splitFilter(60)
	if _, err := Decompile(prog); !errors.Is(err, ErrDecompileBudget) {
		t.Errorf("Decompile: got %v", err)
	}
	if _, _, err := Equivalent(prog, prog); !errors.Is(err, ErrDecompileBudget) {
		t.Errorf("Equivalent: got %v", err)
	}
}

// TestDecompileSplitAllocation checks that a filter that forks at every test
// stops at the step budget without allocating per step: the explorer keeps
// its states on the stack, so the garbage of a failed call stays small.
func TestDecompileSplitAllocation(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	if testing.Short() {
		t.Skip("explores up to a default budget")
	}
	prog := splitFilter(1300)
	stack := [][]cbpf.RawInstruction{prog, prog}
	cfg := newDecompileConfig(nil)
	calls := []struct {
		name string
		run  func() (steps int, err error)
	}{
		{"Decompile", func() (int, error) {
			_, c, err := decompile(prog, cfg)
			return c.steps, err
		}},
		{"Equivalent", func() (int, error) {
			_, _, c, err := equivalent(prog, prog, cfg)
			return c.steps, err
		}},
		{"EquivalentStack", func() (int, error) {
			_, _, c, err := equivalentStack(stack, stack, cfg)
			return c.steps, err
		}},
	}
	for _, call := range calls {
		r := measure(func() (int, int, error) {
			steps, err := call.run()
			return steps, 0, err
		})
		if !errors.Is(r.err, ErrDecompileBudget) {
			t.Errorf("%s: got %v, want ErrDecompileBudget", call.name, r.err)
		}
		perStep := float64(r.total) / float64(max(r.steps, 1))
		t.Logf("%s: %d steps, %d B allocated, %.1f B/step", call.name, r.steps, r.total, perStep)
		if perStep > 256 {
			t.Errorf("%s: %.0f B allocated per step, want under 256", call.name, perStep)
		}
	}
}
