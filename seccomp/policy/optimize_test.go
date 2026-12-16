package policy

import (
	"encoding/binary"
	"slices"
	"testing"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/seccomp"
)

// edgeArgs are the argument values of the seccomp width and comparison
// tests.
var edgeArgs = []uint64{
	0, 1, 2, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffffe, 0xffffffff,
	1 << 32, 1<<32 + 1, 0x7fffffffffffffff, 1 << 63, 1<<63 + 1,
	0xfffffffeffffffff, 0xffffffff00000000, 0xffffffff00000001, 0xfffffffffffffffe, 0xffffffffffffffff,
	0x00000001ffffffff, 0x0000000200000000,
}

// optConstants returns the values next to the constants the programs
// compare with: all syscall numbers between two neighbouring values take
// the same path through each program, so testing these covers every number.
func optConstants(progs [][]cbpf.RawInstruction) []uint32 {
	set := map[uint32]bool{0: true, 0xffffffff: true}

	for _, prog := range progs {
		for _, in := range prog {
			if in.Op&0x07 == 0x05 && in.Op != 0x05 || in.Op == 0x54 { // conditional jumps and AND K
				set[in.K-1], set[in.K], set[in.K+1] = true, true, true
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

// TestBuiltinsOptimizeEquivalent compiles every builtin with and without the
// optimizer, in both layouts, and checks that the filters give the same
// verdict on every syscall number of every architecture, and on the numbers
// with argument rules with each argument set to the edge values and to the
// neighbours of every constant.
func TestBuiltinsOptimizeEquivalent(t *testing.T) {
	for _, name := range Builtins() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := compileCase(t, "", name, Target{})

			var (
				progs   [][]cbpf.RawInstruction
				filters []*seccomp.Filter
			)

			for _, layout := range []seccomp.Layout{seccomp.LayoutTree, seccomp.LayoutCompact} {
				for _, noOpt := range []bool{true, false} {
					o := c.Options
					o.Layout, o.NoOptimize = layout, noOpt

					prog, err := c.Policy.CompileWith(o)
					if err != nil {
						t.Fatal(err)
					}

					f, err := seccomp.NewFilter(prog, binary.LittleEndian)
					if err != nil {
						t.Fatal(err)
					}

					progs = append(progs, prog)
					filters = append(filters, f)
				}
			}

			t.Logf("tree %d, tree+opt %d, compact %d, compact+opt %d instructions", len(progs[0]), len(progs[1]), len(progs[2]), len(progs[3]))

			consts := optConstants(progs)
			vals := slices.Clone(edgeArgs)

			for _, k := range consts {
				vals = append(vals, uint64(k), uint64(k)<<32, 0xffffffff00000000|uint64(k))
			}

			bad := 0
			check := func(d seccomp.Data) {
				want, err := filters[0].Run(&d)
				if err != nil {
					t.Fatal(err)
				}

				for i, f := range filters[1:] {
					got, err := f.Run(&d)
					if err != nil {
						t.Fatal(err)
					}

					if got != want {
						if bad++; bad <= 5 {
							t.Errorf("variant %d: arch %#x nr %#x args %#x: %v, unoptimized tree %v", i+1, d.Arch, uint32(d.NR), d.Args, got, want)
						}
					}
				}
			}

			audits := []uint32{0, uint32(seccomp.ArchX86_64)}
			for _, a := range c.Policy.Arches {
				audits = append(audits, a.AuditArch())
			}

			for _, audit := range audits {
				for _, nr := range consts {
					check(seccomp.Data{Arch: audit, NR: int32(nr)})
					check(seccomp.Data{Arch: audit, NR: int32(nr), Args: [6]uint64{^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}})
				}
			}

			for _, a := range c.Policy.Arches {
				for _, r := range c.Policy.Rules {
					nr, ok := a.Syscall(r.Syscall)
					if !ok || len(r.Conds) == 0 {
						continue
					}

					for i := range 6 {
						for _, v := range vals {
							d := seccomp.Data{Arch: a.AuditArch(), NR: nr}
							d.Args[i] = v
							check(d)
						}
					}
				}
			}

			if bad > 5 {
				t.Errorf("%d mismatches in total", bad)
			}
		})
	}
}
