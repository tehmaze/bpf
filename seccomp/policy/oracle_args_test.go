package policy

import (
	"os"
	"slices"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

// argProbes are the values an argument is tried with to compare two policies:
// small numbers (families, flag bits, personalities), the neighbours of every
// value the conditions of either policy mention, and values with the upper
// half set, which tell a 64-bit comparison from a 32-bit one.
func argProbes(policies ...*seccomp.Policy) []uint64 {
	set := map[uint64]bool{0: true, 1: true, 2: true, 3: true, ^uint64(0): true, 1 << 63: true, 0xffffffff: true, 0x100000000: true, 0x100000001: true}

	for v := range uint64(64) {
		set[v] = true
	}

	for b := range 64 {
		set[1<<b] = true
		set[1<<b-1] = true
	}

	for _, p := range policies {
		for _, r := range p.Rules {
			for _, c := range r.Conds {
				for _, v := range []uint64{c.Value, c.ValueTwo} {
					set[v], set[v+1], set[v-1] = true, true, true
					set[v|0x100000000], set[v|0xffffffff00000000] = true, true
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

// condArgs lists, per call name on arch, the argument indexes the
// conditions of the policies test.
func condArgs(arch seccomp.Arch, policies ...*seccomp.Policy) map[string][]uint8 {
	out := map[string][]uint8{}

	for _, p := range policies {
		for _, r := range p.Rules {
			if len(r.Arches) > 0 && !slices.Contains(r.Arches, arch) {
				continue
			}

			for _, c := range r.Conds {
				if !slices.Contains(out[r.Syscall], c.Arg) {
					out[r.Syscall] = append(out[r.Syscall], c.Arg)
				}
			}
		}
	}

	return out
}

// sameVerdictsArgs fails the test for every call and argument value on which
// the two policies differ, except where skip says the difference is the
// documented one. It sweeps every syscall number with zero arguments, and the
// calls with conditions with argProbes in each tested argument.
func sameVerdictsArgs(t *testing.T, what string, want, got *seccomp.Policy, optsWant, optsGot seccomp.CompileOptions, arches []seccomp.Arch,
	skip func(arch seccomp.Arch, name string, arg uint8, v uint64) bool,
) {
	t.Helper()

	fw, fg := runnerWith(t, want, optsWant), runnerWith(t, got, optsGot)
	probes := argProbes(want, got)
	diffs := 0

	report := func(arch seccomp.Arch, name string, d *seccomp.Data, w, g seccomp.Action) {
		if diffs++; diffs <= 20 {
			t.Errorf("%s: %s %s args %#x: %v, want %v", what, arch, name, d.Args[:3], g, w)
		}
	}

	for _, arch := range arches {
		for _, nr := range numbers(arch) {
			d := &seccomp.Data{NR: nr, Arch: arch.AuditArch()}
			name, _ := arch.SyscallName(nr &^ seccomp.X32SyscallBit)

			if w, g := fw(d), fg(d); w != g && (skip == nil || !skip(arch, name, 0, 0)) {
				report(arch, name, d, w, g)
			}
		}

		for name, idxs := range condArgs(arch, want, got) {
			nr, ok := arch.Syscall(name)
			if !ok {
				continue
			}

			for _, idx := range idxs {
				for _, v := range probes {
					d := &seccomp.Data{NR: nr, Arch: arch.AuditArch()}
					d.Args[idx] = v

					if w, g := fw(d), fg(d); w != g && (skip == nil || !skip(arch, name, idx, v)) {
						report(arch, name, d, w, g)
					}
				}
			}
		}
	}

	if diffs > 20 {
		t.Errorf("%s: %d differences in all", what, diffs)
	}
}

// TestOracleDockerDefault is oracle 1: Docker's default profile written in
// the language gives the verdicts of the same profile read by ParseDocker,
// for every syscall number on every architecture and for the values of every
// argument its conditions test, with Docker's default capabilities.
//
// Two differences are intended and listed here, nothing else is allowed:
//
//   - i386: Docker's conditions on socket and socketpair apply to the
//     multiplexer socketcall and, through libseccomp, to the direct calls
//     that i386 also has; socketcall is allowed without conditions, so the
//     families are open anyway. The language cannot test the arguments of a
//     multiplexed call and allows the two direct calls unconditionally.
//   - personality takes an unsigned int, so the language compares 32 bits
//     where Docker compares 64: a value with garbage in the upper half is
//     judged by its lower half, which is what the kernel reads, and
//     personality(0xffffffff) works when the caller sign extends -1.
func TestOracleDockerDefault(t *testing.T) {
	f, err := ParseFile("testdata/docker-default.yaml", ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if err := f.Validate(Target{}).Err(); err != nil {
		t.Fatal(err)
	}

	raw := dockerJSON(t)

	for _, n := range dockerNatives {
		t.Run(n.name, func(t *testing.T) {
			want, err := seccomp.ParseDocker(raw, seccomp.DockerOptions{Arch: n.arch, Caps: seccomp.DockerDefaultCapabilities()})
			if err != nil {
				t.Fatal(err)
			}

			c, err := f.Documents[0].Compile(Target{Architectures: n.abis})
			if err != nil {
				t.Fatal(err)
			}

			// Docker's profile on i386 relies on libseccomp's handling of the
			// multiplexed calls.
			libseccomp := seccomp.CompileOptions{Multiplexed: seccomp.MultiplexLibseccomp}

			skip := func(arch seccomp.Arch, name string, arg uint8, v uint64) bool {
				switch {
				case arch == seccomp.ArchI386 && (name == "socket" || name == "socketpair"):
					return true
				case name == "personality" && v>>32 != 0:
					return true
				}

				return false
			}

			// The sweep must reach the conditional calls.
			for _, name := range []string{"socket", "socketpair", "personality", "clone"} {
				if _, ok := condArgs(n.arch, want, c.Policy)[name]; !ok {
					t.Errorf("no conditions on %s found", name)
				}
			}

			sameVerdictsArgs(t, "DSL vs ParseDocker", want, c.Policy, libseccomp, seccomp.CompileOptions{}, c.Policy.Arches, skip)

			// Through Docker JSON too. Moby applies its conditions to every ABI
			// of the container, so the i386 calls are the ones of Docker's profile.
			js, err := c.Docker()
			if err != nil {
				t.Fatal(err)
			}

			back, err := seccomp.ParseDocker(js, seccomp.DockerOptions{Arch: n.arch})
			if err != nil {
				t.Fatal(err)
			}

			sameVerdictsArgs(t, "DSL vs its Docker JSON", back, c.Policy, libseccomp, seccomp.CompileOptions{}, c.Policy.Arches, skip)

			// The intended differences, as they are.
			run := runner(t, c.Policy)
			wantRun := runnerWith(t, want, libseccomp)

			for _, a := range c.Policy.Arches {
				if a == seccomp.ArchI386 {
					for _, name := range []string{"socket", "socketpair"} {
						nr, _ := a.Syscall(name)

						for _, v := range []uint64{0, 3, 4, 45, 46, 1 << 40} {
							d := &seccomp.Data{NR: nr, Arch: a.AuditArch(), Args: [6]uint64{v}}
							if got := run(d); got != seccomp.ActAllow {
								t.Errorf("i386 %s(%d): %v, want ALLOW", name, v, got)
							}
						}
					}
				}

				nr, _ := a.Syscall("personality")

				for _, v := range []uint64{0, 8, 0x20000, 0x20008, 0xffffffff} {
					for _, hi := range []uint64{0, 1 << 32, 0xffffffff00000000} {
						d := &seccomp.Data{NR: nr, Arch: a.AuditArch(), Args: [6]uint64{hi | v}}
						if got := run(d); got != seccomp.ActAllow {
							t.Errorf("%s personality(%#x): %v, want ALLOW (the kernel reads %#x)", a, d.Args[0], got, v)
						}
					}
				}

				// Docker itself allows only the exact 64-bit values.
				d := &seccomp.Data{NR: nr, Arch: a.AuditArch(), Args: [6]uint64{^uint64(0)}}
				if !is32bit(a) && wantRun(d) == seccomp.ActAllow {
					t.Errorf("%s: Docker allows personality(-1 sign extended); the premise of this test changed", a)
				}
			}
		})
	}
}

// dockerJSON returns moby's default profile.
func dockerJSON(t *testing.T) []byte {
	t.Helper()

	raw, err := os.ReadFile("../testdata/docker-default.json")
	if err != nil {
		t.Fatal(err)
	}

	return raw
}
