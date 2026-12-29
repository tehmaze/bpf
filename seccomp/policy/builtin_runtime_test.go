package policy

import (
	"os"
	"slices"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

// TestRuntimeDefault checks that runtime-default gives the verdicts of the
// profile containerd installs for a RuntimeDefault pod, read from
// testdata/containerd, which gen.sh there generates. The one difference is
// the direct socket call of i386: containerd's profile limits its family,
// but socketcall, which the profile allows without conditions, takes every
// family, and the language cannot condition a call that i386 multiplexes.
func TestRuntimeDefault(t *testing.T) {
	f, err := Builtin("runtime-default")
	if err != nil {
		t.Fatal(err)
	}

	whole, err := f.Documents[0].Compile(Target{})
	if err != nil {
		t.Fatal(err)
	}

	var covered []seccomp.Arch

	for _, fixture := range []string{"amd64", "arm64", "riscv64"} {
		raw, err := os.ReadFile("testdata/containerd/" + fixture + ".json")
		if err != nil {
			t.Fatal(err)
		}

		want, err := seccomp.ParseOCI(raw)
		if err != nil {
			t.Fatal(err)
		}

		for _, a := range want.Arches {
			covered = append(covered, a)

			t.Run(a.String(), func(t *testing.T) {
				c, err := f.Documents[0].Compile(Target{Architectures: []string{a.String()}})
				if err != nil {
					t.Fatal(err)
				}

				one := *want
				one.Arches = []seccomp.Arch{a}
				got := *c.Policy

				if a == seccomp.ArchI386 {
					checkI386Socket(t, &one, &got)

					one.Rules = withoutSocket(one.Rules)
					got.Rules = withoutSocket(got.Rules)
				}

				expected, err := one.CompileWith(seccomp.CompileOptions{Multiplexed: seccomp.MultiplexLibseccomp})
				if err != nil {
					t.Fatal(err)
				}

				actual, err := got.CompileWith(c.Options)
				if err != nil {
					t.Fatal(err)
				}

				equal, witness, err := seccomp.Equivalent(expected, actual)
				if err != nil {
					t.Fatal(err)
				}

				if !equal {
					name, _ := a.SyscallName(witness.NR &^ seccomp.X32SyscallBit)
					t.Errorf("nr %d (%s) args %#x: containerd %v, runtime-default %v", witness.NR, name, witness.Args,
						runVerdict(t, expected, witness), runVerdict(t, actual, witness))
				}
			})
		}
	}

	slices.Sort(covered)

	all := slices.Clone(whole.Arches)
	slices.Sort(all)

	if !slices.Equal(covered, all) {
		t.Errorf("the fixtures cover %v, the builtin %v", covered, all)
	}
}

func withoutSocket(rules []seccomp.Rule) []seccomp.Rule {
	return slices.DeleteFunc(slices.Clone(rules), func(r seccomp.Rule) bool { return r.Syscall == "socket" })
}

// checkI386Socket checks the difference of TestRuntimeDefault: AF_ALG
// through the direct socket call of i386.
func checkI386Socket(t *testing.T, containerd, builtin *seccomp.Policy) {
	t.Helper()

	nr, ok := seccomp.ArchI386.Syscall("socket")
	if !ok {
		t.Fatal("i386 has no socket")
	}

	d := &seccomp.Data{NR: nr, Arch: seccomp.ArchI386.AuditArch(), Args: [6]uint64{38}}

	if got := containerd.Evaluate(seccomp.ArchI386, d); got != seccomp.ActErrno(1) {
		t.Errorf("containerd: socket(AF_ALG) = %v, want EPERM", got)
	}

	if got := builtin.Evaluate(seccomp.ArchI386, d); got != seccomp.ActAllow {
		t.Errorf("runtime-default: socket(AF_ALG) = %v, want ALLOW", got)
	}
}
