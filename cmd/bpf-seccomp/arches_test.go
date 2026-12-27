package main

import (
	"slices"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/policy"
	"github.com/tehmaze/bpf/seccomp/yamlprofile"
)

// TestCompileBuiltinsTwoArches compiles every baseline for x86_64 and aarch64,
// the file a 64-bit Kubernetes cluster uses, and checks that the OCI JSON and
// the SeccompProfile name those two architectures only and give the verdicts
// of the policy on every input.
func TestCompileBuiltinsTwoArches(t *testing.T) {
	const arches = "x86_64,aarch64"

	want := []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64}

	parse := map[string]func(t *testing.T, out string) *seccomp.Policy{
		"oci": func(t *testing.T, out string) *seccomp.Policy {
			p, err := seccomp.ParseOCIStrict([]byte(out))
			if err != nil {
				t.Fatal(err)
			}

			return p
		},
		"spo": func(t *testing.T, out string) *seccomp.Policy {
			prof, err := yamlprofile.ParseSPO([]byte(out), yamlprofile.SPOOptions{})
			if err != nil {
				t.Fatal(err)
			}

			return prof.Policy
		},
	}

	for _, name := range policy.Builtins() {
		f, err := policy.Builtin(name)
		if err != nil {
			t.Fatal(err)
		}

		c, err := f.Documents[0].Compile(policy.Target{Architectures: []string{"x86_64", "aarch64"}})
		if err != nil {
			t.Fatal(err)
		}

		wantProg, err := c.Policy.CompileWith(seccomp.CompileOptions{})
		if err != nil {
			t.Fatal(err)
		}

		for format, read := range parse {
			t.Run(name+"/"+format, func(t *testing.T) {
				code, out, errs := exec(t, "", "compile", "-to", format, "-arch", arches, "-builtin", name)
				if code != exitOK {
					t.Fatalf("exit %d: %s", code, errs)
				}

				got := read(t, out)
				if !slices.Equal(got.Arches, want) {
					t.Fatalf("architectures %v, want %v", got.Arches, want)
				}

				prog, err := got.CompileWith(seccomp.CompileOptions{})
				if err != nil {
					t.Fatal(err)
				}

				equal, witness, err := seccomp.Equivalent(wantProg, prog)
				if err != nil {
					t.Fatal(err)
				}

				if !equal {
					t.Errorf("verdicts differ from the policy on %+v", *witness)
				}
			})
		}
	}
}
