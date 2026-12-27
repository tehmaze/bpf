package policy

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/cbpf"
	"github.com/tehmaze/bpf/seccomp"
)

// roundTrip marshals p, compiles the document for the architectures of p and
// fails unless the filters give the same verdict for every input. It returns
// the document, or nil when the language cannot say p.
func roundTrip(t testing.TB, p *seccomp.Policy, noGroups bool) []byte {
	t.Helper()

	out, err := Marshal(p, MarshalOptions{Name: "round-trip", NoGroups: noGroups})
	if errors.Is(err, seccomp.ErrNotRepresentable) {
		return nil
	}

	if err != nil {
		t.Fatalf("Marshal: %v\n%+v", err, p)
	}

	f, err := Parse(out, ParseOptions{})
	if err != nil {
		t.Fatalf("Parse: %v\n%s", err, out)
	}

	names := make([]string, len(p.Arches))
	for i, a := range p.Arches {
		names[i] = a.String()
	}

	c, err := f.Documents[0].Compile(Target{Architectures: names})
	if err != nil {
		t.Fatalf("Compile: %v\n%s\n%+v", err, out, p)
	}

	want, err := p.CompileWith(seccomp.CompileOptions{ByteOrder: binary.LittleEndian})
	if err != nil {
		t.Fatalf("compile the policy: %v\n%+v", err, p)
	}

	got, err := c.Policy.CompileWith(c.Options)
	if err != nil {
		t.Fatalf("compile the document: %v\n%s", err, out)
	}

	equal, witness, err := seccomp.Equivalent(want, got)
	if err != nil {
		t.Fatalf("Equivalent: %v\n%s\n%+v", err, out, p)
	}

	if !equal {
		a, b := runVerdict(t, want, witness), runVerdict(t, got, witness)
		t.Fatalf("not equivalent: nr %d arch %#x args %#x: policy %v, document %v\n%s\n%+v",
			witness.NR, witness.Arch, witness.Args, a, b, out, p)
	}

	return out
}

func runVerdict(t testing.TB, prog []cbpf.RawInstruction, d *seccomp.Data) seccomp.Action {
	t.Helper()

	f, err := seccomp.NewFilter(prog, binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}

	a, err := f.Run(d)
	if err != nil {
		t.Fatal(err)
	}

	return a
}

func TestMarshalRoundTripBuiltins(t *testing.T) {
	for _, name := range Builtins() {
		t.Run(name, func(t *testing.T) {
			f, err := Builtin(name)
			if err != nil {
				t.Fatal(err)
			}

			c, err := f.Documents[0].Compile(Target{})
			if err != nil {
				t.Fatal(err)
			}

			for _, noGroups := range []bool{false, true} {
				if roundTrip(t, c.Policy, noGroups) == nil {
					t.Fatal("not representable")
				}
			}
		})
	}
}

// without returns p without the architecture a.
func without(p *seccomp.Policy, a seccomp.Arch) *seccomp.Policy {
	q := *p
	q.Arches = slices.DeleteFunc(slices.Clone(p.Arches), func(x seccomp.Arch) bool { return x == a })
	q.Rules = nil

	for _, r := range p.Rules {
		if len(r.Arches) > 0 {
			r.Arches = slices.DeleteFunc(slices.Clone(r.Arches), func(x seccomp.Arch) bool { return x == a })
			if len(r.Arches) == 0 {
				continue
			}
		}

		q.Rules = append(q.Rules, r)
	}

	return &q
}

// TestMarshalRoundTripDocker takes Docker's default profile. On x86_64 it
// has i386 as a sub-architecture and conditions on socket, which the
// language cannot say for i386.
func TestMarshalRoundTripDocker(t *testing.T) {
	raw := dockerJSON(t)

	for _, a := range []seccomp.Arch{seccomp.ArchX86_64, seccomp.ArchAARCH64} {
		t.Run(a.String(), func(t *testing.T) {
			p, err := seccomp.ParseDocker(raw, seccomp.DockerOptions{Arch: a, Caps: seccomp.DockerDefaultCapabilities()})
			if err != nil {
				t.Fatal(err)
			}

			if slices.Contains(p.Arches, seccomp.ArchI386) {
				_, err := Marshal(p, MarshalOptions{Name: "docker"})
				if !errors.Is(err, seccomp.ErrNotRepresentable) || !strings.Contains(err.Error(), "socket") {
					t.Fatalf("Marshal with i386: %v", err)
				}

				p = without(p, seccomp.ArchI386)
			}

			if roundTrip(t, p, false) == nil {
				t.Fatal("not representable")
			}
		})
	}
}

// TestMarshalRoundTripOCI takes the profiles libseccomp judges. Those the
// language cannot say for i386 are tried without it.
func TestMarshalRoundTripOCI(t *testing.T) {
	files, err := filepath.Glob("../testdata/libseccomp/*.oci.json")
	if err != nil || len(files) == 0 {
		t.Fatal("no fixtures", err)
	}

	// The fixtures the language cannot say as they are.
	notRepresentable := map[string]bool{}

	for _, path := range files {
		name := strings.TrimSuffix(filepath.Base(path), ".oci.json")

		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			p, err := seccomp.ParseOCI(raw)
			if err != nil {
				t.Fatal(err)
			}

			_, err = Marshal(p, MarshalOptions{Name: "oci"})
			if (err != nil) != notRepresentable[name] {
				t.Fatalf("Marshal: %v, representable %v", err, !notRepresentable[name])
			}

			if err != nil {
				if !errors.Is(err, seccomp.ErrNotRepresentable) {
					t.Fatal(err)
				}

				t.Log(err)

				p = without(p, seccomp.ArchI386)
			}

			for _, noGroups := range []bool{false, true} {
				if roundTrip(t, p, noGroups) == nil {
					t.Fatal("not representable")
				}
			}
		})
	}
}
