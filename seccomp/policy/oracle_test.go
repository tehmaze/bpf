package policy

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"testing"

	"github.com/tehmaze/bpf/seccomp"
)

// maxNR returns the highest syscall number in the table of a, without the
// x32 bit.
func maxNR(a seccomp.Arch) int32 {
	var m int32

	for _, nr := range a.Syscalls() {
		m = max(m, nr&^seccomp.X32SyscallBit)
	}

	return m
}

// numbers returns every syscall number worth asking about on a: 0 to the
// highest plus 16, -1, and for x32 each of them with the x32 bit too.
func numbers(a seccomp.Arch) []int32 {
	nrs := []int32{-1}

	for nr := range maxNR(a) + 17 {
		nrs = append(nrs, nr)

		if a == seccomp.ArchX32 {
			nrs = append(nrs, nr|seccomp.X32SyscallBit)
		}
	}

	return nrs
}

// sameVerdicts fails the test for every call on which two policies differ.
func sameVerdicts(t *testing.T, what string, a *seccomp.Policy, b *seccomp.Policy, arches []seccomp.Arch) {
	t.Helper()

	diffs := 0
	fa, fb := runner(t, a), runner(t, b)

	for _, arch := range arches {
		for _, nr := range numbers(arch) {
			d := &seccomp.Data{NR: nr, Arch: arch.AuditArch()}
			if x, y := fa(d), fb(d); x != y {
				name, _ := arch.SyscallName(nr &^ seccomp.X32SyscallBit)

				if diffs++; diffs <= 20 {
					t.Errorf("%s: %s nr %d (%s): %v, want %v", what, arch, nr, name, y, x)
				}
			}
		}
	}

	if diffs > 20 {
		t.Errorf("%s: %d differences in all", what, diffs)
	}
}

// runner compiles p and returns a function that runs the filter over a call.
// Policy.Evaluate resolves every rule again for each call, which is too slow
// for the sweeps here.
func runner(t *testing.T, p *seccomp.Policy) func(*seccomp.Data) seccomp.Action {
	t.Helper()

	prog, err := p.CompileWith(seccomp.CompileOptions{ByteOrder: binary.LittleEndian})
	if err != nil {
		t.Fatal(err)
	}

	f, err := seccomp.NewFilter(prog, binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}

	return func(d *seccomp.Data) seccomp.Action {
		act, err := f.Run(d)
		if err != nil {
			t.Fatal(err)
		}

		return act
	}
}

// restrictedDocker returns moby's default profile without the entries that
// have argument conditions, which the policy language does not express yet.
func restrictedDocker(t *testing.T) []byte {
	t.Helper()

	raw, err := os.ReadFile("../testdata/docker-default.json")
	if err != nil {
		t.Fatal(err)
	}

	var prof map[string]any
	if err := json.Unmarshal(raw, &prof); err != nil {
		t.Fatal(err)
	}

	var kept []any

	for _, e := range prof["syscalls"].([]any) {
		if args, _ := e.(map[string]any)["args"].([]any); len(args) > 0 {
			continue
		}

		kept = append(kept, e)
	}

	prof["syscalls"] = kept

	out, err := json.Marshal(prof)
	if err != nil {
		t.Fatal(err)
	}

	return out
}

// dockerNatives are the architectures of Docker the fixture covers, with the
// ABIs of the profile that moby builds for each.
var dockerNatives = []struct {
	name string
	arch seccomp.Arch
	abis []string
}{
	{"amd64", seccomp.ArchX86_64, []string{"x86_64", "x86", "x32"}},
	{"arm64", seccomp.ArchAARCH64, []string{"aarch64", "arm"}},
	{"riscv64", seccomp.ArchRISCV64, []string{"riscv64"}},
}

// TestOracleDockerDefault is oracle 1: Docker's default profile written in
// the language gives the verdicts of the same profile read by ParseDocker,
// for every syscall number on every architecture, with Docker's default
// capabilities.
func TestOracleDockerDefault(t *testing.T) {
	f, err := ParseFile("testdata/docker-default.yaml", ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if err := f.Validate(Target{}).Err(); err != nil {
		t.Fatal(err)
	}

	restricted := restrictedDocker(t)

	for _, n := range dockerNatives {
		t.Run(n.name, func(t *testing.T) {
			want, err := seccomp.ParseDocker(restricted, seccomp.DockerOptions{Arch: n.arch, Caps: seccomp.DockerDefaultCapabilities()})
			if err != nil {
				t.Fatal(err)
			}

			c, err := f.Documents[0].Compile(Target{Architectures: n.abis})
			if err != nil {
				t.Fatal(err)
			}

			sameVerdicts(t, "DSL vs ParseDocker", want, c.Policy, c.Policy.Arches)

			// Through Docker JSON too.
			js, err := c.Docker()
			if err != nil {
				t.Fatal(err)
			}

			back, err := seccomp.ParseDocker(js, seccomp.DockerOptions{Arch: n.arch})
			if err != nil {
				t.Fatal(err)
			}

			sameVerdicts(t, "DSL vs its Docker JSON", want, back, c.Policy.Arches)
		})
	}
}
