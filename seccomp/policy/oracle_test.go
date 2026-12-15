package policy

import (
	"encoding/binary"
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

	return runnerWith(t, p, seccomp.CompileOptions{})
}

// runnerWith is runner with compile options; the byte order is always little
// endian.
func runnerWith(t *testing.T, p *seccomp.Policy, opts seccomp.CompileOptions) func(*seccomp.Data) seccomp.Action {
	t.Helper()

	opts.ByteOrder = binary.LittleEndian

	prog, err := p.CompileWith(opts)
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
