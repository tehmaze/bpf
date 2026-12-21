package verifier

import (
	"errors"
	"slices"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// oracleKernels are the releases that the oracle tables cover.
var oracleKernels = []string{"4.19", "5.4", "5.10", "5.15", "6.1", "6.6", "6.12", "6.18", "6.19", "7.0", "7.1", "7.2", "7.3"}

// lastAttachType is above every attach type that package progs names.
const lastAttachType progs.AttachType = 64

// TestUnknownAttachType checks that a program that ebpf.New calls verified is
// accepted at every hook of its type, on every release: it is not told the
// hook, so a program that some hook refuses has to be left unverified.
func TestUnknownAttachType(t *testing.T) {
	// The return values that some hook treats differently lie in 0 to 3;
	// the helper's result is an unknown one.
	returns := [][]ebpf.Instruction{{ebpf.CallImm(hKtime), ebpf.Exit()}}
	for r := int32(-1); r <= 4; r++ {
		returns = append(returns, []ebpf.Instruction{ebpf.Mov64Imm(r0, r), ebpf.Exit()})
	}
	var accesses [][]ebpf.Instruction
	for off := int16(0); off < 256; off++ {
		for _, in := range []ebpf.Instruction{
			ebpf.LdxB(r3, r1, off), ebpf.LdxH(r3, r1, off), ebpf.LdxW(r3, r1, off), ebpf.LdxDW(r3, r1, off),
			ebpf.StxB(r1, r2, off), ebpf.StxH(r1, r2, off), ebpf.StxW(r1, r2, off), ebpf.StxDW(r1, r2, off),
		} {
			if int(off)%in.Op.Size().Bytes() == 0 {
				accesses = append(accesses, []ebpf.Instruction{ebpf.Mov64Imm(r2, 0), in, ebpf.Mov64Imm(r0, 1), ebpf.Exit()})
			}
		}
	}

	hooks, verified := 0, 0
	for typ := range supportedTypes {
		t.Run(typ.String(), func(t *testing.T) {
			// The hooks whose context differs from the one at 0. A return
			// value is tried at every attach type.
			atZero, _ := ctx.Lookup(typ, 0)
			var own, all []progs.AttachType
			for at := progs.AttachType(1); at <= lastAttachType; at++ {
				all = append(all, at)
				if l, ok := ctx.Lookup(typ, at); ok && l != atZero {
					own = append(own, at)
				}
			}
			hooks += len(own)
			for _, kernel := range oracleKernels {
				withKernel := WithKernel(kernelOf(t, kernel))
				accepted := func(at progs.AttachType, insns []ebpf.Instruction) error {
					_, err := Verify(&Program{Instructions: insns, Type: typ, AttachType: at, GPL: true}, withKernel)
					return err
				}
				check := func(at []progs.AttachType, insns []ebpf.Instruction) {
					if _, err := New(withKernel).Verify(insns, ebpf.VerifyInput{ProgramType: typ}); err != nil {
						return
					}
					verified++
					for _, at := range at {
						if err := accepted(at, insns); err != nil && !errors.Is(err, ErrNotImplemented) {
							t.Errorf("Linux %s: verified without an attach type, and refused at %v: %v", kernel, at, err)
						}
					}
				}
				for _, insns := range returns {
					check(all, insns)
				}
				// A hook that takes no access at all does not exist yet.
				exists := slices.DeleteFunc(slices.Clone(own), func(at progs.AttachType) bool {
					return !slices.ContainsFunc(accesses, func(insns []ebpf.Instruction) bool { return accepted(at, insns) == nil })
				})
				if len(exists) == 0 {
					continue
				}
				for _, insns := range accesses {
					check(exists, insns)
				}
			}
		})
	}
	if hooks == 0 || verified == 0 {
		t.Errorf("%d hooks with a context of their own and %d verified programs: the test compares nothing", hooks, verified)
	}
}

// TestCgroupSockWithoutAttachType checks both sides of attach type 0 for
// cgroup_sock: Verify takes it as the sock_create hook, as the kernel does,
// and ebpf.New, which was told nothing, only verifies what every hook takes.
func TestCgroupSockWithoutAttachType(t *testing.T) {
	const mark, family = 16, 4
	for _, tc := range []struct {
		name     string
		off      int16
		verified bool
	}{
		{"field of every hook", family, true},
		{"field that post_bind lacks", mark, false},
	} {
		insns := []ebpf.Instruction{ebpf.LdxW(r3, r1, tc.off), ebpf.Mov64Imm(r0, 1), ebpf.Exit()}
		if _, err := Verify(&Program{Instructions: insns, Type: progs.TypeCgroupSock}); err != nil {
			t.Errorf("%s: Verify at attach type 0: %v", tc.name, err)
		}
		vm, err := ebpf.New(insns, ebpf.WithProgramType(progs.TypeCgroupSock), ebpf.WithVerifier(New()))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if (vm.Unverified() == nil) != tc.verified {
			t.Errorf("%s: unverified: %v, want verified %v", tc.name, vm.Unverified(), tc.verified)
		}
	}
}
