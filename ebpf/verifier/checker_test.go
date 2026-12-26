package verifier

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

func TestCheckerRejectsInNew(t *testing.T) {
	// The structural checks of ebpf.Validate pass: they do not track whether
	// r2 holds a value.
	insns := build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r0, r2), ebpf.Exit())
	})
	if err := ebpf.Validate(insns, ebpf.WithProgramType(progs.TypeSocketFilter)); err != nil {
		t.Fatalf("structural check: %v", err)
	}
	_, err := ebpf.New(insns, ebpf.WithProgramType(progs.TypeSocketFilter), ebpf.WithVerifier(New()))
	var e *Error
	if !errors.As(err, &e) || e.Msg != "R2 !read_ok" || e.Insn != 0 {
		t.Fatalf("got %v, want R2 !read_ok at insn 0", err)
	}
	if errors.Is(err, ebpf.ErrNotVerified) {
		t.Errorf("a rejection wraps ErrNotVerified: %v", err)
	}
}

func TestCheckerAccepts(t *testing.T) {
	m := maps.NewArray(8, 4)
	insns := build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.StW(r10, -4, 1), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4),
			ebpf.CallImm(hMapLookup), ebpf.Mov64Reg(r1, r0), ebpf.Mov64Imm(r0, 0))
		a.Jump(ebpf.JeqImm(r1, 0, 0), "out")
		a.Emit(ebpf.LdxDW(r0, r1, 0))
		a.Label("out")
		a.Emit(ebpf.Exit())
	})
	vm, err := ebpf.New(insns, ebpf.WithProgramType(progs.TypeSocketFilter), ebpf.WithMaps(m), ebpf.WithVerifier(New()))
	if err != nil {
		t.Fatal(err)
	}
	if err := vm.Unverified(); err != nil {
		t.Errorf("Unverified() = %v, want nil", err)
	}
	if _, err := vm.Run(make([]byte, 64)); err != nil {
		t.Fatal(err)
	}
}

func TestCheckerSeesMaps(t *testing.T) {
	// The value is 8 bytes; reading at offset 8 is past it.
	m := maps.NewArray(8, 4)
	insns := build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.StW(r10, -4, 1), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4),
			ebpf.CallImm(hMapLookup), ebpf.Mov64Reg(r1, r0), ebpf.Mov64Imm(r0, 0))
		a.Jump(ebpf.JeqImm(r1, 0, 0), "out")
		a.Emit(ebpf.LdxDW(r0, r1, 8))
		a.Label("out")
		a.Emit(ebpf.Exit())
	})
	_, err := ebpf.New(insns, ebpf.WithProgramType(progs.TypeSocketFilter), ebpf.WithMaps(m), ebpf.WithVerifier(New()))
	var e *Error
	if !errors.As(err, &e) || e.Kind != KindMemAccess {
		t.Fatalf("got %v, want a map value access error", err)
	}
}

func TestCheckerLeavesUnsupportedTypesUnverified(t *testing.T) {
	insns := build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	})
	for _, tc := range []struct {
		name string
		opts []ebpf.Option
	}{
		{"lwt_seg6local", []ebpf.Option{ebpf.WithProgramType(progs.TypeLWTSeg6Local)}},
		{"no program type", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm, err := ebpf.New(insns, append(tc.opts, ebpf.WithVerifier(New()))...)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			err = vm.Unverified()
			if !errors.Is(err, ebpf.ErrNotVerified) || !errors.Is(err, ErrNotImplemented) {
				t.Fatalf("Unverified() = %v, want ErrNotVerified and ErrNotImplemented", err)
			}
			if r, err := vm.Run(nil); err != nil || r != 0 {
				t.Fatalf("Run = %d, %v", r, err)
			}
		})
	}
}

func TestCheckerGPL(t *testing.T) {
	// bpf_trace_printk is GPL-only.
	insns := build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -8, 0), ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.Mov64Imm(r2, 8),
			ebpf.CallImm(6), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	})
	opts := []ebpf.Option{ebpf.WithProgramType(progs.TypeSocketFilter)}
	if _, err := ebpf.New(insns, append(opts, ebpf.WithVerifier(New()))...); err != nil {
		t.Fatalf("GPL program: %v", err)
	}
	_, err := ebpf.New(insns, append(opts, ebpf.WithVerifier(&Checker{}))...)
	var e *Error
	if !errors.As(err, &e) || e.Kind != KindHelper {
		t.Fatalf("non-GPL program: got %v, want a helper error", err)
	}
}

func TestMapSpecOf(t *testing.T) {
	inner := maps.Spec{Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 2}
	m, err := maps.NewArrayOfMaps(inner, 3, 0)
	if err != nil {
		t.Fatal(err)
	}
	s := mapSpecOf(m)
	if s.Type != maps.TypeArrayOfMaps || s.MaxEntries != 3 || s.Inner == nil || s.Inner.ValueSize != 16 {
		t.Fatalf("mapSpecOf = %+v, inner %+v", s, s.Inner)
	}
}

func TestCheckerUsesTheKernel(t *testing.T) {
	// ebpf.Validate accepts loops; the verifier of Linux 4.19 does not.
	insns := build(t, countLoop(10))
	opts := []ebpf.Option{ebpf.WithProgramType(progs.TypeSocketFilter), ebpf.WithVerifier(New())}
	if _, err := ebpf.New(insns, opts...); err != nil {
		t.Fatalf("newest kernel: %v", err)
	}
	_, err := ebpf.New(insns, append(opts, ebpf.WithKernel(bpf.KernelVersion{Major: 4, Minor: 19}))...)
	var e *Error
	if !errors.As(err, &e) || e.Kind != KindLoop {
		t.Fatalf("Linux 4.19: got %v, want a loop rejection", err)
	}
}

// TestCheckerNilMap checks a map that the caller could not make, which is nil:
// it has no part in the verdict on a program that does not load it, and a
// program that loads it stays unverified, also where the walk would refuse it.
func TestCheckerNilMap(t *testing.T) {
	in := ebpf.VerifyInput{ProgramType: progs.TypeSocketFilter, Maps: []maps.Map{maps.NewArray(8, 4), nil}}
	exit := []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Exit()}
	bad := []ebpf.Instruction{ebpf.Mov64Reg(r0, r2), ebpf.Exit()}

	for _, tt := range []struct {
		name       string
		insns      []ebpf.Instruction
		unverified bool
		refused    bool
	}{
		{"unused, accepted", exit, false, false},
		{"unused, refused", bad, false, true},
		{"another map used", append([]ebpf.Instruction{ebpf.LdMapFD(r1, 0)}, exit...), false, false},
		{"used", append([]ebpf.Instruction{ebpf.LdMapFD(r1, 1)}, exit...), true, false},
		{"used, value", append([]ebpf.Instruction{ebpf.LdMapValue(r1, 1, 0)}, exit...), true, false},
		{"used, bad program", append([]ebpf.Instruction{ebpf.LdMapFD(r1, 1)}, bad...), true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New().Verify(tt.insns, in)
			if got := errors.Is(err, ebpf.ErrNotVerified) && errors.Is(err, ErrNotImplemented); got != tt.unverified {
				t.Errorf("unverified = %v, want %v: %v", got, tt.unverified, err)
			}
			var e *Error
			if got := errors.As(err, &e); got != tt.refused {
				t.Errorf("refused = %v, want %v: %v", got, tt.refused, err)
			}
		})
	}
}

// TestCheckerUnusedMap checks that a map the walk has no rules for does not
// keep a program that leaves it alone from a verdict.
func TestCheckerUnusedMap(t *testing.T) {
	arena := fakeMap{Map: maps.NewArray(8, 4), typ: maps.TypeArena}
	in := ebpf.VerifyInput{ProgramType: progs.TypeSyscall, Maps: []maps.Map{arena}}
	exit := []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Exit()}
	if _, err := New().Verify(exit, in); err != nil {
		t.Errorf("unused: %v", err)
	}
	if _, err := New().Verify(append([]ebpf.Instruction{ebpf.LdMapFD(r1, 0)}, exit...), in); !errors.Is(err, ebpf.ErrNotVerified) {
		t.Errorf("used: %v, want ErrNotVerified", err)
	}
}

// fakeMap is a map that reports another type.
type fakeMap struct {
	maps.Map
	typ maps.Type
}

func (m fakeMap) Type() maps.Type { return m.typ }
