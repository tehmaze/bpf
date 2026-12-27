package ebpf

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/internal/since"
	"github.com/tehmaze/bpf/kernel"
)

// TestStackBudget checks that a frame has the stack that the verifier allows
// it: 2048 bytes from Linux 7.4, 512 otherwise, and no more.
func TestStackBudget(t *testing.T) {
	on := func(minor uint16, arch string) []Option {
		b := kernel.NewBuilder("test")
		b.SetKernel(bpf.KernelVersion{Major: 7, Minor: minor})
		b.SetArch(arch)
		return []Option{WithFeatures(b.Set())}
	}
	mainline := func(major, minor uint16) []Option {
		return []Option{WithKernel(bpf.KernelVersion{Major: major, Minor: minor})}
	}
	// deep writes the lowest word at fp-n and reads it back.
	deep := func(n int16) []Instruction {
		return prog(st(SizeDW, R10, -n, 42), ldx(SizeDW, R0, R10, -n), exit())
	}
	// The redirect is behind a branch that no run takes.
	redirect := func(n int16) []Instruction {
		return prog(st(SizeDW, R10, -n, 42), movK(R0, 42), jmpK(JumpEQ, R0, 42, 1), callH(since.HelperCloneRedirect), exit())
	}
	// Both frames use n bytes; the callee's writes leave the caller's alone.
	call := func(n int16) []Instruction {
		return prog(
			st(SizeDW, R10, -n, 40), bpfCall(3), ldx(SizeDW, R1, R10, -n), alu64X(ALUAdd, R0, R1), exit(),
			st(SizeDW, R10, -n, 2), ldx(SizeDW, R0, R10, -n), exit(),
		)
	}
	// An atomic can be the first access below the part mapped at first.
	atomics := prog(movK(R2, 42), atomicOp(SizeDW, AtomicAdd, R10, R2, -1024), ldx(SizeDW, R0, R10, -1024), exit())
	// A fresh byte of the deep part is zero, whatever a frame before wrote.
	fresh := prog(
		bpfCall(4), bpfCall(3), movX(R0, R0), exit(), exit(),
		ldx(SizeDW, R0, R10, -1500), st(SizeDW, R10, -1500, 7), exit(),
	)

	for _, tc := range []struct {
		name  string
		insns []Instruction
		opts  []Option
		want  uint64
		fault bool
	}{
		{"2048 on 7.4", deep(2048), mainline(7, 4), 42, false},
		{"2048 by default", deep(2048), nil, 42, false},
		{"2056 on 7.4", deep(2056), mainline(7, 4), 0, true},
		{"2048 on 7.3", deep(2048), mainline(7, 3), 0, true},
		{"520 on 7.3", deep(520), mainline(7, 3), 0, true},
		{"512 on 7.3", deep(512), mainline(7, 3), 42, false},
		{"2048 on 7.4, arm64", deep(2048), on(4, "aarch64"), 42, false},
		{"520 on 7.4, riscv64", deep(520), on(4, "riscv64"), 0, true},
		{"512 with clone_redirect on 7.4", redirect(512), mainline(7, 4), 42, false},
		{"520 with clone_redirect on 7.4", redirect(520), mainline(7, 4), 0, true},
		{"calls with 1024 on 7.4", call(1024), mainline(7, 4), 42, false},
		{"calls with 1024 on 7.3", call(1024), mainline(7, 3), 0, true},
		{"atomic on 7.4", atomics, mainline(7, 4), 42, false},
		{"fresh deep stack", fresh, mainline(7, 4), 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm, err := New(tc.insns, tc.opts...)
			if err != nil {
				t.Fatal(err)
			}
			// Twice, so that a recycled machine is used.
			for range 2 {
				got, err := vm.Run(nil)
				if tc.fault {
					if !errors.Is(err, bpf.ErrOutOfBounds) {
						t.Fatalf("got %d, %v, want ErrOutOfBounds", got, err)
					}
					return
				}
				if err != nil || got != tc.want {
					t.Fatalf("got %d, %v, want %d", got, err, tc.want)
				}
			}
		})
	}
}

// TestStackBudgetStale checks that a pointer into the deep stack of a frame
// that returned faults.
func TestStackBudgetStale(t *testing.T) {
	// The callee writes at fp-1024 and returns its address.
	p := prog(bpfCall(2), ldx(SizeDW, R0, R0, 0), exit(),
		st(SizeDW, R10, -1024, 1), movX(R0, R10), alu64K(ALUAdd, R0, -1024), exit())
	vm, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	_, err = vm.Run(nil)
	wantErrAt(t, err, bpf.ErrOutOfBounds, 1)
}

// TestStackBudgetTailCall checks that the target of a tail call has its own
// stack limit.
func TestStackBudgetTailCall(t *testing.T) {
	v73 := WithKernel(bpf.KernelVersion{Major: 7, Minor: 3})
	v74 := WithKernel(bpf.KernelVersion{Major: 7, Minor: 4})
	read := prog(ldx(SizeDW, R0, R10, -1024), exit())
	for _, tc := range []struct {
		name          string
		caller, other Option
		depth         int16
		fault         bool
	}{
		{"into a larger limit", v73, v74, 512, false},
		{"into a smaller limit", v74, v73, 1024, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pa := maps.NewProgArray(1)
			target, err := New(read, tc.other)
			if err != nil {
				t.Fatal(err)
			}
			if err := pa.Set(0, target); err != nil {
				t.Fatal(err)
			}
			vm, err := New(prog(st(SizeDW, R10, -tc.depth, 5), ldMap(R2, 0), movK(R3, 0), callH(HelperTailCall), exit()), tc.caller, WithMaps(pa))
			if err != nil {
				t.Fatal(err)
			}
			_, err = vm.Run(nil)
			switch {
			case tc.fault:
				wantErrAt(t, err, bpf.ErrOutOfBounds, 0)
			case err != nil:
				t.Fatal(err)
			}
		})
	}
}

// bpfCall is a bpf-to-bpf call of the function off instructions further on.
func bpfCall(off int32) Instruction { return Instruction{Op: OpCall, Src: CallPseudo, Imm: off} }

// TestStackBudgetHelpers checks that a helper reaches the deep part of the
// stack that nothing has touched yet, and no further.
func TestStackBudgetHelpers(t *testing.T) {
	m := newMachine()
	m.vm = &VM{stack: maxStack}
	m.enterFrame(0)
	c := &m.call
	if s, err := c.CString(stackPtr(0)-1024, 8); err != nil || len(s) != 0 {
		t.Errorf("CString = %q, %v, want an empty string", s, err)
	}
	m.enterFrame(0)
	if b, err := c.Bytes(stackPtr(0)-maxStack, maxStack); err != nil || len(b) != maxStack {
		t.Errorf("Bytes = %d, %v, want the whole stack", len(b), err)
	}
	m.enterFrame(0)
	if _, err := c.Bytes(stackPtr(0)-maxStack-1, 8); !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Errorf("Bytes below the stack: %v, want ErrOutOfBounds", err)
	}
}

// TestStackString checks the helpers that read a string from the stack up to
// its NUL, in the part of a frame's stack that is mapped from the start and in
// the part below it.
func TestStackString(t *testing.T) {
	for _, off := range []int16{8, 1024} {
		// Copy "ab" from fp-off to fp-32 and return the result of the
		// helper in the upper half and the copy in the lower one.
		p := prog(
			st(SizeW, R10, -off, 'a'|'b'<<8),
			movX(R1, R10), alu64K(ALUAdd, R1, -32), movK(R2, 8),
			movX(R3, R10), alu64K(ALUAdd, R3, -int32(off)),
			callH(HelperProbeReadStr),
			alu64K(ALULsh, R0, 32), ldx(SizeW, R1, R10, -32), alu64X(ALUOr, R0, R1),
			exit(),
		)
		if got, _ := run(t, p, nil); got != 3<<32|'a'|'b'<<8 {
			t.Errorf("fp-%d: probe_read_str gave %#x", off, got)
		}

		m := newMachine()
		m.vm = &VM{stack: maxStack}
		m.enterFrame(0)
		addr := stackPtr(0) - uint64(off)
		copy(m.access(addr, 3, true), "ab")
		if s, err := m.call.CString(addr, 8); err != nil || string(s) != "ab" {
			t.Errorf("fp-%d: CString = %q, %v", off, s, err)
		}
	}
}
