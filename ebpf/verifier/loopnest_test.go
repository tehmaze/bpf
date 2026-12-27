package verifier

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestLoopInLoopForgetsValues checks programs with loops in loops, whose
// values the kernel forgets between iterations although a check of the program
// uses them. Each kernel of a case refuses the program.
func TestLoopInLoopForgetsValues(t *testing.T) {
	// call runs the callback cb n times, with R6 as its argument.
	call := func(a *ebpf.Assembler, n int32, cb string) {
		a.Emit(ebpf.Mov64Imm(r1, n))
		a.LdFunc(r2, cb)
		a.Emit(ebpf.Mov64Reg(r3, r6), ebpf.Mov64Imm(r4, 0), ebpf.CallImm(ebpf.HelperLoop))
	}
	// use adds the slot at off to a pointer into an 8-byte map value.
	use := func(a *ebpf.Assembler, off int16) {
		a.Emit(ebpf.LdMapValue(r1, 2, 0), ebpf.LdxDW(r2, r6, off), ebpf.Add64Reg(r1, r2), ebpf.LdxB(r1, r1, 0))
	}
	end := func(a *ebpf.Assembler) { a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit()) }
	frame := func(a *ebpf.Assembler) { a.Emit(ebpf.Mov64Reg(r6, r10), ebpf.Add64Imm(r6, -32)) }
	enter := func(a *ebpf.Assembler, name string) {
		a.Label(name)
		a.Emit(ebpf.Mov64Reg(r6, r2))
	}
	v := func(major, minor uint16) bpf.KernelVersion { return bpf.KernelVersion{Major: major, Minor: minor} }
	all := []bpf.KernelVersion{v(6, 12), v(6, 18), v(7, 3), v(7, 4)}
	for _, tc := range []struct {
		name    string
		kernels []bpf.KernelVersion
		prog    func(a *ebpf.Assembler)
	}{
		{"callback in a callback", all, func(a *ebpf.Assembler) {
			frame(a)
			a.Emit(ebpf.StDW(r6, 8, 0), ebpf.StDW(r6, 16, 0))
			call(a, 4, "outer")
			use(a, 16)
			end(a)
			enter(a, "outer")
			a.Emit(ebpf.LdxDW(r1, r6, 8), ebpf.StxDW(r6, r1, 16))
			call(a, 1, "inner")
			end(a)
			enter(a, "inner")
			a.Emit(ebpf.StDW(r6, 8, 1))
			end(a)
		}},
		// Linux 7.0 and later link the two values when they are loaded.
		{"link of one of two values", all[:2], func(a *ebpf.Assembler) {
			frame(a)
			a.Emit(ebpf.StDW(r6, 16, 7), ebpf.LdxDW(r1, r6, 16), ebpf.StxDW(r6, r1, 8))
			call(a, 7, "outer")
			a.Emit(ebpf.LdxDW(r1, r6, 8))
			a.Jump(ebpf.JeqImm(r1, 0, 0), "first")
			a.Emit(ebpf.StDW(r6, 16, 0))
			a.Label("first")
			a.Emit(ebpf.LdxDW(r1, r6, 16))
			a.Jump(ebpf.JeqImm(r1, 7, 0), "second")
			a.Emit(ebpf.StDW(r6, 16, 0))
			a.Label("second")
			use(a, 16)
			end(a)
			enter(a, "outer")
			call(a, 7, "inner")
			a.Emit(ebpf.LdxDW(r1, r6, 0), ebpf.StxDW(r6, r1, 16), ebpf.StDW(r6, 0, 0))
			end(a)
			enter(a, "inner")
			a.Emit(ebpf.StDW(r6, 8, 0), ebpf.StDW(r6, 0, 1))
			end(a)
		}},
		{"callback in a may_goto loop", all, func(a *ebpf.Assembler) {
			frame(a)
			a.Emit(ebpf.StDW(r6, 16, 0))
			a.Label("head")
			a.Jump(ebpf.MayGoto(0), "done")
			a.Emit(ebpf.LdxDW(r1, r6, 16), ebpf.StxDW(r6, r1, 8), ebpf.StDW(r6, 16, 1))
			call(a, 4, "cb")
			a.Jump(ebpf.JA(0), "head")
			a.Label("done")
			end(a)
			enter(a, "cb")
			use(a, 8)
			end(a)
		}},
	} {
		for _, k := range tc.kernels {
			t.Run(tc.name+" "+k.String(), func(t *testing.T) {
				p := callbackFuncs(&Program{Instructions: build(t, tc.prog), Type: progs.TypeSocketFilter, Maps: testMaps(), GPL: true})
				_, err := Verify(p, WithKernel(k))
				var e *Error
				if !errors.Is(err, ErrNotImplemented) && !errors.As(err, &e) || !strings.Contains(err.Error(), "unbounded") {
					t.Errorf("got %v, want the addition of an unbounded value refused or left open", err)
				}
			})
		}
	}
}

// TestMayGotoForgetsValues checks a may_goto loop that changes a value which
// is used as an offset after the loop. The kernel forgets the value when the
// path goes round the loop again, and refuses the addition.
func TestMayGotoForgetsValues(t *testing.T) {
	insns := build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -32, 0), ebpf.StDW(r10, -16, 1))
		a.Emit(ebpf.LdxDW(r1, r10, -32), ebpf.StxDW(r10, r1, -8))
		a.Label("head")
		a.Jump(ebpf.MayGoto(0), "done")
		a.Emit(ebpf.LdxDW(r1, r10, -16), ebpf.StxDW(r10, r1, -8), ebpf.StDW(r10, -16, 0))
		a.Jump(ebpf.JA(0), "head")
		a.Label("done")
		a.Emit(ebpf.LdMapValue(r1, 2, 0), ebpf.LdxDW(r2, r10, -8), ebpf.Add64Reg(r1, r2), ebpf.LdxB(r1, r1, 0),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	})
	for _, k := range []bpf.KernelVersion{{Major: 6, Minor: 12}, {Major: 6, Minor: 18}, {Major: 7, Minor: 3}} {
		p := &Program{Instructions: insns, Type: progs.TypeSocketFilter, Maps: testMaps(), GPL: true}
		_, err := Verify(p, WithKernel(k))
		if err == nil || !strings.Contains(err.Error(), "unbounded") {
			t.Errorf("Linux %v: got %v, want the addition of an unbounded value refused", k, err)
		}
	}
}
