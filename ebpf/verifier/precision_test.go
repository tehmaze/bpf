package verifier

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

var (
	k618 = WithKernel(bpf.KernelVersion{Major: 6, Minor: 18})
	k70  = WithKernel(bpf.KernelVersion{Major: 7, Minor: 0})
)

// precisionCase is a program that only a verifier with the tracking under
// test accepts: the dead branch of the program dereferences a scalar.
type precisionCase struct {
	name string
	prog func(a *ebpf.Assembler)
	opts []Option

	// reject is empty when the program must be accepted, else the message
	// of the rejection.
	reject string
}

func runPrecision(t *testing.T, cases []precisionCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := &Program{Instructions: build(t, c.prog), Type: progs.TypeSocketFilter, Maps: testMaps(), GPL: true}
			_, err := Verify(p, c.opts...)
			switch {
			case c.reject == "" && err != nil:
				t.Fatalf("rejected: %v", err)
			case c.reject != "" && err == nil:
				t.Fatalf("accepted, want %q", c.reject)
			case c.reject != "" && !strings.Contains(err.Error(), c.reject):
				t.Fatalf("rejected with %q, want %q", err, c.reject)
			}
		})
	}
}

// deadBranch emits the exits of a program: "ok" returns, "bad" must never
// be reached, as it dereferences a scalar.
func deadBranch(a *ebpf.Assembler) {
	a.Label("ok")
	a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	a.Label("bad")
	a.Emit(ebpf.LdxDW(r0, r1, 0), ebpf.Exit())
}

// unknownR1 leaves an unknown scalar in R1.
func unknownR1(a *ebpf.Assembler) {
	a.Emit(ebpf.CallImm(hKtime), ebpf.Mov64Reg(r1, r0))
}

func TestDivModBounds(t *testing.T) {
	const deref = "invalid mem access 'scalar'"
	runPrecision(t, []precisionCase{
		{name: "udiv bounds on 7.0", prog: func(a *ebpf.Assembler) {
			unknownR1(a)
			a.Emit(ebpf.And64Imm(r1, 8), ebpf.Or64Imm(r1, 1), ebpf.Div64Imm(r1, 3))
			a.Jump(ebpf.JgtImm(r1, 3, 0), "bad")
			deadBranch(a)
		}, opts: []Option{k70}},
		{name: "udiv result is unknown before 7.0", prog: func(a *ebpf.Assembler) {
			unknownR1(a)
			a.Emit(ebpf.And64Imm(r1, 8), ebpf.Or64Imm(r1, 1), ebpf.Div64Imm(r1, 3))
			a.Jump(ebpf.JgtImm(r1, 3, 0), "bad")
			deadBranch(a)
		}, opts: []Option{k618}, reject: deref},
		{name: "sdiv by a constant on 7.0", prog: func(a *ebpf.Assembler) {
			unknownR1(a)
			a.Jump(ebpf.JsltImm(r1, -8, 0), "ok")
			a.Jump(ebpf.JsgtImm(r1, 10, 0), "ok")
			a.Emit(ebpf.SDiv64Imm(r1, 3))
			a.Jump(ebpf.JsltImm(r1, -2, 0), "bad")
			a.Jump(ebpf.JsgtImm(r1, 3, 0), "bad")
			deadBranch(a)
		}, opts: []Option{k70}},
		{name: "sdiv result is unknown before 7.0", prog: func(a *ebpf.Assembler) {
			unknownR1(a)
			a.Jump(ebpf.JsltImm(r1, -8, 0), "ok")
			a.Jump(ebpf.JsgtImm(r1, 10, 0), "ok")
			a.Emit(ebpf.SDiv64Imm(r1, 3))
			a.Jump(ebpf.JsltImm(r1, -2, 0), "bad")
			a.Jump(ebpf.JsgtImm(r1, 3, 0), "bad")
			deadBranch(a)
		}, opts: []Option{k618}, reject: deref},
		{name: "smod by a constant on 7.0", prog: func(a *ebpf.Assembler) {
			unknownR1(a)
			a.Jump(ebpf.JsltImm(r1, -8, 0), "ok")
			a.Jump(ebpf.JsgtImm(r1, 10, 0), "ok")
			a.Emit(ebpf.SMod64Imm(r1, -3))
			a.Jump(ebpf.JsltImm(r1, -2, 0), "bad")
			a.Jump(ebpf.JsgtImm(r1, 2, 0), "bad")
			deadBranch(a)
		}, opts: []Option{k70}},
		{name: "smod32 by a constant on 7.0", prog: func(a *ebpf.Assembler) {
			unknownR1(a)
			a.Jump(ebpf.Jslt32Imm(r1, -8, 0), "ok")
			a.Jump(ebpf.Jsgt32Imm(r1, 10, 0), "ok")
			a.Emit(ebpf.SMod32Imm(r1, 3))
			a.Jump(ebpf.Jsgt32Imm(r1, 2, 0), "bad")
			a.Jump(ebpf.Jslt32Imm(r1, -2, 0), "bad")
			deadBranch(a)
		}, opts: []Option{k70}},
	})
}

// TestWalkGivesUpOnExponentialCalls checks that a program whose calls fan
// out into more paths than the complexity limit allows is cut off by that
// limit, after a bounded amount of state comparison, instead of being walked
// for minutes.
func TestWalkGivesUpOnExponentialCalls(t *testing.T) {
	const fan, depth = 12, 7
	insns := build(t, func(a *ebpf.Assembler) {
		for level := range depth {
			if level > 0 {
				a.Label(subName(level))
			}
			for i := 1; i <= fan; i++ {
				a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, int32(-8*i)))
				a.Call(subName(level + 1))
			}
			a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		}
		a.Label(subName(depth))
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	})
	p := &Program{Instructions: insns, Type: progs.TypeSocketFilter, GPL: true}
	const limit = 200_000
	var s walkStats
	_, err := Verify(p, WithComplexityLimit(limit), withStats(&s))
	var e *Error
	if !errors.As(err, &e) || e.Kind != KindComplexity {
		t.Fatalf("got %v, want a complexity rejection", err)
	}
	if s.processed != limit+1 {
		t.Errorf("processed %d instructions, want %d", s.processed, limit+1)
	}
	if s.compares > limit {
		t.Errorf("compared states %d times, want at most %d", s.compares, limit)
	}
}

func subName(level int) string { return fmt.Sprintf("sub%d", level) }

// TestNegBounds checks that negation keeps the bounds of a constant from
// Linux 6.18 only.
func TestNegBounds(t *testing.T) {
	neg := func(a *ebpf.Assembler) { a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Neg64(r0), ebpf.Exit()) }
	runWalkCases(t, []walkCase{
		{name: "known from 6.18", prog: neg, typ: progs.TypeCgroupSKB,
			opts: []Option{WithKernel(bpf.KernelVersion{Major: 6, Minor: 18})}},
		{name: "unknown on 6.12", prog: neg, typ: progs.TypeCgroupSKB,
			opts: []Option{WithKernel(bpf.KernelVersion{Major: 6, Minor: 12})},
			want: "R0 has unknown scalar value should have been in [0, 1]", insn: 2, kind: KindReturn},
	})
}
