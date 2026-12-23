package verifier

import (
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// staleWrite bounds-checks four bytes of the packet into R7, runs mid with
// R1 still the context, and then writes through R7: after a call that may
// change packet data, R7 is stale.
func staleWrite(mid ...ebpf.Instruction) []ebpf.Instruction {
	n := 0
	for _, in := range mid {
		n += in.Slots()
	}
	out := []ebpf.Instruction{
		ebpf.LdxW(r7, r1, skbData), ebpf.LdxW(r3, r1, skbDataEnd), ebpf.Mov64Reg(r4, r7), ebpf.Add64Imm(r4, 4),
		ebpf.JgtReg(r4, r3, int16(n+1)),
	}
	out = append(out, mid...)
	return append(out, ebpf.StW(r7, 0, 42), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
}

// tailCall is a tail call into slot 0 of the program array.
func tailCall() []ebpf.Instruction {
	return []ebpf.Instruction{ebpf.LdMapFD(r2, 4), ebpf.Mov64Imm(r3, 0), ebpf.CallImm(helperTailCall)}
}

func TestPacketChangingCalls(t *testing.T) {
	v := func(major, minor uint16) Option { return WithKernel(bpf.KernelVersion{Major: major, Minor: minor}) }
	const stale = "R7 invalid mem access 'scalar'"
	ret0 := []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Exit()}
	pull := append([]ebpf.Instruction{ebpf.Mov64Imm(r2, 0), ebpf.CallImm(39)}, ret0...)
	// withCall puts a call of the subprogram body after staleWrite.
	withCall := func(body []ebpf.Instruction) ([]ebpf.Instruction, int) {
		insns := staleWrite(ebpf.CallRel(3))
		return append(insns, body...), len(insns)
	}
	global := func(body []ebpf.Instruction) *Program {
		insns, start := withCall(body)
		p := withFunc(insns, start, fCtx)
		p.Type = progs.TypeSchedCLS
		return p
	}
	static := func(body []ebpf.Instruction) *Program {
		insns, _ := withCall(body)
		return intFuncs(&Program{Instructions: insns, Type: progs.TypeSchedCLS, Maps: testMaps(), GPL: true})
	}
	main := &Program{Instructions: staleWrite(tailCall()...), Type: progs.TypeSchedCLS, Maps: testMaps(), GPL: true}
	for _, tc := range []struct {
		name string
		prog *Program
		opts []Option
		want string
	}{
		{name: "global function that pulls data", prog: global(pull), want: stale},
		// Linux 5.15 misses this; the walk does not.
		{name: "global function that pulls data on Linux 5.15", prog: global(pull), opts: []Option{v(5, 15)}, want: stale},
		{name: "global function that leaves the packet", prog: global(ret0)},
		{name: "global function calling a static one that pulls data", prog: nested(), want: stale},
		{name: "global function that tail calls", prog: global(append(tailCall(), ret0...)), want: stale},
		{name: "static function that pulls data", prog: static(pull), want: stale},
		{name: "static function that tail calls", prog: static(append(tailCall(), ret0...)), want: stale},
		{name: "static function that tail calls on Linux 6.1", prog: static(append(tailCall(), ret0...)),
			opts: []Option{v(6, 1)}, want: stale},
		// A tail call from the main program never returns.
		{name: "tail call", prog: main},
		{name: "tail call on Linux 6.1", prog: main, opts: []Option{v(6, 1)}},
		{name: "tail call on Linux 6.6", prog: main, opts: []Option{v(6, 6)}, want: stale},
		{name: "tail call on Linux 6.12", prog: main, opts: []Option{v(6, 12)}, want: stale},
		{name: "tail call on Linux 6.18", prog: main, opts: []Option{v(6, 18)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Verify(tc.prog, tc.opts...)
			switch {
			case tc.want == "":
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
			case err == nil || !strings.Contains(err.Error(), tc.want):
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// nested is staleWrite around a call of a global function that calls a
// static one, which pulls packet data.
func nested() *Program {
	insns := staleWrite(ebpf.CallRel(3))
	insns = append(insns,
		ebpf.CallRel(2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), // global, at 9
		ebpf.Mov64Imm(r2, 0), ebpf.CallImm(39), ebpf.Mov64Imm(r0, 0), ebpf.Exit()) // static, at 12
	p := withFunc(insns, 9, fCtx)
	p.Type = progs.TypeSchedCLS
	p.FuncInfo = append(p.FuncInfo, btf.FuncInfo{InsnOff: 12, TypeID: fStaticV})
	return p
}
