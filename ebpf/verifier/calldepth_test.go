package verifier

import (
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// namesDeep returns a program that calls g, which uses 400 bytes of stack, and
// then f, which uses 256 and runs part.
func namesDeep(part func(a *ebpf.Assembler)) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Call("g")
		a.Call("f")
		exit0(a)
		a.Label("f")
		a.Emit(ebpf.StDW(r10, -256, 0))
		part(a)
		exit0(a)
		a.Label("g")
		a.Emit(ebpf.StDW(r10, -400, 0))
		exit0(a)
	}
}

// skipped makes part code that no path reaches.
func skipped(part func(a *ebpf.Assembler)) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r9, 0))
		a.Jump(ebpf.JeqImm(r9, 0, 0), "skip")
		part(a)
		a.Label("skip")
	}
}

func onKernel(major, minor uint16) []Option {
	return []Option{WithKernel(bpf.KernelVersion{Major: major, Minor: minor})}
}

func callG(a *ebpf.Assembler) { a.Call("g") }
func loadG(a *ebpf.Assembler) { a.LdFunc(r8, "g") }

// callDepthCases are programs whose verdicts TestOracleCallDepth of the harness
// has from the kernels.
var callDepthCases = []walkCase{
	{name: "chains that fit", prog: namesDeep(func(*ebpf.Assembler) {})},
	{name: "call", opts: onKernel(7, 3), prog: namesDeep(callG), want: "combined stack size of 3 calls", insn: 5, kind: KindLimit},
	{name: "call never reached", opts: onKernel(7, 3), prog: namesDeep(skipped(callG)), want: "combined stack size of 3 calls", insn: 7, kind: KindLimit},
	{name: "address", opts: onKernel(7, 3), prog: namesDeep(loadG), want: "combined stack size of 3 calls", insn: 5, kind: KindLimit},
	{name: "address never reached", opts: onKernel(7, 3), prog: namesDeep(skipped(loadG)), want: "combined stack size of 3 calls", insn: 7, kind: KindLimit},
	{name: "call of itself never reached", prog: func(a *ebpf.Assembler) {
		callG(a)
		exit0(a)
		a.Label("g")
		skipped(callG)(a)
		exit0(a)
	}, want: "frames is too deep", insn: 5, kind: KindLimit},
	{name: "empty function under a full stack", opts: onKernel(6, 6), prog: fullStack,
		want: "combined stack size of 2 calls is 544", insn: 1, kind: KindLimit},
	{name: "empty function under a full stack with a JIT", opts: onKernel(6, 12), prog: fullStack, want: "not implemented"},
	{name: "longer chain too large with a JIT, too", opts: onKernel(6, 12), prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StDW(r10, -512, 0))
		callG(a)
		exit0(a)
		a.Label("g")
		a.Call("f")
		exit0(a)
		a.Label("f")
		a.Emit(ebpf.StDW(r10, -16, 0))
		exit0(a)
	}, want: "combined stack size of 3 calls", insn: 4, kind: KindLimit},
	{name: "address of a function that never runs", opts: onKernel(7, 3), prog: func(a *ebpf.Assembler) {
		a.Call("f")
		exit0(a)
		a.Label("f")
		loadG(a)
		exit0(a)
		a.Label("g")
		exit0(a)
	}, want: "address of a function that never runs", insn: 3, kind: KindOther},
	{name: "address of a function that never runs on 7.4", opts: onKernel(7, 4), prog: func(a *ebpf.Assembler) {
		a.Call("f")
		exit0(a)
		a.Label("f")
		loadG(a)
		exit0(a)
		a.Label("g")
		exit0(a)
	}},
	{name: "address before the kernel had callbacks", opts: onKernel(5, 10), prog: func(a *ebpf.Assembler) {
		skipped(loadG)(a)
		exit0(a)
		a.Label("g")
		exit0(a)
	}, want: "the address of a function needs Linux 5.13", insn: 2, kind: KindUnsupported},
	{name: "address of the only other function", prog: func(a *ebpf.Assembler) {
		loadG(a)
		exit0(a)
		a.Label("g")
		exit0(a)
	}},
}

func fullStack(a *ebpf.Assembler) {
	a.Emit(ebpf.StDW(r10, -512, 0))
	callG(a)
	exit0(a)
	a.Label("g")
	exit0(a)
}

func TestCallDepth(t *testing.T) {
	for _, c := range callDepthCases {
		t.Run(c.name, func(t *testing.T) {
			checkWalk(t, c, callbackFuncs(&Program{Instructions: build(t, c.prog), Type: progs.TypeSchedCLS, Maps: testMaps(), GPL: true}))
		})
	}
}
