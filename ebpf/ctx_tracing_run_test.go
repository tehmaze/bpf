package ebpf_test

import (
	"errors"
	"os"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

func TestRunContextKprobeReadsArguments(t *testing.T) {
	// r0 = PT_REGS_PARM1 + PT_REGS_PARM2 + low 32 bits of PT_REGS_PARM3.
	prog := []ebpf.Instruction{
		ebpf.LdxDW(ebpf.R2, ebpf.R1, 112), // di
		ebpf.LdxDW(ebpf.R3, ebpf.R1, 104), // si
		ebpf.LdxW(ebpf.R4, ebpf.R1, 96),   // dx, low half
		ebpf.Mov64Reg(ebpf.R0, ebpf.R2),
		ebpf.Add64Reg(ebpf.R0, ebpf.R3),
		ebpf.Add64Reg(ebpf.R0, ebpf.R4),
		ebpf.Exit(),
	}
	regs := ctx.NewRegs(ctx.ArchX86_64)
	regs.SetArg(1, 1000)
	regs.SetArg(2, 200)
	regs.SetArg(3, 0xffff_ffff_0000_0003)
	got, err := newCtxVM(t, prog).RunContext(regs, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != 1203 {
		t.Errorf("RunContext = %d, want 1203", got)
	}
}

func TestRunContextKprobeStoreFollowsKernel(t *testing.T) {
	// Store 7 to di, then read it back.
	prog := []ebpf.Instruction{
		ebpf.Mov64Imm(ebpf.R2, 7),
		ebpf.StxDW(ebpf.R1, ebpf.R2, 112),
		ebpf.LdxDW(ebpf.R0, ebpf.R1, 112),
		ebpf.Exit(),
	}
	vm := newCtxVM(t, prog)
	r := ctx.NewRegs(ctx.ArchX86_64)
	if _, err := vm.RunContext(r, nil); !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Errorf("store with no kernel set: %v, want ErrOutOfBounds", err)
	}
	r = ctx.NewRegs(ctx.ArchX86_64)
	r.Kernel = bpf.KernelVersion{Major: 6, Minor: 19}
	got, err := vm.RunContext(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != 7 {
		t.Errorf("RunContext = %d, want 7", got)
	}
}

func TestRunContextTracepointReadsRecordedFormat(t *testing.T) {
	b, err := os.ReadFile("ctx/testdata/tracefs/6.1/syscalls/sys_enter_openat/format")
	if err != nil {
		t.Fatal(err)
	}
	f, err := ctx.ParseFormat(b)
	if err != nil {
		t.Fatal(err)
	}
	// r0 = flags (offset 32) | dfd (offset 16) << 32, then the syscall number.
	prog := []ebpf.Instruction{
		ebpf.LdxDW(ebpf.R2, ebpf.R1, 16),
		ebpf.LdxDW(ebpf.R0, ebpf.R1, 32),
		ebpf.Lsh64Imm(ebpf.R2, 32),
		ebpf.Or64Reg(ebpf.R0, ebpf.R2),
		ebpf.LdxW(ebpf.R3, ebpf.R1, 8),
		ebpf.Lsh64Imm(ebpf.R3, 48),
		ebpf.Or64Reg(ebpf.R0, ebpf.R3),
		ebpf.Exit(),
	}
	tp := ctx.NewTracepoint(f)
	for name, v := range map[string]uint64{"__syscall_nr": 257, "dfd": 0x12, "flags": 0x241} {
		if err := tp.Set(name, v); err != nil {
			t.Fatal(err)
		}
	}
	got, err := newCtxVM(t, prog).RunContext(tp, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := uint64(257)<<48 | 0x12<<32 | 0x241; got != want {
		t.Errorf("RunContext = %#x, want %#x", got, want)
	}
}

func TestRunContextTracingRejectsContextAccess(t *testing.T) {
	b, err := os.ReadFile("ctx/testdata/tracefs/6.1/syscalls/sys_enter_openat/format")
	if err != nil {
		t.Fatal(err)
	}
	f, err := ctx.ParseFormat(b)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		ctx  func() ctx.Context
		prog []ebpf.Instruction
	}{
		{"kprobe unaligned load", func() ctx.Context { return ctx.NewRegs(ctx.ArchX86_64) }, []ebpf.Instruction{ebpf.LdxDW(ebpf.R0, ebpf.R1, 4), ebpf.Exit()}},
		{"kprobe load past pt_regs", func() ctx.Context { return ctx.NewRegs(ctx.ArchX86_64) }, []ebpf.Instruction{ebpf.LdxDW(ebpf.R0, ebpf.R1, 168), ebpf.Exit()}},
		{"tracepoint common header", func() ctx.Context { return ctx.NewTracepoint(f) }, []ebpf.Instruction{ebpf.LdxW(ebpf.R0, ebpf.R1, 4), ebpf.Exit()}},
		{"tracepoint store", func() ctx.Context { return ctx.NewTracepoint(f) }, []ebpf.Instruction{ebpf.StxDW(ebpf.R1, ebpf.R1, 16), ebpf.Exit()}},
		{"tracepoint past the limit", func() ctx.Context { return ctx.NewTracepoint(f) }, []ebpf.Instruction{ebpf.LdxDW(ebpf.R0, ebpf.R1, 8192), ebpf.Exit()}},
		{"raw tracepoint 13th argument", func() ctx.Context { return ctx.NewRawTracepoint(1) }, []ebpf.Instruction{ebpf.LdxDW(ebpf.R0, ebpf.R1, 96), ebpf.Exit()}},
		{"perf_event narrow load of a register", func() ctx.Context { return ctx.NewPerfEvent(ctx.ArchX86_64) }, []ebpf.Instruction{ebpf.LdxW(ebpf.R0, ebpf.R1, 112), ebpf.Exit()}},
		{"perf_event store to sample_period", func() ctx.Context { return ctx.NewPerfEvent(ctx.ArchX86_64) }, []ebpf.Instruction{ebpf.StxDW(ebpf.R1, ebpf.R1, 168), ebpf.Exit()}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := newCtxVM(t, tt.prog).RunContext(tt.ctx(), nil); !errors.Is(err, bpf.ErrOutOfBounds) {
				t.Fatalf("RunContext error = %v, want one wrapping bpf.ErrOutOfBounds", err)
			}
		})
	}
}

func TestRunContextRawTracepointAndPerfEvent(t *testing.T) {
	// The first and the third argument of a raw tracepoint.
	raw := []ebpf.Instruction{
		ebpf.LdxDW(ebpf.R0, ebpf.R1, 0),
		ebpf.LdxDW(ebpf.R2, ebpf.R1, 16),
		ebpf.Add64Reg(ebpf.R0, ebpf.R2),
		ebpf.Exit(),
	}
	got, err := newCtxVM(t, raw).RunContext(ctx.NewRawTracepoint(40, 0, 2), nil)
	if err != nil || got != 42 {
		t.Errorf("raw tracepoint: RunContext = %d, %v; want 42", got, err)
	}

	// sample_period read whole, addr read as two halves (bpf_perf_event_data).
	perf := []ebpf.Instruction{
		ebpf.LdxDW(ebpf.R0, ebpf.R1, 168),
		ebpf.LdxW(ebpf.R2, ebpf.R1, 176),
		ebpf.LdxW(ebpf.R3, ebpf.R1, 180),
		ebpf.Add64Reg(ebpf.R0, ebpf.R2),
		ebpf.Add64Reg(ebpf.R0, ebpf.R3),
		ebpf.Exit(),
	}
	p := ctx.NewPerfEvent(ctx.ArchX86_64)
	p.SetSamplePeriod(1000)
	p.SetAddr(5<<32 | 20)
	got, err = newCtxVM(t, perf).RunContext(p, nil)
	if err != nil || got != 1025 {
		t.Errorf("perf_event: RunContext = %d, %v; want 1025", got, err)
	}
}
