package ebpf_test

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// probeLoadProg loads size bytes (sign-extended when signed) at addr+off
// through a register that holds addr, the way a program dereferences a BTF
// pointer, and returns the value.
func probeLoadProg(addr uint64, off int16, size int, signed bool) []ebpf.Instruction {
	var ld ebpf.Instruction
	switch {
	case size == 8:
		ld = ebpf.LdxDW(ebpf.R0, ebpf.R2, off)
	case size == 4 && signed:
		ld = ebpf.LdxsW(ebpf.R0, ebpf.R2, off)
	case size == 4:
		ld = ebpf.LdxW(ebpf.R0, ebpf.R2, off)
	case size == 2 && signed:
		ld = ebpf.LdxsH(ebpf.R0, ebpf.R2, off)
	case size == 2:
		ld = ebpf.LdxH(ebpf.R0, ebpf.R2, off)
	case signed:
		ld = ebpf.LdxsB(ebpf.R0, ebpf.R2, off)
	default:
		ld = ebpf.LdxB(ebpf.R0, ebpf.R2, off)
	}
	// The last stack word holds ones, so that a load that reads the part of
	// the stack it covers yields non-zero.
	return []ebpf.Instruction{ebpf.StDW(ebpf.R10, -8, -1), ebpf.LdImm64(ebpf.R2, addr), ld, ebpf.Exit()}
}

// TestProbeLoadThroughBTFPointer checks that a load that misses every mapped
// region reads 0 in the program types whose BTF pointer loads the kernel
// rewrites into probe loads, with and without kernel memory, and still
// faults in the other types.
func TestProbeLoadThroughBTFPointer(t *testing.T) {
	const stackTop = 4<<32 | 2048 // frame pointer of frame 0
	loads := []struct {
		name   string
		addr   uint64
		off    int16
		size   int
		signed bool
	}{
		{"NULL", 0, 0, 8, false},
		{"near NULL", 0, 0x40, 4, false},
		{"near NULL, sign extended", 0, 8, 1, true},
		{"unmapped region", 1 << 40, 16, 8, false},
		{"kernel address", 0xffff_8880_1234_0000, 0x2000, 2, false},
		{"kernel address, sign extended", 0xffff_8880_1234_0000, 0, 4, true},
		{"past the end of the stack", stackTop, 0, 8, false},
		{"starts in the stack, runs past its end", stackTop - 4, 0, 8, false},
	}
	probing := []struct {
		name string
		typ  progs.Type
	}{
		{"fentry, fexit, fmod_ret, iter and tp_btf", progs.TypeTracing},
		{"lsm", progs.TypeLSM},
		{"struct_ops", progs.TypeStructOps},
	}
	faulting := []struct {
		name string
		typ  progs.Type
	}{
		{"kprobe", progs.TypeKprobe},
		{"raw_tracepoint", progs.TypeRawTracepoint},
		{"xdp", progs.TypeXDP},
		{"no type", 0},
	}
	kernelMem := ctx.NewKernel(nil).Memory()
	for _, ld := range loads {
		insns := probeLoadProg(ld.addr, ld.off, ld.size, ld.signed)
		for _, withKernel := range []bool{false, true} {
			env := &ctx.Env{}
			if withKernel {
				env.Kernel = kernelMem
			}
			for _, pt := range probing {
				t.Run(ld.name+"/"+pt.name, func(t *testing.T) {
					vm, err := ebpf.New(insns, ebpf.WithProgramType(pt.typ))
					if err != nil {
						t.Fatal(err)
					}
					got, err := vm.RunContext(ctx.NewTracing([]uint64{1}, 0, false), env)
					if err != nil {
						t.Fatalf("kernel memory %v: %v", withKernel, err)
					}
					if got != 0 {
						t.Errorf("kernel memory %v: got %#x, want 0", withKernel, got)
					}
				})
			}
		}
		for _, pt := range faulting {
			t.Run(ld.name+"/"+pt.name+" faults", func(t *testing.T) {
				var opts []ebpf.Option
				if pt.name != "no type" {
					opts = append(opts, ebpf.WithProgramType(pt.typ))
				}
				vm, err := ebpf.New(insns, opts...)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := vm.RunContext(ctx.NewTracing([]uint64{1}, 0, false), nil); !errors.Is(err, bpf.ErrOutOfBounds) {
					t.Errorf("got %v, want ErrOutOfBounds", err)
				}
			})
		}
	}
}

// TestProbeLoadStoreStillFaults checks that the probe semantics are for
// loads only: a store through a pointer that no region maps faults in a
// tracing program.
func TestProbeLoadStoreStillFaults(t *testing.T) {
	insns := []ebpf.Instruction{
		ebpf.LdImm64(ebpf.R2, 0),
		ebpf.StDW(ebpf.R2, 0, 1),
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.Exit(),
	}
	vm, err := ebpf.New(insns, ebpf.WithProgramType(progs.TypeTracing))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vm.RunContext(ctx.NewTracing(nil, 0, false), nil); !errors.Is(err, bpf.ErrOutOfBounds) {
		t.Errorf("got %v, want ErrOutOfBounds", err)
	}
}

// TestProbeLoadMappedMemoryUnchanged checks that a load inside a mapped
// region still reads it in a probing program type.
func TestProbeLoadMappedMemoryUnchanged(t *testing.T) {
	insns := []ebpf.Instruction{
		ebpf.StDW(ebpf.R10, -8, 0x1234),
		ebpf.LdxDW(ebpf.R0, ebpf.R10, -8),
		ebpf.Exit(),
	}
	vm, err := ebpf.New(insns, ebpf.WithProgramType(progs.TypeLSM))
	if err != nil {
		t.Fatal(err)
	}
	got, err := vm.RunContext(ctx.NewTracing(nil, 0, false), nil)
	if err != nil || got != 0x1234 {
		t.Errorf("got %#x, %v; want 0x1234", got, err)
	}
}
