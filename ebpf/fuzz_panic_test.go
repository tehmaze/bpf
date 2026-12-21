package ebpf

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// insnsFromBytes builds instructions straight from fuzz bytes, 16 bytes per
// instruction, bypassing Decode so that encodings Decode would reject (an
// LD_IMM64 whose Imm64 disagrees with Imm, register numbers up to 255) reach
// the verifier.
func insnsFromBytes(b []byte) []Instruction {
	var out []Instruction
	for len(b) >= 16 && len(out) < 4096 {
		var imm64 uint64
		for i := 0; i < 8; i++ {
			imm64 |= uint64(b[8+i]) << (8 * i)
		}
		out = append(out, Instruction{
			Op:    Opcode(b[0]),
			Dst:   Register(b[1]),
			Src:   Register(b[2]),
			Off:   int16(uint16(b[3]) | uint16(b[4])<<8),
			Imm:   int32(uint32(b[5]) | uint32(b[6])<<8 | uint32(b[7])<<16 | uint32(b[0])<<24),
			Imm64: imm64,
		})
		b = b[16:]
	}
	return out
}

func insnBytes(ins ...Instruction) []byte {
	var out []byte
	for _, i := range ins {
		b := make([]byte, 16)
		b[0], b[1], b[2] = byte(i.Op), byte(i.Dst), byte(i.Src)
		b[3], b[4] = byte(uint16(i.Off)), byte(uint16(i.Off)>>8)
		b[5], b[6], b[7] = byte(i.Imm), byte(i.Imm>>8), byte(i.Imm>>16)
		for k := 0; k < 8; k++ {
			b[8+k] = byte(i.Imm64 >> (8 * k))
		}
		out = append(out, b...)
	}
	return out
}

// FuzzVerify runs Verify alone on arbitrary instruction slices, with and
// without maps. It must not panic, must be deterministic, must agree with New
// on acceptance, and must fail with a typed error wrapping a sentinel. It
// also checks that [WithKernel] only ever rejects more on older kernels.
func FuzzVerify(f *testing.F) {
	f.Add(insnBytes(movK(R0, 0), exit()), false, uint16(0))
	f.Add(insnBytes(ld64(R1, 1<<40), exit()), true, uint16(0))
	f.Add(insnBytes(ldMapValue(R1, 0, 8), exit()), true, uint16(0))
	f.Add(insnBytes(ldMap(R1, 7), exit()), true, uint16(0))
	f.Add(insnBytes(call(-1), exit()), false, uint16(0))
	f.Add(insnBytes(gotol(-1<<31)), false, uint16(0))
	f.Add(insnBytes(ja(-1)), false, uint16(0))
	f.Add(insnBytes(callH(999), exit()), true, uint16(0))
	f.Add(insnBytes(Instruction{Op: OpLdImm64, Dst: 200, Src: 9, Off: 5}, exit()), true, uint16(0))
	f.Add(insnBytes(ldMapValue(R1, 0, 0), exit()), true, uint16(3))
	f.Add(insnBytes(atomicOp(SizeDW, AtomicXchg, R10, R1, -8), exit()), false, uint16(20))
	f.Add(insnBytes(callH(HelperKtimeGetNS), exit()), false, uint16(255))
	f.Add(insnBytes(MayGoto(1), movK(R0, 1), exit()), false, uint16(0))
	f.Add(insnBytes(AtomicLoadAcq8(R1, R10, -1), AtomicStoreRel64(R10, R1, -8), exit()), false, uint16(30))
	f.Add(insnBytes(AddrSpaceCast(R1, R2, 0, 1), exit()), false, uint16(40))
	f.Add(insnBytes(LdFunc(R2, 3), movK(R0, 0), exit(), movK(R0, 1), exit()), false, uint16(50))
	f.Add(insnBytes(callH(HelperLoop), exit()), false, uint16(0))
	// A jump table at slot 4 and 6 of a gotox program, with the maps of the run.
	f.Add(insnBytes(ldMapValue(R0, 3, 0), LdxDW(R0, R0, 0), Gotox(R0), movK(R0, 0), exit(), movK(R0, 1), exit()), true, uint16(0))
	f.Fuzz(func(t *testing.T, data []byte, withMaps bool, kv uint16) {
		insns := insnsFromBytes(data)
		var opts []Option
		if withMaps {
			opts = append(opts, WithMaps(maps.NewArray(16, 2), maps.NewHash(4, 8, 4), maps.NewProgArray(2), maps.NewInsnArray(4, 6)))
		}
		err := Validate(insns, opts...)
		fuzzKernelMonotonic(t, insns, opts, kv)
		if err2 := Validate(insns, opts...); (err == nil) != (err2 == nil) {
			t.Fatalf("non-deterministic: %v vs %v", err, err2)
		}
		if err != nil {
			if !errors.Is(err, bpf.ErrInvalidInstruction) && !errors.Is(err, bpf.ErrInvalidProgram) && !errors.Is(err, bpf.ErrUnknownHelper) {
				t.Fatalf("Verify error %v wraps no sentinel", err)
			}
			var ie *bpf.InstructionError
			if errors.As(err, &ie) && ie.PC < 0 {
				t.Fatalf("negative PC in %v", err)
			}
			if _, nerr := New(insns, opts...); nerr == nil {
				t.Fatalf("New accepted a program Verify rejects: %v", err)
			}
			return
		}
		vm, err := New(insns, opts...)
		if err != nil {
			t.Fatalf("New rejected a program Verify accepts: %v", err)
		}
		// A verified program must at least run without panicking.
		_, _ = vm.Run([]byte{1, 2, 3, 4, 5, 6, 7, 8}) // fuzzing only looks for panics
	})
}

type countWriter struct{ n int }

func (w *countWriter) Write(p []byte) (int, error) { w.n += len(p); return len(p), nil }

// FuzzTracePrintk runs bpf_trace_printk with fuzzed format strings and
// arguments, through a tiny program. The format is the run's memory, so %s
// arguments can point into it.
func FuzzTracePrintk(f *testing.F) {
	f.Add([]byte("x=%d y=%u z=%s\x00"), uint64(1), uint64(2), uint64(1<<32))
	f.Add([]byte("%-5d|%05d|%llx|%lu|%zd|%p|%c|%%\x00"), uint64(1<<63), uint64(5), uint64(0))
	f.Add([]byte("%99999999999d\x00"), uint64(1), uint64(2), uint64(3))
	f.Add([]byte("%\x00"), uint64(0), uint64(0), uint64(0))
	f.Add([]byte("%lllllllld %zzzzzx\x00"), uint64(0), uint64(0), uint64(0))
	f.Add([]byte("%s%s%s%s\x00"), uint64(1<<32|2), uint64(1<<32), uint64(5<<32))
	f.Add([]byte("no terminator"), uint64(0), uint64(0), uint64(0))
	f.Fuzz(func(t *testing.T, mem []byte, a, b, c uint64) {
		// Args with the top bit set become pointers into the context.
		fix := func(v uint64) uint64 {
			if v>>63 != 0 && len(mem) > 0 {
				return 1<<32 | (v&0x7fffffff)%uint64(len(mem))
			}
			return v
		}
		var w countWriter
		insns := prog(
			ld64(R3, fix(a)), ld64(R4, fix(b)), ld64(R5, fix(c)),
			// r1 = ctx pointer and r2 = len(mem) were set by Run.
			callH(HelperTracePrintk), exit())
		vm, err := New(insns, WithHelpers(DefaultHelpers(WithTraceWriter(&w))))
		if err != nil {
			t.Fatal(err)
		}
		ret, err := vm.Run(mem)
		if err != nil {
			if !errors.Is(err, bpf.ErrOutOfBounds) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		if int64(ret) >= 0 && int(ret) != w.n {
			t.Fatalf("returned %d bytes but wrote %d", ret, w.n)
		}
		if int64(ret) < 0 && w.n != 0 {
			t.Fatalf("returned errno %d but wrote %d bytes", int64(ret), w.n)
		}
	})
}
