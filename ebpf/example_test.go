package ebpf_test

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// Complete opcodes for the instructions used below. The package exports the
// opcode parts (class, operation, source, mode, size); a complete opcode is
// their bitwise OR.
const (
	movK    = ebpf.Opcode(ebpf.ClassALU64) | ebpf.Opcode(ebpf.ALUMov) | ebpf.Opcode(ebpf.SourceK)
	movX    = ebpf.Opcode(ebpf.ClassALU64) | ebpf.Opcode(ebpf.ALUMov) | ebpf.Opcode(ebpf.SourceX)
	addK    = ebpf.Opcode(ebpf.ClassALU64) | ebpf.Opcode(ebpf.ALUAdd) | ebpf.Opcode(ebpf.SourceK)
	addX    = ebpf.Opcode(ebpf.ClassALU64) | ebpf.Opcode(ebpf.ALUAdd) | ebpf.Opcode(ebpf.SourceX)
	jgeX    = ebpf.Opcode(ebpf.ClassJMP) | ebpf.Opcode(ebpf.JumpGE) | ebpf.Opcode(ebpf.SourceX)
	jeqK    = ebpf.Opcode(ebpf.ClassJMP) | ebpf.Opcode(ebpf.JumpEQ) | ebpf.Opcode(ebpf.SourceK)
	ldxB    = ebpf.Opcode(ebpf.ClassLDX) | ebpf.Opcode(ebpf.ModeMEM) | ebpf.Opcode(ebpf.SizeB)
	stW     = ebpf.Opcode(ebpf.ClassST) | ebpf.Opcode(ebpf.ModeMEM) | ebpf.Opcode(ebpf.SizeW)
	atomicD = ebpf.Opcode(ebpf.ClassSTX) | ebpf.Opcode(ebpf.ModeATOMIC) | ebpf.Opcode(ebpf.SizeDW)
)

// Decode raw little-endian bytecode and print it in llvm-objdump syntax.
func Example() {
	code, _ := hex.DecodeString("7110000000000000" + // r0 = *(u8 *)(r1 + 0)
		"070000002a000000" + // r0 += 42
		"9500000000000000") // exit
	prog, err := ebpf.Decode(code, binary.LittleEndian)
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, ins := range prog {
		fmt.Println(ins)
	}
	// Output:
	// w0 = *(u8 *)(r1 + 0x0)
	// r0 += 0x2a
	// exit
}

// Run follows the uBPF convention: r1 points to mem and r2 holds its length.
// This program sums the bytes of mem.
func ExampleNew() {
	vm, err := ebpf.New([]ebpf.Instruction{
		{Op: movK, Dst: ebpf.R0, Imm: 0},               // 0: sum = 0
		{Op: movX, Dst: ebpf.R3, Src: ebpf.R1},         // 1: end = ptr
		{Op: addX, Dst: ebpf.R3, Src: ebpf.R2},         // 2: end += len
		{Op: jgeX, Dst: ebpf.R1, Src: ebpf.R3, Off: 4}, // 3: if ptr >= end goto exit
		{Op: ldxB, Dst: ebpf.R4, Src: ebpf.R1},         // 4: r4 = *(u8 *)ptr
		{Op: addX, Dst: ebpf.R0, Src: ebpf.R4},         // 5: sum += r4
		{Op: addK, Dst: ebpf.R1, Imm: 1},               // 6: ptr++
		{Op: ebpf.OpJA, Off: -5},                       // 7: goto 3
		{Op: ebpf.OpExit},                              // 8: return sum
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	sum, err := vm.Run([]byte{1, 2, 3, 4})
	fmt.Println(sum, err)
	// Output: 10 <nil>
}

// A program reaches a map through a handle loaded with LD_IMM64 and the map
// helpers. The pointer that bpf_map_lookup_elem returns aliases the map, so
// the atomic add updates it in place.
func ExampleWithMaps() {
	counter := maps.NewArray(8, 1) // one u64 value

	vm, err := ebpf.New([]ebpf.Instruction{
		{Op: ebpf.OpLdImm64, Dst: ebpf.R1, Src: ebpf.PseudoMapFD, Imm: 0}, // r1 = map 0 (slots 0-1)
		{Op: stW, Dst: ebpf.R10, Off: -4, Imm: 0},                         // key = 0 on the stack
		{Op: movX, Dst: ebpf.R2, Src: ebpf.R10},
		{Op: addK, Dst: ebpf.R2, Imm: -4},                       // r2 = &key
		{Op: ebpf.OpCall, Imm: int32(ebpf.HelperMapLookupElem)}, // r0 = value or NULL
		{Op: jeqK, Dst: ebpf.R0, Imm: 0, Off: 3},                // NULL: goto exit
		{Op: movK, Dst: ebpf.R1, Imm: 1},
		{Op: atomicD, Dst: ebpf.R0, Src: ebpf.R1, Imm: int32(ebpf.AtomicAdd)}, // *value += 1
		{Op: movK, Dst: ebpf.R0, Imm: 0},
		{Op: ebpf.OpExit},
	}, ebpf.WithMaps(counter))
	if err != nil {
		fmt.Println(err)
		return
	}
	for range 3 {
		if _, err := vm.Run(nil); err != nil {
			fmt.Println(err)
			return
		}
	}
	fmt.Println(binary.LittleEndian.Uint64(counter.Get(0)))
	// Output: 3
}

// Helpers are plain Go functions registered by ID. This one counts the
// zero bytes in the memory that r1 and r2 describe.
func ExampleWithHelpers() {
	const helperCountZeros = 100 // any ID not used by the defaults

	helpers := ebpf.DefaultHelpers()
	helpers.Register(helperCountZeros, func(c *ebpf.Call) (uint64, error) {
		mem, err := c.Bytes(c.R1, c.R2) // bounds-checked view of guest memory
		if err != nil {
			return 0, err // terminates the run
		}
		var n uint64
		for _, b := range mem {
			if b == 0 {
				n++
			}
		}
		return n, nil
	})

	vm, err := ebpf.New([]ebpf.Instruction{
		{Op: ebpf.OpCall, Imm: helperCountZeros}, // r1 and r2 still hold ptr and len
		{Op: ebpf.OpExit},
	}, ebpf.WithHelpers(helpers))
	if err != nil {
		fmt.Println(err)
		return
	}
	n, err := vm.Run([]byte{0, 7, 0, 0, 9})
	fmt.Println(n, err)
	// Output: 3 <nil>
}

// bpf_tail_call(ctx, prog_array, index) replaces the running program. If the
// slot is empty the call fails with -ENOENT and execution continues.
func ExampleProgArray() {
	jmp := maps.NewProgArray(1)

	target, err := ebpf.New([]ebpf.Instruction{
		{Op: movK, Dst: ebpf.R0, Imm: 42},
		{Op: ebpf.OpExit},
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	entry, err := ebpf.New([]ebpf.Instruction{
		{Op: ebpf.OpLdImm64, Dst: ebpf.R2, Src: ebpf.PseudoMapFD, Imm: 0}, // slots 0-1
		{Op: movK, Dst: ebpf.R3, Imm: 0},                                  // index 0
		{Op: ebpf.OpCall, Imm: int32(ebpf.HelperTailCall)},
		{Op: movK, Dst: ebpf.R0, Imm: 1}, // reached only if the tail call fails
		{Op: ebpf.OpExit},
	}, ebpf.WithMaps(jmp))
	if err != nil {
		fmt.Println(err)
		return
	}

	r, _ := entry.Run(nil)
	fmt.Println("empty slot:", r)

	if err := jmp.Set(0, target); err != nil {
		fmt.Println(err)
		return
	}
	r, _ = entry.Run(nil)
	fmt.Println("with target:", r)
	// Output:
	// empty slot: 1
	// with target: 42
}

// Verify checks structure only; every error wraps a sentinel from package bpf.
func ExampleVerify() {
	err := ebpf.Verify([]ebpf.Instruction{
		{Op: ebpf.OpCall, Imm: 4242}, // no such helper
		{Op: ebpf.OpExit},
	})
	fmt.Println(err)
	fmt.Println(errors.Is(err, bpf.ErrUnknownHelper))

	err = ebpf.Verify([]ebpf.Instruction{
		{Op: ebpf.OpJA, Off: 10}, // jumps past the end
	})
	fmt.Println(errors.Is(err, bpf.ErrInvalidProgram))

	var ie *bpf.InstructionError
	if errors.As(err, &ie) {
		fmt.Println("at slot", ie.PC)
	}
	// Output:
	// pc 0: bpf: unknown helper: helper 4242
	// true
	// true
	// at slot 0
}
