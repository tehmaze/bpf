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
		ebpf.Mov64Imm(ebpf.R0, 0),        // 0: sum = 0
		ebpf.Mov64Reg(ebpf.R3, ebpf.R1),  // 1: end = ptr
		ebpf.Add64Reg(ebpf.R3, ebpf.R2),  // 2: end += len
		ebpf.JgeReg(ebpf.R1, ebpf.R3, 4), // 3: if ptr >= end goto exit
		ebpf.LdxB(ebpf.R4, ebpf.R1, 0),   // 4: r4 = *(u8 *)ptr
		ebpf.Add64Reg(ebpf.R0, ebpf.R4),  // 5: sum += r4
		ebpf.Add64Imm(ebpf.R1, 1),        // 6: ptr++
		ebpf.JA(-5),                      // 7: goto 3
		ebpf.Exit(),                      // 8: return sum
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
		ebpf.LdMapFD(ebpf.R1, 0),  // r1 = map 0 (slots 0-1)
		ebpf.StW(ebpf.R10, -4, 0), // key = 0 on the stack
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
		ebpf.Add64Imm(ebpf.R2, -4),                    // r2 = &key
		ebpf.CallImm(int32(ebpf.HelperMapLookupElem)), // r0 = value or NULL
		ebpf.JeqImm(ebpf.R0, 0, 3),                    // NULL: goto exit
		ebpf.Mov64Imm(ebpf.R1, 1),
		ebpf.AtomicAdd64(ebpf.R0, ebpf.R1, 0), // *value += 1
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.Exit(),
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
		ebpf.CallImm(helperCountZeros), // r1 and r2 still hold ptr and len
		ebpf.Exit(),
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
		ebpf.Mov64Imm(ebpf.R0, 42),
		ebpf.Exit(),
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	entry, err := ebpf.New([]ebpf.Instruction{
		ebpf.LdMapFD(ebpf.R2, 0),  // slots 0-1
		ebpf.Mov64Imm(ebpf.R3, 0), // index 0
		ebpf.CallImm(int32(ebpf.HelperTailCall)),
		ebpf.Mov64Imm(ebpf.R0, 1), // reached only if the tail call fails
		ebpf.Exit(),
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
func ExampleValidate() {
	err := ebpf.Validate([]ebpf.Instruction{
		ebpf.CallImm(4242), // no such helper
		ebpf.Exit(),
	})
	fmt.Println(err)
	fmt.Println(errors.Is(err, bpf.ErrUnknownHelper))

	err = ebpf.Validate([]ebpf.Instruction{
		ebpf.JA(10), // jumps past the end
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

// Programs are written with the builder functions: one per instruction form,
// named after the opcode constants without the Op prefix. This one sums the
// numbers 10 down to 1.
func ExampleAdd64Imm() {
	vm, err := ebpf.New([]ebpf.Instruction{
		ebpf.Mov64Imm(ebpf.R0, 0),       // 0: sum = 0
		ebpf.Mov64Imm(ebpf.R1, 10),      // 1: n = 10
		ebpf.Add64Reg(ebpf.R0, ebpf.R1), // 2: sum += n
		ebpf.Add64Imm(ebpf.R1, -1),      // 3: n--
		ebpf.JneImm(ebpf.R1, 0, -3),     // 4: if n != 0 goto 2
		ebpf.Exit(),                     // 5: return sum
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	sum, err := vm.Run(nil)
	fmt.Println(sum, err)
	// Output: 55 <nil>
}

// An [ebpf.Assembler] computes jump and call offsets from labels. This sums
// the bytes of mem with a loop and calls a local function to double the
// result.
func ExampleAssembler() {
	var a ebpf.Assembler
	a.Emit(
		ebpf.Mov64Imm(ebpf.R0, 0),       // sum = 0
		ebpf.Mov64Reg(ebpf.R3, ebpf.R1), // end = ptr
		ebpf.Add64Reg(ebpf.R3, ebpf.R2), // end += len
	)
	a.Label("loop")
	a.Jump(ebpf.JgeReg(ebpf.R1, ebpf.R3, 0), "done") // if ptr >= end goto done
	a.Emit(
		ebpf.LdxB(ebpf.R4, ebpf.R1, 0),  // r4 = *(u8 *)ptr
		ebpf.Add64Reg(ebpf.R0, ebpf.R4), // sum += r4
		ebpf.Add64Imm(ebpf.R1, 1),       // ptr++
	)
	a.Jump(ebpf.JA(0), "loop") // goto loop
	a.Label("done")
	a.Emit(ebpf.Mov64Reg(ebpf.R1, ebpf.R0))
	a.Call("double") // r0 = double(sum)
	a.Emit(ebpf.Exit())
	a.Label("double")
	a.Emit(
		ebpf.Mov64Reg(ebpf.R0, ebpf.R1),
		ebpf.Add64Reg(ebpf.R0, ebpf.R0),
		ebpf.Exit(),
	)

	prog, err := a.Assemble()
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, ins := range prog[3:5] {
		fmt.Println(ins)
	}
	vm, err := ebpf.New(prog)
	if err != nil {
		fmt.Println(err)
		return
	}
	sum, err := vm.Run([]byte{1, 2, 3, 4})
	fmt.Println(sum, err)

	var bad ebpf.Assembler
	bad.Jump(ebpf.JA(0), "nowhere")
	bad.Emit(ebpf.Exit())
	_, err = bad.Assemble()
	fmt.Println(errors.Is(err, ebpf.ErrUndefinedLabel))
	// Output:
	// if r1 >= r3 goto +0x4
	// w4 = *(u8 *)(r1 + 0x0)
	// 20 <nil>
	// true
}
