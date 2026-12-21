// Package ciliumebpf converts between the eBPF types of github.com/tehmaze/bpf
// and those of github.com/cilium/ebpf.
//
// It is a separate module so that github.com/cilium/ebpf is not a dependency
// of github.com/tehmaze/bpf. The adapter never loads anything into a kernel;
// it only translates programs and object descriptions, so that a program
// built with one library can be run, verified or explained with the other.
//
// # Instructions
//
// [FromInstructions] and [ToInstructions] convert instruction by instruction
// and map the fields directly. The two libraries differ in a few places:
//
//   - A LD_IMM64 is one [ebpf.Instruction] and one [asm.Instruction]; the
//     64-bit value is Imm64 on one side and Constant on the other.
//   - cilium folds the offset-encoded ALU variants into its opcode: signed
//     division and modulo (offset 1) become SDiv and SMod, and sign-extending
//     moves (offsets 8, 16, 32) become MovSX8, MovSX16 and MovSX32. This
//     package keeps the raw encoding on the [ebpf.Instruction] side.
//   - cilium moves the operation of an atomic instruction from the immediate
//     into its opcode. The immediate of an [ebpf.Instruction] carries it.
//   - cilium tags helper call constants with a platform. Only Linux helpers
//     can be converted.
//
// Jump offsets and call immediates are in raw instruction slots on both
// sides, a LD_IMM64 counting as two, so they convert unchanged.
//
// # References
//
// cilium instructions can carry symbolic metadata: a map load names its map,
// a call or function pointer names a function, and the functions of a program
// are marked by symbol. Such references resolve when cilium marshals the
// program. [FromInstructions] resolves them while converting: function
// references against the symbols in the same stream, map references through
// the [MapIndex] option. A reference that cannot be resolved is an error that
// matches [ErrUnresolved]. Instructions without references convert as they
// are.
//
// # Objects
//
// [FromCollectionSpec] converts a *ebpf.CollectionSpec read by cilium into an
// [object.Collection]. cilium has already linked the subprograms of each
// program into its instruction stream when it reads an ELF object, so the
// result needs no linking here. cilium keeps maps by name and has no
// ordering for them, so the maps of the collection are ordered by this
// package: the declared maps by name, then the global data maps by name.
// Programs are ordered by section name and then by name.
package ciliumebpf
