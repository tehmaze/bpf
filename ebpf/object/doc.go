// Package object reads BPF ELF objects, as clang builds them, into programs
// and maps that the ebpf package can run.
//
// [Load] returns a [Collection]. Each program outside .text becomes a
// [Program] whose type and attach type come from its section name, with the
// subprograms it calls appended and its map, global data, call and
// function-address relocations applied. Maps come from the legacy "maps"
// section, from BTF-defined ".maps", and from .data, .rodata and .bss, which
// become single-entry array maps as libbpf makes them.
//
// CO-RE relocations are resolved against a target BTF given with
// [WithTargetBTF] and patched into the instructions: the immediate of an ALU
// instruction or LD_IMM64, or the offset of a load or store, whose width
// follows a field that changed size when that is safe (pointers and unsigned
// integers). [Program.CORE] lists the fixups applied. An instruction whose
// relocation has no match becomes a call of [PoisonHelper], as libbpf does, so
// the program loads and fails only if it reaches it; [Collection.NewVM]
// registers that helper, and the run then fails with an error that names the
// relocation. A relocation that cannot be applied, such as an offset that
// does not fit 16 bits, reports [ErrCORE] in [Program.Err]. Without a target
// BTF, a program that needs relocations reports [ErrCORE] and the rest of the
// object still loads.
//
// Calls of kernel functions (kfuncs) and loads of kernel symbols (ksyms) are
// recorded in [Collection.Externs]. [Collection.NewVM] hands them to the VM
// with [ebpf.WithExterns]; the caller supplies what they resolve to with
// [ebpf.WithKfuncs] and [ebpf.WithKsyms]. A strong extern left unresolved
// makes the VM fail with [ebpf.ErrUnknownKfunc] or [ebpf.ErrUnresolvedKsym],
// a weak one stays unresolved (a ksym reads 0).
//
// To run a program:
//
//	coll, err := object.LoadFile("prog.o")
//	...
//	vm, err := coll.NewVM("xdp_prog")
package object
