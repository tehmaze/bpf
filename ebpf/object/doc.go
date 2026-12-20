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
// [WithTargetBTF]. Without one, a program that needs them reports [ErrCORE]
// in [Program.Err] and the rest of the object still loads.
//
// To run a program:
//
//	coll, err := object.LoadFile("prog.o")
//	...
//	vm, err := coll.NewVM("xdp_prog")
package object
