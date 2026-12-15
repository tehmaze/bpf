// Package testelf is a minimal ELF and BTF loader for BPF test fixtures.
//
// It is meant for tests only. It loads clang-compiled BPF objects, either
// little or big endian, and understands:
//
//   - legacy struct bpf_map_def maps in the "maps" section and BTF-defined
//     maps in ".maps" (sizes from key_size/value_size or from the BTF types of
//     key and value); both end up in [Object.Maps];
//   - a minimal .BTF reader ([ParseBTF]) covering every BTF kind, and the
//     CO-RE records of .BTF.ext ([ParseCoreRelos]);
//   - one [Func] per FUNC symbol in an executable section, with its section,
//     linkage and BTF decl tags (the strings the kernel's verifier selftests
//     use, such as "comment:test_retval=42");
//   - subprogram linking in the manner of libbpf: the functions a program
//     calls are appended to it, transitively and once each, and the call
//     immediates are fixed up;
//   - map relocations: an LD_IMM64 against a map becomes
//     [ebpf.PseudoMapFD] with the map's index in [Object.Maps];
//   - global data, as libbpf models it: each non-empty .data, .rodata, .bss
//     and .percpu section, with or without a suffix, is an array map of one
//     entry ([MapDef.Internal], with its initial bytes in [MapDef.Init] and
//     [MapDef.ReadOnly] for .rodata), and a reference to a symbol in it is an
//     LD_IMM64 with [ebpf.PseudoMapValue] and the offset of the symbol;
//   - map-in-map templates ([MapDef.Inner]) and the initial entries of
//     program arrays and map-in-maps ([MapDef.Slots]);
//   - jump tables of the .jumptables section: each table a function loads
//     becomes a map of type 34 (BPF_MAP_TYPE_INSN_ARRAY) with the targets in
//     [MapDef.JumpTable], as slots of the linked program;
//   - the addresses of functions, as [ebpf.PseudoFunc] loads of the appended
//     copy;
//   - what a kernel needs to load a program with BTF: [Object.RawBTF] and, per
//     linked function, [Func.FuncInfo] and [Func.LineInfo] with the records of
//     the function and of each appended subprogram moved to its new offset.
//
// A function that needs more than that does not fail the object; it carries
// an error of its own in [Func.Err], one of [ErrCORE], [ErrKfunc], [ErrKsym],
// [ErrGlobalData] (an extern from .kconfig), [ErrUnsupportedReloc] and
// [ErrUnsupportedMap], also for the functions it calls. [Load] fails only for
// a malformed ELF or BTF.
//
// The fixtures under testdata/btf are built by testdata/btf/gen.sh in a
// pinned Debian image, together with the bpftool and llvm-objdump listings
// the tests compare against. The ebpf tests and benchmarks use the older
// testdata/xdp objects through [Object.Programs].
package testelf
