# object fixtures

ELF objects built by clang from the C files in `src/`, for tests that read
BPF object files: section names, map definitions, global data, CO-RE
relocations and line information.

The `.o` files and their goldens are committed. Tests read them directly;
clang is not needed to run the tests.

## Sources

| source       | covers                                                                                  |
|--------------|-----------------------------------------------------------------------------------------|
| progtypes.c  | one program per section name (socket, xdp, xdp.frags, tc, kprobe, tp_btf, lsm, cgroup, uprobe, iter, ...) and one unknown section |
| kptr.c       | kptr fields in array and hash map values: the four type tags, a tag behind const, a plain pointer, a nested struct and a global variable; two programs that stash a task by PID in a slot with bpf_kptr_xchg and take it out again |
| maps.c       | legacy `struct bpf_map_def`, BTF maps (array, hash, percpu array, LRU hash, ringbuf), prog array with initial values, array of maps with an inner template; a program that looks up, updates, submits to a ringbuf and tail-calls |
| globals.c    | `.data`, `.rodata` (const array and const string), `.bss`, `.data.custom`; a static noinline subprogram, a global subprogram called from two XDP programs, and a `bpf_loop` callback |
| core.c       | CO-RE relocations against kernel-shaped structs: byte offset, byte size, field exists, signedness, bitfield shifts, type exists and size, type id local and target, enum value exists and value; two programs that return only relocated constants, for runs in the interpreter |
| externs.c    | kfunc calls (plain and weak), untyped ksyms (plain and weak), and a static subprogram that calls a kfunc, used by two programs; clang places the declarations in `.ksyms` |
| externs_typed.c | typed ksyms (a struct variable of the kernel), plain and weak; separate from externs.c because cilium/ebpf reads only untyped ksyms |
| tailcall.c   | a tail call into a program array slot whose program calls a kfunc, so the slot's VM needs the caller's options |
| sections.c   | programs in sections libbpf does not know ("tc/entry", "tc/tail", "xdp/entry") but that start with one it does, one tail-calling another |
| config.c     | `const volatile` configuration variables in `.rodata.config` (sizes 1 to 8 and a struct), a `.data` and a `.bss` variable, and a program whose result depends on all of them, for setting variables before load |
| shared_writer.c, shared_reader.c | the same array map declared in two objects, one program writing it and the other reading it, for sharing maps between collections |
| arena.c      | `__arena` global variables in an arena map, placed in its last pages |
| hidden.c     | global and weak subprograms of hidden and internal visibility, which libbpf loads as static, and one of default visibility with the same body |
| funcs.c | calls to undefined global functions that are not kfuncs (no `__ksym`), for the caller-supplied functions of `object.WithFuncs` |
| lines.c      | a multi-line program with a loop, a static subprogram and a branch, for line-info tests |

## Outputs

For each source `NAME` and each target `bpfel` and `bpfeb`, `gen.sh` writes:

- `NAME.TARGET.o`: `clang -target TARGET -mcpu=v3 -O2 -g -c`
- `NAME.TARGET.objdump.txt`: `llvm-objdump -d -r --no-show-raw-insn --print-imm-hex`
- `NAME.TARGET.readelf.txt`: `llvm-readelf -S -s -r`, with any line that holds
  a host path removed
- `NAME.TARGET.btfext.txt`: `llvm-readelf -x .BTF.ext`, a hex dump of the
  CO-RE and line-info records. `llvm-readelf` does not decode `.BTF.ext`, so
  this golden is the raw bytes.

Paths are remapped with `-fdebug-prefix-map`, and the tools run on relative
names, so the output does not depend on where the checkout lives.

## Regenerate

```sh
./gen.sh
```

`scripts/lib/tools.sh` finds the LLVM tools; set `LLVM_BIN` to use other ones.
The script needs `clang`, `llvm-objdump` and `llvm-readelf` from the same
LLVM install.

Toolchain used for the committed files: Homebrew clang 23.1.5 (LLVM 23.1.5).
Two runs of `gen.sh`, and a run from a copy of the directory at a different
path, produce identical shasums for all 40 generated files.

## Provenance

All C in `src/` and the declarations in `src/bpf.h` are original to this
repository. The helper numbers, map types and enum values come from the BPF
UAPI, and the CO-RE builtin flags are the values clang accepts. No kernel,
libbpf or other third-party header is copied.
