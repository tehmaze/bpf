# Compute fixtures

Real clang-compiled eBPF programs with goldens computed by building the same C
source natively. They exercise the interpreter on compiler output (loops,
bpf-to-bpf calls, sign extension, byte-wise loads) rather than hand-written
assembly.

| program     | what it does                                                         | mutates mem |
|-------------|----------------------------------------------------------------------|-------------|
| `fib`       | Fibonacci(mem[0]) + len, mod 2^64                                    | no          |
| `crc32`     | CRC-32 (IEEE) of mem, bitwise                                        | no          |
| `isort`     | insertion sort of the LE u32 words in mem, returns a checksum        | yes         |
| `popcnt`    | total set bits of mem (SWAR on u64 words, bytes for the tail)        | no          |
| `callchain` | multiply-rotate hash via nested calls entry -> round5 -> mix -> rotl | no          |
| `signed`    | signed/unsigned division, modulo, shifts, casts over four i64 values | no          |

## Files

- `src/<name>.c`: the freestanding source. Entry point:
  `unsigned long long entry(unsigned char *mem, unsigned long len)`, with the
  uBPF convention r1 = mem, r2 = len. Mem is read-write.
- `src/<name>.inputs`: the input vectors, one per line, as hex bytes; `-` is
  empty memory. `#` starts a comment.
- `<name>.<cpu>.bin`: the `prog` section of the program compiled with
  `clang --target=bpfel -mcpu=<cpu> -O2`, for cpu `v1`, `v2`, `v3`, `v4`. Raw
  little-endian bytecode, no ELF. `entry` is at offset 0, all functions are in
  the one section so calls are resolved (no relocations), and there are no
  helper calls or data references.
- `<name>.golden`: one line per input: `<inputhex> <result> [<memafterhex>]`.
  `inputhex` is as in `.inputs` (`-` for empty). `result` is r0 as
  `0x%016llx`. The third field exists only for programs that modify mem
  (`isort`), and is the expected final memory (`-` when empty). All CPU
  versions of a program share one golden.
- `gen.sh`: regenerates everything. Deterministic.

## Semantics

Native and BPF agree because the C avoids undefined behaviour (the native
build runs under ASan and UBSan) and pins the cases C leaves open:
`x / 0 == 0`, `x % 0 == x`, `INT_MIN / -1` wraps, `INT_MIN % -1 == 0`, shift
counts are masked. BPF before v4 has no signed division, so `signed.c`
builds it from unsigned operations there; for v4 (`-DBPF_SDIV`) the real
operators are compiled to `sdiv`/`smod`.

Parsed by `internal/conformance.LoadCompute`.
