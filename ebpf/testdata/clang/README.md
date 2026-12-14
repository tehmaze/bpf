# clang fixtures

Machine code produced by Homebrew LLVM 23 (`clang`, `llvm-objcopy`,
`llvm-objdump`) from the freestanding C files in `src/`. `gen.sh` regenerates
everything and is deterministic (two runs give identical shasums). The
committed outputs are what `../../clang_test.go` consumes; clang is not needed
to run the tests.

Per source, target (`bpfel`, `bpfeb`) and `-mcpu` (`v1`..`v4`), compiled with
`-O2`, and per executable section `<sec>` (leading dot dropped, so `.text`
becomes `text`):

- `<src>.<target>.<cpu>.<sec>.bin`: `llvm-objcopy -O binary --only-section`
- `<src>.<target>.<cpu>.<sec>.objdump`: `llvm-objdump -d --no-show-raw-insn --print-imm-hex --section`

Relocations are not applied (no `-r`), so the bytes in the `.bin` and the text
in the `.objdump` describe the same raw instructions. All fixtures use
`--print-imm-hex`; `Instruction.String()` matches that style.

## Sources and features

| source    | covers                                                                  | needs        |
|-----------|-------------------------------------------------------------------------|--------------|
| arith     | 32/64-bit add/sub/mul/udiv/umod/and/or/xor/shifts/neg, arsh, imm forms | any          |
| sdiv      | signed div/mod (off=1), 32 and 64-bit                                   | v4           |
| branch    | all compares, signed/unsigned, reg and imm, 32-bit (JMP32 on v3+)       | any          |
| loop      | backward jumps, loops                                                   | any          |
| call      | helper calls (`(void *)7`), bpf2bpf pseudo-calls, multiple sections     | any          |
| xadd      | 64-bit `lock *(u64 *)(..) += r`                                         | any          |
| atomic    | 32/64-bit add/or/and/xor, fetch variants, xchg, cmpxchg                 | v3           |
| signext   | movsx (`(s8)r`, `(s16)r`, `(s32)r`) and MEMSX loads                     | v4 (v1-v3 emit shifts) |
| bswap     | `__builtin_bswap16/32/64`: be/le and bswap (ALU64\|END)                  | any (bswap insn on v4 only) |
| imm64     | LD_IMM64 with varied constants, st imm                                  | any          |
| misc      | LDX/ST/STX at all sizes, negative offsets, legacy LD_ABS/LD_IND (inline asm) | any     |

## Skipped combinations

`gen.sh` skips these explicitly because clang rejects them:

- `sdiv` with v1, v2, v3: "unsupported signed division" (sdiv/smod is v4).
- `atomic` with v1, v2: "unsupported atomic operation, please use 64 bit
  version" (32-bit atomics, fetch and xchg/cmpxchg need v3). `xadd` covers
  the one atomic available before v3.

Everything else is generated for both targets: 8 target/cpu combinations per
source, 94 section pairs in total.

## Not covered by clang output

clang does not emit `gotol` (JMP32|JA), kfunc calls (src=2), LD_IMM64 pseudo
sources, or movsx on JMP32. These are covered by the table tests in
`decode_test.go`, whose expected strings were checked against
`llvm-mc --disassemble --print-imm-hex`.

## LLVM syntax notes

- Immediates and offsets are hex and signed (`-0x5`); jump offsets carry an
  explicit sign (`goto +0x3`, `goto -0x3`); `<L0>` label suffixes are
  stripped by the test.
- LD_IMM64 with src=0 prints the 64-bit value as a signed hex number
  (`r3 = -0x8000000000000000 ll`); with src!=0 LLVM prints
  `ld_pseudo\tr1, 0x1, 0x<low imm>` instead.
- LD_IND prints only the register (`skb[r6]`) and ignores imm.
- Call prints the same for helper, pseudo and kfunc (`call 0x7`).
- Objdump slot numbers count raw 8-byte slots (an `ll` load takes two).
