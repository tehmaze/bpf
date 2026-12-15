# Syscall table sources

All files are from the Linux kernel at tag `v6.12`, fetched from
`https://raw.githubusercontent.com/torvalds/linux/v6.12/<path>`.

| Local file | Kernel path |
|---|---|
| `syscall_64.tbl` | `arch/x86/entry/syscalls/syscall_64.tbl` (x86_64 and x32) |
| `syscall_32.tbl` | `arch/x86/entry/syscalls/syscall_32.tbl` (i386) |
| `arm_syscall.tbl` | `arch/arm/tools/syscall.tbl` (arm) |
| `arm_unistd.h` | `arch/arm/include/uapi/asm/unistd.h` (ARM private `__ARM_NR_*`) |
| `scripts_syscall.tbl` | `scripts/syscall.tbl` (aarch64 and riscv64) |
| `arm64_Makefile.syscalls` | `arch/arm64/kernel/Makefile.syscalls` (aarch64 ABIs) |
| `riscv_Makefile.syscalls` | `arch/riscv/kernel/Makefile.syscalls` (riscv64 ABIs) |
| `syscalltbl.sh` | `scripts/syscalltbl.sh` (reference for the ABI filter semantics) |

ABI filtering, as implemented by `internal/mksyscalls`:

- x86_64: `common`, `64`. x32: `common` and `x32`, numbers OR-ed with
  `0x40000000`. i386: `i386`.
- arm: `common` only; `oabi` entries are skipped. The ARM private calls
  (`__ARM_NR_*`, base `0xf0000`) are not in the table and come from
  `arm_unistd.h`.
- aarch64: `common`, `64`, plus `renameat rlimit memfd_secret` from
  `arm64_Makefile.syscalls`.
- riscv64: `common`, `64`, plus `riscv rlimit memfd_secret` from
  `riscv_Makefile.syscalls`. `riscv_hwprobe` and `riscv_flush_icache` are
  private calls in `scripts/syscall.tbl` with ABI `riscv`.

`libseccomp.golden` is produced by `gen.sh` (libseccomp v2.5.5 in a pinned
container). Its inputs are `resolve.c` and the kernel table names above.

## Release history (`history/`)

`history/<arch>.txt` records, for every mainline tag v4.19, v4.20, v5.0 to
v5.19 and v6.0 to v6.12, which syscalls exist, as lines
`<name> <nr> <release ranges>`. Numbers are those of v6.12. They are derived
by `internal/mkhistory` from files that `history/fetch.sh <cachedir>`
downloads from raw.githubusercontent.com (the raw files are not committed):

    sh testdata/syscalls/history/fetch.sh $CACHE
    go run ./internal/mkhistory -cache $CACHE
    go generate ./...        # offline; writes zsince_*.go from history/

Derivation per architecture, with the same ABI filters as above:

- x86_64, x32, i386, arm: the arch tables at each tag (arm: ABI `common`, plus
  `__ARM_NR_*` from `arch/arm/include/uapi/asm/unistd.h`).
- aarch64, riscv64: v6.11 and v6.12 use `scripts/syscall.tbl` and the arch
  `Makefile.syscalls`. Earlier tags evaluate `include/uapi/asm-generic/unistd.h`
  with a small C preprocessor, starting from `arch/<arch>/include/asm/unistd.h`
  (which pulls in `uapi/asm/unistd.h` and its `__ARCH_WANT_*` switches) for a
  64-bit build without `CONFIG_COMPAT`. Active `#define __NR_<name>` lines are
  the table. riscv v4.19 has no `uapi/asm/unistd.h`; the generic header is used
  directly, and `riscv_flush_icache` comes from `uapi/asm/syscalls.h`.

Checks run by mkhistory: every number equals its v6.12 number, and every name
is still present in v6.12 (no removals). Both hold for all six architectures.
