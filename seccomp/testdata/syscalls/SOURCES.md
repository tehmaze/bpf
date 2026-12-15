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

ABI filtering, as implemented by `internal/mksyscalls` (the semantics follow the
kernel's `scripts/syscalltbl.sh`, which is not committed):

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

## Release history

The release that introduced each syscall is not kept here. `internal/since`
holds it, with the entry points, derived from the arch tables at every
mainline tag from v4.19 to v7.3 (see its `testdata/syscalls_<arch>.txt` and
`gen.sh`). The tables here are the v6.12 numbers, which never change; a test in
package seccomp (`TestSinceCoversSyscallTables`) checks that both agree.
