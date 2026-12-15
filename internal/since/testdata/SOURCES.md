# Since tables: sources and derivation

Every table here dates things by Linux release, from the kernel sources at the
46 mainline tags v4.19, v4.20, v5.0 to v5.19, v6.0 to v6.19 and v7.0 to v7.3.
The tables are derived data. The raw files are not committed: `../gen.sh`
fetches them from raw.githubusercontent.com, runs `../../mksince derive`, and
then `../../mksince` (the generate step, also `go generate`) writes `../ztables.go`
and `../zsyscalls.go`. `sources.sha256` has the SHA-256 of every file that was
read, so a rerun shows when an upstream byte moved. Output is deterministic.

The floor is v4.19: whatever v4.19 already has is dated 4.19. The exceptions
are the explicit rows of `explicit.txt` below.

## Derived rows

A row is the first tag that has the thing. Each generator step fails when an
ID is renamed between tags (unless the old name is an alias of the new one, as
`BPF_MAP_TYPE_CGROUP_STORAGE`), when a value changes, or when something
present in one tag is missing from a later one.

| File | Format | Derived from |
|---|---|---|
| `helpers.txt` | `id name since` | `___BPF_FUNC_MAPPER` of `include/uapi/linux/bpf.h` (position in the old form, explicit ID in the new one); helper 0 left out |
| `isa.txt` | `name since evidence` | uapi constants of `bpf.h`, and patterns in `kernel/bpf/verifier.c` for features without one; the evidence column says which |
| `prog_types.txt` | `id name since` | `enum bpf_prog_type` of `bpf.h` |
| `map_types.txt` | `id name since` | `enum bpf_map_type` of `bpf.h` |
| `attach_types.txt` | `id name since` | `enum bpf_attach_type` of `bpf.h` |
| `map_flags.txt` | `value name since` | the `BPF_F_*` flags of BPF_MAP_CREATE (a list in `mksince`), as `#define` or enumerator in `bpf.h` |
| `btf_kinds.txt` | `id name since` | `BTF_KIND_*` of `include/uapi/linux/btf.h` |
| `limits.txt` | `name value since evidence` | constants and checks of `include/linux/bpf.h`, `bpf_verifier.h`, `filter.h`, `include/uapi/linux/bpf_common.h`, `kernel/bpf/syscall.c`, `verifier.c` and `log.c`, searched in that order of relevance; one row for every release where a value changes |
| `syscalls_<arch>.txt` | `name nr since entry` | the architecture's syscall table at every tag |

ISA rows that have no uapi constant are dated by `verifier.c` at the tags
v4.19, v6.5, v6.6 to v6.19 and v7.0 to v7.3: the cpu v4 patterns are absent at
v6.5 and present at v6.6, and `gotox` is the first tag whose verifier has
`check_indirect_jump`. 32-bit atomic add is not new in 5.12: `check_xadd`
accepts `BPF_W` already at v4.19. The rows for may_goto, address space cast,
load-acquire and store-release and gotox came from the earlier ISA branch of
`ebpf`, unchanged.

### Limits

`limits.txt` has one row for every value a limit has had, with the line it was
read from at that release as evidence:

| Limit | Source | Changes |
|---|---|---|
| `max_insns` | the `insn_cnt` check of `bpf_prog_load` in `syscall.c`: `BPF_MAXINSNS`, or `BPF_COMPLEXITY_LIMIT_INSNS` for a privileged caller | 4096, then 1,000,000 from 5.2 |
| `max_insns_unpriv` | `BPF_MAXINSNS` | none |
| `complexity` | `BPF_COMPLEXITY_LIMIT_INSNS` (`verifier.c` until 5.1, `bpf.h` since 5.2) | 131072, then 1,000,000 from 5.2 |
| `stack` | `MAX_BPF_STACK` | none |
| `call_frames` | `MAX_CALL_FRAMES` | 8, then 16 from 7.2 |
| `tail_calls` | `MAX_TAIL_CALL_CNT` | 32, then 33 from 5.17 |
| `subprogs` | `BPF_MAX_SUBPROGS` | none |
| `used_maps` | `MAX_USED_MAPS` | none |
| `log_size` | the `UINT_MAX >> n` bound of the log buffer (`verifier.c`, `bpf_verifier.h`, `log.c`) | 16 MiB less 1, then 1 GiB less 1 from 5.2 |

A limit that no file of a tag has fails the generator. `gen.sh` fetches the
headers and sources above at every tag, `verifier.c` included.

### System calls

ABI filters, as in `seccomp/internal/mksyscalls`:

- x86_64: `common`, `64`. x32: `common` and `x32`, numbers OR-ed with
  `0x40000000`. i386: `i386`. All from `arch/x86/entry/syscalls`.
- arm: `common` of `arch/arm/tools/syscall.tbl`, plus the private
  `__ARM_NR_*` calls of `arch/arm/include/uapi/asm/unistd.h`. Those have no
  table row; their entry is `arm_syscall`, the handler in
  `arch/arm/kernel/traps.c`.
- aarch64, riscv64: from v6.11, `scripts/syscall.tbl` with the ABIs of the
  arch `Makefile.syscalls`. Before that, `include/uapi/asm-generic/unistd.h`
  evaluated by a small C preprocessor with the architecture's `__ARCH_WANT_*`
  switches, for a 64-bit build without `CONFIG_COMPAT`; riscv v4.19 has no
  `uapi/asm/unistd.h` and uses the generic header directly.

The entry point is the one of the newest table. A call is `Never` implemented
when it is `sys_ni_syscall` there or has no entry (`-` in the file). Numbers
are checked to be the same in every tag, and no call may disappear.

## Explicit rows

`seccomp_actions.txt` and `seccomp_flags.txt` are dated by `explicit.txt`,
because several entries predate v4.19 and the header cannot show it; the
evidence is the kernel source or `seccomp(2)`. The generator checks each
explicit row against `include/uapi/linux/seccomp.h` at every tag: a constant
that first appears after v4.19 must be dated exactly that tag, and one that
v4.19 already has must not be dated later. The value of each row is the
`SECCOMP_RET_*` or `SECCOMP_FILTER_FLAG_*` constant of the newest header.

## Licensing

The Linux UAPI headers are GPL-2.0 WITH Linux-syscall-note, which permits use
by user space programs. Only facts (names, numbers and the first release that
has them) are kept here, not the headers or the other sources.
