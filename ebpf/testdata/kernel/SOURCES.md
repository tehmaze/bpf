# Kernel version tables

These files date the eBPF instruction set features and helper functions by
Linux release, for `ebpf.WithKernel`, `ebpf.HelperName` and
`ebpf.HelperSince`. They are derived data. The raw headers they are derived
from are not committed; `gen.sh` re-downloads them and rewrites everything
here deterministically (it needs curl, sed and awk, and network access). Then
`go generate ./ebpf` (`internal/mkkernel`) turns `helpers.txt` and `isa.txt`
into `zkernel.go`.

## Files

- `helpers.txt`: `id name since`. The helper IDs are the position (old
  kernels) or the explicit number (newer ones) in the `__BPF_FUNC_MAPPER` /
  `___BPF_FUNC_MAPPER` macro of `include/uapi/linux/bpf.h`, read at every
  mainline tag from v4.19 to v7.3 (46 tags). `since` is the first of those
  tags that has the ID; helpers present in v4.19 are dated 4.19, the floor.
  `gen.sh` fails if an ID ever gets another name between tags. Helper 0
  (`unspec`) is left out.
- `isa.txt`: `feature since evidence`. Features with a uapi constant are
  dated by the first tag that defines it (`BPF_JMP32`, `BPF_ATOMIC`,
  `BPF_FETCH`, `BPF_XCHG`, `BPF_CMPXCHG`, `BPF_MEMSX`, `BPF_PSEUDO_CALL`,
  `BPF_PSEUDO_MAP_VALUE`, `BPF_PSEUDO_KFUNC_CALL`, `BPF_PSEUDO_FUNC`,
  `BPF_JCOND` for `may_goto`, the `BPF_ADDR_SPACE_CAST` enumerator,
  `BPF_LOAD_ACQ` and `BPF_STORE_REL`). Signed division and
  modulo, sign-extending moves, ALU64 byte swap and the 32-bit offset jump
  have no uapi constant and are dated by `kernel/bpf/verifier.c`: the
  patterns are absent at v6.5 and present at v6.6 (the cpu v4 additions).
  `gotox` has no uapi constant either: it is dated by the first tag whose
  `kernel/bpf/verifier.c` has `check_indirect_jump`, searched over every tag
  from v6.6 to v7.3.
  32-bit atomic add is not new in 5.12: `check_xadd` accepts `BPF_W` already
  at v4.19.
- `skf_ad_v4.19.txt`: `name value`, the `SKF_AD_*` ancillary loads of
  `include/uapi/linux/filter.h` at v4.19, for the classic BPF check.
- `bcc_helpers.txt`: `name version`, the helper table of bcc's
  `docs/kernel-versions.md`, used only to cross-check `helpers.txt` in
  `kernel_test.go`.

## Licensing

The Linux UAPI headers are GPL-2.0 WITH Linux-syscall-note, which permits use
by user space programs. Only facts (names, numbers and the first release that
has them) are kept here, not the headers.

`bcc_helpers.txt` is derived from `docs/kernel-versions.md` of
https://github.com/iovisor/bcc (Apache-2.0) at commit

    f6b1a9e30d72aa0d7d799e21cf897f0dda095fc6

Only the helper names and kernel versions are extracted; the text is not
copied. Move the pin with `BCC_SHA` in `gen.sh`.

## Known disagreements with bcc

13 helpers are one release later here than in bcc (`csum_level`,
`get_current_ancestor_cgroup_id`, `jiffies64`, `read_branch_records`,
`send_signal_thread`, `seq_printf`, `seq_write`, `sk_ancestor_cgroup_id`,
`sk_assign`, `sk_cgroup_id`, `tcp_gen_syncookie`, `tcp_send_ack`,
`xdp_output`). bcc lists the release in whose development cycle the commit was
written; the helper is absent from `bpf.h` at that tag and first present at
the next one. They are listed with their versions in `bccDisagree` in
`kernel_test.go`. bcc spells `skc_to_mptcp_sock` as `skc_to_mctcp_sock`.
