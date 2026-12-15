# Kernel version fixtures

The version tables of `ebpf.WithKernel`, `ebpf.HelperName` and
`ebpf.HelperSince` (instruction set features and helper functions by Linux
release) are in `internal/since`: its `gen.sh` derives them from the kernel
sources at every mainline tag from v4.19 to v7.3, with the evidence of each
row. The files here are the two fixtures of the tests that check those tables
from the outside. `gen.sh` re-downloads them and rewrites both
deterministically (it needs curl, sed and sort, and network access).

## Files

- `skf_ad_v4.19.txt`: `name value`, the `SKF_AD_*` ancillary loads of
  `include/uapi/linux/filter.h` at v4.19, for the classic BPF check.
- `bcc_helpers.txt`: `name version`, the helper table of bcc's
  `docs/kernel-versions.md`, used only to cross-check the helper table of
  `internal/since` in `kernel_test.go`.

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
