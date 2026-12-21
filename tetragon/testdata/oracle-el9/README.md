# Tetragon oracle corpus, EL9 kernel

Verdicts of the real Tetragon agent on the kernel of an Enterprise Linux 9
distribution. The policies and workloads are those of the 6.12 corpus in
[`../oracle`](../oracle/README.md), which stays the reference set and
describes the files of a case. `TestOracleCorpus` and `TestOracleSilence` in
`tetragon` compare the evaluator with both sets.

The set covers the **EL9 kernel, not EL9 userspace**. The guest runs the
agent, the test helper and a minimal init on that kernel; it has no systemd,
no SELinux policy and none of the distribution's programs or libraries.

## Recording

- Kernel `5.14.0-775.el9.x86_64`, CentOS Stream 9 package
  `kernel-core-5.14.0-775.el9.x86_64`. The package and its sha256 are in the
  `meta.json` of each case. The set was recorded once, on this build. The
  distribution backports changes between builds, so a later or earlier EL9
  kernel can give other results.
- Tetragon v1.7.0 (all cases) and v1.8.0 (the cases marked below), pinned by
  tarball digest in `internal/harness/tetragonvm/releases.txt`.
- x86_64 qemu under TCG emulation, loopback only, helper steps run as root
  unless a step has a `uid`.
- The agent runs with `--parents-map-enabled` and without the flags that add
  process credentials and namespaces to its events. A case whose scenario has
  `agent_args` adds those, `--disable-kprobe-multi` in this set.
- `meta.json` holds the exact command line of the agent (`agent_argv`), the
  kernel features the agent found (`agent_features`) and the active security
  modules (`lsm`).
- Command, one case at a time:

      go run ./internal/harness/tetragonvm/cmd/tetragonvm-record -distro centos-stream-9 -release v1.7.0 \
          -agent-arg --parents-map-enabled -policy P -scenario S -out scratch \
          -corpus-out tetragon/testdata/oracle-el9/v1.7.0/CASE

## Differences from the 6.12 corpus

### Tracepoint argument indexes

An argument of a tracepoint hook is given by its position in the tracepoint's
record, and the positions count the common fields at the front. This kernel has
one common field more than mainline, `common_preempt_lazy_count`. Index 4 of
`raw_syscalls/sys_enter`, the system call number on mainline, is that field
here, and the number is index 5.

A policy written for mainline loads and then compares the wrong value. With
index 4 typed `syscall64`, the Equal and InMap filters post nothing and the
GreaterThan filter posts every call.
Without a type the agent refuses the policy, because it does not support the
type of the field. The `-index5-adapted` cases are the same policies with
index 5.

The type information (BTF) of one kernel build per release shows the field in
RHEL 9.3 to 9.8, in CentOS Stream 9 and in the Red Hat compatible kernel of
Oracle Linux 9. RHEL 9.0 to 9.2, RHEL 10.0 to 10.2, CentOS Stream 10 and the
UEK 7 and UEK 8 kernels of Oracle Linux 9 do not have it.

The evaluator does not read positions: it compares the values an event brings
for the arguments of the hook. The agent does not export the value it read at
index 4, and the tests that build the events themselves give the system call
number, so the index 4 cases are listed as known differences.

### Hugepage size file

The Go runtime of the helper opens
`/sys/kernel/mm/transparent_hugepage/hpage_pmd_size` at startup. The file
exists on this kernel and not on the 6.12 test kernel, so the open succeeds
here and also reaches `security_file_open`.

### Message for an unreadable argument

v1.7.0 writes "Bad address" in `error_arg` where later releases write "Bad
address for basic type". This follows the release, not the kernel.

## Cases

Cases without a note use the policy and scenario of the 6.12 case of the same
name and give the same events per step.

| Case | Notes |
|---|---|
| `filename_monitoring-adapted` | |
| `filename_monitoring_filtered-adapted` | |
| `followchildren` | the same events as on 6.12 |
| `hardlink-observe` | |
| `list-syscalls-tracepoint` | refused, as on 6.12 |
| `list-syscalls-tracepoint-adapted` | index 4, see above: nothing posts |
| `list-syscalls-tracepoint-index5-adapted` | ADAPTED: `list-syscalls-tracepoint-adapted` with index 5 |
| `lsm-observe` | also v1.8.0 |
| `lsm-override` | also v1.8.0 |
| `lsm-sigkill` | |
| `matchargs-file` | the hugepage file is opened too, see above |
| `matchargs-int` | |
| `matchargs-string` | also v1.8.0 |
| `matchbinaries-in` | |
| `matchbinaries-in-notin-mixed` | |
| `matchbinaries-mixed-operators` | |
| `matchbinaries-mixed-operators-no-multi` | |
| `matchbinaries-notin` | |
| `matchbinaries-postfix` | |
| `matchbinaries-prefix` | |
| `matchcapabilities` | |
| `matchcapabilitychanges` | |
| `matchcapabilitychanges-reset` | also v1.8.0 |
| `matchnamespacechanges` | |
| `matchnamespacechanges-reset` | also v1.8.0 |
| `matchnamespaces` | |
| `matchpids` | |
| `matchpids-followforks` | |
| `monitor-mode` | |
| `no-selectors-posts-all` | |
| `nopost` | also v1.8.0 |
| `openat_write` | |
| `override-errno` | also v1.8.0 |
| `ratelimit-global` | |
| `return-matchreturnargs` | the hugepage file is opened too, see above; also v1.8.0 |
| `selector-order-first-match` | also v1.8.0 |
| `selector-order-late-kill` | |
| `selectors-none-match` | |
| `sigkill-post-order` | |
| `signal-argsig` | |
| `sock-addr-port` | |
| `sock-mapped-addr` | |
| `sock-multi-shared-maps` | |
| `sock-reversed-range` | |
| `symlink-observe` | |
| `sys_clock_settime` | |
| `sys_mount` | |
| `sys_ptrace` | |
| `sys_setuid` | |
| `syscall-abi-bare-names` | index 4, see above: nothing posts |
| `syscall-abi-explicit` | index 4, see above: nothing posts |
| `syscall-abi-explicit-index5-adapted` | ADAPTED: `syscall-abi-explicit` with index 5 |
| `syscall-i386-equal` | index 4, see above: nothing posts |
| `syscall-i386-greater` | index 4, see above: every system call posts, with `syscall_id` 0 |
| `syscall-i386-greater-index5-adapted` | ADAPTED: `syscall-i386-greater` with index 5 |
| `syscall-i386-inmap` | index 4, see above: nothing posts |
| `tcp-connect` | |
| `tcp-connect-only-local-addrs-adapted` | |
| `tcp-connect-with-selectors` | |
| `tracepoint-long-auto` | refused: index 4 is a field of type `unsigned char`, see above |
| `tracepoint-long-auto-index5-adapted` | ADAPTED: `tracepoint-long-auto` with index 5 |
| `uprobe-observe` | also v1.8.0 |
| `uprobe-sigkill` | |
| `write` | refused: v1.7.0 does not know `sizeFromArgIndex` |
