# Tetragon oracle corpus, arm64 guest

Verdicts of the real Tetragon agent running in an arm64 guest, for the same
kind of policies and scripted workloads as the amd64 corpus in
[`../oracle`](../oracle/README.md), which stays the reference set. The
directory layout and the files of a case (`policy.yaml`, `scenario.yaml`,
`export.json`, `outcomes.json`, `refusal.txt`) are the ones described there.
`TestOracleCorpus` and `TestOracleSilence` in `tetragon` compare the evaluator
with both sets.

## Recording

- Tetragon v1.8.0 and v1.7.1 arm64 tarballs, pinned by digest in
  `internal/harness/tetragonvm/releases.txt`.
- Guest kernel 6.12.121 (ci-kernels `linux/arm64` image), qemu `virt` machine
  under HVF on an arm64 Mac, loopback only, helper steps run as root unless a
  step has a `uid`. The uprobe cases that write registers use 6.18.67
  (`-kernel 6.18`), because 6.12 has no support for it. The helper
  runs `openat`, `unlinkat` and `dup3` where the amd64 helper runs `open`,
  `unlink` and `dup2`.
- Command, one case at a time:

      go run ./internal/harness/tetragonvm/cmd/tetragonvm-record -arch arm64 -release v1.8.0 \
          -policy P -scenario S -out scratch -corpus-out tetragon/testdata/oracle-arm64/v1.8.0/CASE

- `function_name` of a syscall hook is `__arm64_sys_<name>`. A syscall list
  gets arm64 numbers, and `syscall_id` carries `"abi":"arm64"`.
- The arm64 6.12 kernel has no kprobe multi (the agent reports
  `kprobe_multi: false`), so cases that depend on it, such as
  `sock-multi-shared-maps`, are recorded in the amd64 corpus only. In
  `matchbinaries-in-notin-mixed-adapted` each hook keeps its own filter, where
  the amd64 agent uses the last one for both.
- arm64 has no `open`, `unlink`, `link`, `symlink` or `dup2` system call.
  Policies that hook those need an adapted copy, marked `-adapted`, with a
  comment in the policy that says what changed.
- The helper makes no 32-bit system calls: the processors of the host cannot
  run 32-bit programs. No case shows what the agent does with an `arm32` call.
- The kernel has transparent hugepages, so the Go runtime's startup `openat` of
  the hugepage size succeeds. In the amd64 guest it fails with ENOENT.
- The cases that have a `meta.json` hold the agent's command line, the kernel
  features it found and the active security modules.

## Cases

Cases without a note use the policy and scenario of the amd64 case of the
same name unchanged. Release v1.7.1 has the cases marked below.

| Case | Notes |
|---|---|
| `selector-order-first-match` | also v1.7.1 |
| `selector-order-late-kill` | |
| `nopost` | also v1.7.1 |
| `override-errno` | `security_file_open`; also v1.7.1 |
| `sigkill-post-order` | |
| `signal-argsig` | |
| `monitor-mode` | |
| `matchargs-file` | |
| `matchargs-int` | `sys_openat` |
| `return-matchreturnargs` | also v1.7.1 |
| `openat_write` | |
| `sys_mount` | |
| `sys_ptrace` | |
| `sys_setuid` | |
| `sys_clock_settime` | |
| `write` | |
| `symlink-observe` | `sys_symlinkat` |
| `hardlink-observe` | `sys_linkat` |
| `tcp-connect` | |
| `sock-addr-port` | |
| `sock-mapped-addr` | |
| `sock-reversed-range` | |
| `matchbinaries-in-adapted` | ADAPTED: `sys_unlink` is `sys_unlinkat`, the path is argument 1 |
| `matchargs-string-adapted` | ADAPTED: the same; also v1.7.1 |
| `matchcapabilities-adapted` | ADAPTED: the same |
| `matchnamespacechanges-reset` | the policy and scenario of the amd64 case; the hooks are on syscalls that exist on both architectures; also v1.7.1 |
| `matchcapabilitychanges-reset` | the same; also v1.7.1 |
| `matchbinaries-in-notin-mixed-adapted` | ADAPTED: `sys_unlink` and `sys_open` are `sys_unlinkat` and `sys_openat` |
| `matchpids-adapted` | ADAPTED: `sys_unlink` is `sys_unlinkat` |
| `list-syscalls-tracepoint-adapted` | ADAPTED: the list has `sys_dup3` for `sys_dup2` |
| `matchbinaries-notin-adapted` | ADAPTED: `sys_unlink` is `sys_unlinkat`, the path is argument 1 |
| `matchbinaries-prefix-adapted` | ADAPTED: the same |
| `matchbinaries-postfix-adapted` | ADAPTED: the same |
| `matchnamespaces-adapted` | ADAPTED: the same |
| `matchnamespacechanges-adapted` | ADAPTED: the same, on the first hook; also v1.7.1 |
| `matchcapabilitychanges-adapted` | ADAPTED: the same, on the first hook; also v1.7.1 |
| `syscall-abi-explicit-adapted` | ADAPTED: the list is `arm64/sys_dup`, `arm32/sys_dup2`, and the scenario has a `read` step in place of the 32-bit ones. Number 63 is `dup2` on arm32 and `read` on arm64, and the `read` posts nothing. Also v1.7.1 |
| `tcp-connect-with-selectors` | |
| `lsm-observe` | also v1.7.1 |
| `lsm-sigkill` | also v1.7.1 |
| `lsm-override` | also v1.7.1 |
| `uprobe-observe` | also v1.7.1 |
| `uprobe-sigkill` | also v1.7.1 |
| `uprobe-override-default` | own; Linux 6.18; a uprobe Override with `argError` 7; `uprobeTarget` returns 7 |
| `uprobe-override-regs` | own; Linux 6.18; an Override with `argRegs` `x0=11`, `pc=%x30`; it returns 11 |
| `uprobe-set` | own; Linux 6.18; Set of argument 0 to 20; it returns 41. Also v1.7.1, where the agent reports SET and the function still returns 1 |
| `usdt-observe`, `usdt-matchargs`, `usdt-set` | the arguments of the probes are in arm64 registers and stack slots |
| `usdt-two-inmap`, `usdt-two-matchbinaries`, `uprobe-two-matchbinaries` | each hook keeps its own filters: on arm64 the agent does not use uprobe-multi |
