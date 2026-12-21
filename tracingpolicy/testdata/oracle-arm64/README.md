# Tetragon oracle corpus, arm64 guest

Verdicts of the real Tetragon agent running in an arm64 guest, for the same
kind of policies and scripted workloads as the amd64 corpus in
[`../oracle`](../oracle/README.md), which stays the reference set. The
directory layout and the files of a case (`policy.yaml`, `scenario.yaml`,
`export.json`, `outcomes.json`, `refusal.txt`) are the ones described there.
`TestOracleCorpus` in `tracingpolicy` walks both sets.

## Recording

- Tetragon v1.8.0 and v1.7.1 arm64 tarballs, pinned by digest in
  `internal/harness/tetragonvm/releases.txt`.
- Guest kernel 6.12.121 (ci-kernels `linux/arm64` image), qemu `virt` machine
  under HVF on an arm64 Mac, loopback only, helper steps run as root unless a
  step has a `uid`. The helper runs `openat`, `unlinkat` and `dup3` where the
  amd64 helper runs `open`, `unlink` and `dup2`.
- Command, one case at a time:

      go run ./internal/harness/tetragonvm/cmd/tetragonvm-record -arch arm64 -release v1.8.0 \
          -policy P -scenario S -out scratch -corpus-out tracingpolicy/testdata/oracle-arm64/v1.8.0/CASE

- `function_name` of a syscall hook is `__arm64_sys_<name>`. A syscall list
  gets arm64 numbers, and `syscall_id` carries `"abi":"arm64"`.
- The arm64 guest kernel has no kprobe multi (the agent reports
  `kprobe_multi: false`), so cases that depend on it, such as
  `sock-multi-shared-maps`, are recorded in the amd64 corpus only.
- arm64 has no `open`, `unlink`, `link`, `symlink` or `dup2` system call.
  Policies that hook those need an adapted copy, marked `-adapted`, with a
  comment in the policy that says what changed.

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
| `list-syscalls-tracepoint-adapted` | ADAPTED: the list has `sys_dup3` for `sys_dup2`; the evaluator does not agree yet (it maps list names to x86_64 numbers), see `oracleKnown` |
