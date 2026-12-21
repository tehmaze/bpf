# Tetragon oracle corpus

Verdicts of the real Tetragon agent for TracingPolicies and scripted
workloads, recorded so that the evaluator in `tetragon` can be checked
without a VM. Each case directory `<release>/<case>/` holds:

- `policy.yaml`: the policy the agent loaded.
- `scenario.yaml`: the steps that ran while it was loaded (a scenario of
  `internal/harness/tetragonvm`; the helper is `tvw`, installed as three identical
  copies: `/usr/bin/tvw` "first", `/opt/tvm/other/tvw` "second",
  `/usr/local/sbin/tvw-third` "third").
- `export.json`: the agent's JSON export, reduced to the step processes (and
  processes they started): their `process_exec`, `process_exit`,
  `process_kprobe`, `process_tracepoint`, `process_lsm`, `process_uprobe` and
  `process_usdt` events, in agent order.
- `outcomes.json`: per step the argv, pid, exit status or killing signal, and
  the helper's own report (return value and errno of its syscalls).
- `refusal.txt`: only where the agent refused the policy; the agent's error
  line. `outcomes.json` then has an `error` and no steps.

Events belong to a step by `process.pid`, which `outcomes.json` gives. Every
Go helper reads `/proc/<pid>/cgroup`, `/proc/<pid>/mountinfo` and
`/sys/fs/cgroup/cpu.max` at startup (cgroup-aware GOMAXPROCS), so policies on
`security_file_open` and `sys_openat` also see those opens. In `matchargs-int`
and `return-matchreturnargs` the Go runtime also makes an `openat` whose path
the agent cannot read (`error_arg` "Bad address for basic type"). The `uprobe`
subcommand calls the helper's own `uprobeTarget` function and makes no system
call: it is the target of the uprobe cases, reached by a probe on `/usr/bin/tvw`
at the symbol `...workload.uprobeTarget`. The `uprobe-c` subcommand calls
`uprobeC`, which takes its argument in `rdi` as a C function does; a Go function
has it in `rax`, which `Set` does not write. The `usdt` subcommand passes the
helper's USDT probes, of provider `tvw`: `main`, `unknown_form`,
`unknown_register` and `no_args`, or `other`, or the two places of `twice`. Its
return value is the variable that argument 0 of `main` and `other` points at,
0 unless a `Set` writes it.

## Recording

- Tetragon v1.8.0 (all cases) and v1.7.1 (the subset below), pinned by tarball
  digest in `internal/harness/tetragonvm/releases.txt`.
- Guest kernel 6.12.121 (series 6.12, `internal/harness/vmrun/kernels.txt`), x86_64
  qemu under TCG emulation, loopback only, helper steps run as root unless a
  step has a `uid`. The uprobe cases that write registers use 6.18.67
  (`-kernel 6.18`), because 6.12 has no support for it, and ran under KVM.
- Agent command line as in `internal/harness/tetragonvm/doc.go`, plus the scenario's
  `agent_args`. `--disable-kprobe-multi` is set where a policy has several
  hooks on one function (the agent refuses that with kprobe-multi:
  "can't have multiple instances of same symbol") or an Override on a
  non-syscall function.
- Command, one case at a time, with the export reduced by `-corpus-out`:

      go run ./internal/harness/tetragonvm/cmd/tetragonvm-record -release v1.8.0 \
          -policy P -scenario S -out scratch -corpus-out tetragon/testdata/oracle/v1.8.0/CASE

- `function_name` of a syscall hook is the arch symbol (`__x64_sys_unlink`),
  not the name in the policy.
- `return_action` is `KPROBE_ACTION_POST` on every kprobe event, also on hooks
  without `return`.

### The `current.jsonl` sidecar

Tetragon's export shows a process by its exec: the `ns` and `cap` of a
`process_kprobe` event equal those of the `process_exec` event, however the
thread changed afterwards. For steps that change namespaces or capabilities
(`unshare`, `capset-drop`), the recorder writes `current.jsonl` next to
`export.json`: one JSON object per line with the namespaces and capability
masks the helper read from the hooked thread right after the change. A line
names its event by the `exec_id` of the event's process and the event's
top-level `time`, which are unique per event in these files:

```json
{"exec_id":"...","time":"2026-12-20T16:22:27.46Z","ns":{"uts":{"inum":4026532500,"is_host":false}},"cap_masks":{"permitted":"0x1ff","effective":"0x1ff","inheritable":"0x0"}}
```

`ns` is as in the export and `cap_masks` holds hexadecimal masks. The tests
read the sidecar with `EventSet.ApplyCurrent`, which overlays it on the
event's process. `export.json` itself is byte for byte what the agent wrote,
and `ReadExport` rejects a line with an inline `tvm_current` member. An exec
after the change has no line: the process_exec of the second exec carries the
new namespaces itself. Cases without a state change have no `current.jsonl`.

## Cases

"Own" cases are small policies written for one semantic point. "Example"
cases use Tetragon's own example policy from `tetragon/testdata/tetragon`
as is, unless the notes say ADAPTED. `message:` on a hook tells the events of
several hooks apart.

| Case | Exercises | Notes |
|---|---|---|
| `selector-order-first-match` | own; two selectors both matching one open: the first (Post) decides, the later Sigkill does not run | also v1.7.1 |
| `selector-order-late-kill` | own; a permissive first selector hides a later Sigkill selector | |
| `no-selectors-posts-all` | own; hook without selectors posts every call, any binary | |
| `selectors-none-match` | own; selectors present, none matches, nothing posted | |
| `nopost` | own; NoPost, and `[Sigkill, NoPost]` kills with no event | also v1.7.1 |
| `sigkill-post-order` | own; `[Sigkill, Post]` reports POST, `[Post, Sigkill]` reports SIGKILL | |
| `override-errno` | own; Override with argError -1, -13, -28 on `security_file_open` | `--disable-kprobe-multi`; also v1.7.1 |
| `signal-argsig` | own; Signal with argSig 15 and 10 | SIGUSR1 does not end the Go helper |
| `matchbinaries-in` | own; In on one hook | also v1.7.1 |
| `matchbinaries-notin` | own; NotIn on one hook | |
| `matchbinaries-prefix` | own; Prefix on one hook | |
| `matchbinaries-postfix` | own; Postfix on one hook | |
| `matchbinaries-in-notin-mixed` | own; In and NotIn on two hooks of one policy | kprobe-multi keeps one matchBinaries per selector index: every hook behaves as the last one (NotIn); also v1.7.1 |
| `matchbinaries-mixed-operators` | own; In, NotIn, Prefix and Postfix on four hooks | kprobe-multi: every hook behaves as the last one (Postfix /tvw) |
| `matchbinaries-mixed-operators-no-multi` | own; the same policy | `--disable-kprobe-multi`: each hook keeps its own matchBinaries |
| `followchildren` | own; followChildren on one hook, none on another; helper execs another helper | an exec from the listed binary into another copy posts nothing: the second hook replaces the options of the first; also v1.7.1 |
| `followchildren-no-multi` | the same policy, with `--disable-kprobe-multi` | the first hook follows the exec, the second does not; also v1.7.1 |
| `followchildren-in` | own; In with followChildren on the only hook, the same helpers | the listed binary posts, and so does what it execs; also v1.7.1 |
| `followchildren-notin` | own; the same with NotIn | posts exactly where `followchildren-in` does not; also v1.7.1 |
| `matchargs-int` | own; signed int Equal, NotEqual, LT, GT, Mask on `sys_openat` (negative dirfd, 4294967196 reads as -100) | `--disable-kprobe-multi` |
| `matchargs-string` | own; string Prefix, Postfix, Equal, NotPrefix, NotEqual incl. the empty string | `--disable-kprobe-multi`; also v1.7.1 |
| `matchargs-file` | own; file arg Prefix, Postfix, Equal, NotPrefix, NotPostfix, NotEqual on `security_file_open` | `--disable-kprobe-multi` |
| `sock-addr-port` | own; sock DAddr, NotDAddr, DPort, NotDPort on `tcp_connect` | `--disable-kprobe-multi`; a connect to an unroutable address never reaches `tcp_connect` |
| `sock-mapped-addr` | own; sock DAddr, NotDAddr, SAddr with IPv4, IPv6 and IPv4-mapped networks on `tcp_connect`; connects to `127.0.0.1`, `::ffff:127.0.0.1` and `::1` | an IPv4-mapped address on an IPv6 socket is looked up in the IPv6 networks only (a v4 network never matches it, `NotDAddr` of one always does, `::/0` does, `::ffff:127.0.0.0/104` is a v6 network); `--disable-kprobe-multi`; also v1.7.1 |
| `sock-reversed-range` | own; sock DPort, NotDPort, Protocol, Family and State ranges written from the high end to the low end on `tcp_connect` | the bounds are swapped: `9090:8079` is 8079 to 9090; `--disable-kprobe-multi`; also v1.7.1 |
| `sock-multi-shared-maps` | own; two hooks (`tcp_connect`, `tcp_close`) with a DPort and a DAddr selector each, under kprobe multi | each hook numbers its filter maps from zero in maps the hooks share: the `tcp_connect` hook filters on the port and address of the `tcp_close` hook; also v1.7.1 |
| `matchpids` | own; matchPIDs In and NotIn on pid 1 | `--disable-kprobe-multi` |
| `matchpids-followforks` | own; matchPIDs NotIn 1 with and without followForks and isNamespacePID | followForks never matches: pid 1 is an ancestor of every process; `--disable-kprobe-multi` |
| `matchcapabilities` | own; effective CAP_SYS_ADMIN In and NotIn, root and uid 1000 | `--disable-kprobe-multi`; also v1.7.1 |
| `matchnamespaces` | own; Uts In host_ns, and Uts, Net, Mnt NotIn host_ns after `unshare` | `--disable-kprobe-multi` |
| `matchnamespacechanges` | own; In `[Uts]`, In `[Net, Mnt]`, NotIn `[Uts]`, In `[PidForChildren]`, each hook on its own syscall, steps with and without `unshare`, and an `unshare` followed by an exec | the baseline is the first exec; the hook-time namespaces come from `current.jsonl` (below); also v1.7.1 |
| `matchcapabilitychanges` | own; Effective In `[CAP_SYS_ADMIN]`, Effective NotIn `[CAP_SYS_ADMIN]`, Effective In `[CAP_NET_RAW, CAP_KILL]`, Permitted In `[CAP_SYS_ADMIN]`, each hook on its own syscall, steps with and without `capset-drop` and as uid 1000 | the hook-time capabilities come from `current.jsonl`; also v1.7.1 |
| `matchnamespacechanges-reset` | own; one process changes its namespaces once (`unshare uts`, `unshare uts\|net`) and then makes several hooked calls in one go (`seq`); six hooks, each on its own syscall: In `[Uts]` twice, In `[Net]`, a hook whose first selector has the filter and fails on an argument while a second selector posts, a NoPost hook, and a hook whose arguments never match | the baseline is updated to the current state of every namespace when a call that matched a change is posted, shared by all hooks; see "The baseline of the changes filters"; also v1.7.1 |
| `matchcapabilitychanges-reset` | own; the same with `capset-drop CAP_SYS_ADMIN` and `capset-drop CAP_SYS_ADMIN\|CAP_NET_RAW`; Effective In `[CAP_SYS_ADMIN]`, Permitted In `[CAP_NET_RAW]` | all three sets are updated, not only the one the filter looked at; also v1.7.1 |
| `monitor-mode` | own; `policy-mode: monitor`; Sigkill and Override are reported, not enforced | the events say SIGKILL and OVERRIDE; the opens succeed |
| `return-matchreturnargs` | own; return probes on `sys_openat` with matchReturnArgs Equal -2, GT 0, and matchArgs plus LT 0 | `--disable-kprobe-multi`; also v1.7.1 |
| `ratelimit-global` | own; Post with `rateLimit: 1m`, `rateLimitScope: global` | note only: no event was suppressed; also v1.7.1 |
| `filename_monitoring-adapted` | example `filename_monitoring.yaml`; return probes on `security_file_permission` and `security_mmap_file` | ADAPTED: `security_path_truncate` hook removed (6.12 guest has no `security_path_*`) |
| `filename_monitoring_filtered-adapted` | example `filename_monitoring_filtered.yaml` | ADAPTED: same removal |
| `write` | example `write.yaml` (sys_write on fd 1, matchPIDs NotIn 1 followForks isNamespacePID) | no kprobe event for any step (see `matchpids-followforks`) |
| `sys_setuid` | example `sys_setuid.yaml` | the uid-1000 step also has the driver's own setuid(1000) event, binary `/test` |
| `sys_mount` | example `sys_mount.yaml` | |
| `sys_ptrace` | example `sys_ptrace.yaml` (arg index 2) | two events for the attach and detach of the child |
| `hardlink-observe` | example `hardlink-observe.yaml` | `link` fails with EXDEV (rootfs to tmpfs); the call is observed |
| `symlink-observe` | example `symlink-observe.yaml` | |
| `openat_write` | example `openat_write.yaml` (return probe, Mask on flags, GT 0 on the return value) | |
| `list-syscalls-tracepoint` | example `list-syscalls-tracepoint.yaml` as is: InMap `list:` on a raw_syscalls `uint64` arg | REFUSED by the agent, see `refusal.txt`; also v1.7.1 |
| `list-syscalls-tracepoint-adapted` | the same with the arg typed `syscall64`, matchArgs index 0, and a matchBinaries | ADAPTED; `process_tracepoint` events with `syscall_id` |
| `syscall-abi-bare-names` | own; InMap `list:` of `sys_dup`, `sys_dup2` on a `syscall64` arg; dup and dup2 through the 64-bit ABI and through `int 0x80` (`dup-i386`, `dup2-i386`) | a name without ABI is a call of the default ABI: only the x64 calls post; also v1.7.1 |
| `syscall-abi-explicit` | own; the list `x64/sys_dup`, `i386/sys_dup2`, the same steps | dup of x64 and dup2 of i386 post; also v1.7.1 |
| `syscall-i386-equal` | own; Equal `2147483711` (63 with bit 31) on a `syscall64` arg, the same steps | only dup2 of i386 posts: the id the filter reads has bit 31 set, the export shows `id` 63, `abi` i386; also v1.7.1 |
| `syscall-i386-greater` | own; GreaterThan `2147483648`, the same steps | both calls of i386 post, none of x64; also v1.7.1 |
| `syscall-i386-inmap` | own; InMap `2147483711`, the same steps | only dup2 of i386 posts; also v1.7.1 |
| `tracepoint-long-auto` | own; raw_syscalls `sys_enter` arg index 4 without a type, Equal `32`, `33` | the sensor types the arg from the field: `long_arg`; dup and dup2 post; also v1.7.1 |
| `tcp-connect` | example `tcp-connect.yaml` (`tcp_connect`, `tcp_close`, `tcp_sendmsg`) | |
| `tcp-connect-with-selectors` | example `tcp-connect-with-selectors.yaml` (DAddr 127.0.0.1/8 and 192.168.0.0/16) | |
| `tcp-connect-only-local-addrs-adapted` | example `tcp-connect-only-local-addrs.yaml` with Sigkill | ADAPTED: binary `/usr/bin/tvw`, excluded range 127.0.0.1/32 (the guest has only the loopback); `--disable-kprobe-multi`; also v1.7.1 |
| `sys_clock_settime` | example `sys_clock_settime.yaml` (two matchPIDs NotIn entries with followForks) | no kprobe event for any step |
| `lsm-observe` | own; `lsmhooks` `file_open`, matchBinaries In `/usr/bin/tvw`, matchArgs file Prefix; an open under the watched prefix is posted, another is left alone | `process_lsm` event, `function_name` `file_open`, action POST; also v1.7.1 |
| `lsm-sigkill` | own; the same hook with a Sigkill action | the watched open is killed (SIGKILL), the other survives; action SIGKILL; also v1.7.1 |
| `lsm-override` | own; the same hook with an Override `argError: -1` | the watched open returns EPERM (the LSM hook returns the error), the other succeeds; action OVERRIDE; enforced on both releases; also v1.7.1 |
| `uprobe-observe` | own; `uprobes` on `/usr/bin/tvw` at the helper's `uprobeTarget` symbol, no selectors; the call-target step is observed, an unrelated open is not | `process_uprobe` event, top-level `path` and `symbol`, action POST; also v1.7.1 |
| `uprobe-sigkill` | own; the same uprobe with a Sigkill action; the step holds open so the signal lands | the call-target step is killed (SIGKILL); action SIGKILL; also v1.7.1 |
| `uprobe-override-default` | own; Linux 6.18; a uprobe Override with `argError` 7 | `uprobeTarget` returns 7; action OVERRIDE |
| `uprobe-override-regs` | own; Linux 6.18; an Override with `argRegs` `rax=11`, `rip=(%rsp)`, `rsp=8%rsp` | `uprobeTarget` returns 11; also v1.7.1 |
| `uprobe-override-all-regs` | own; the same, and it writes the other 14 general registers with their own values | the same: the kernel accepts a write to each of them |
| `uprobe-set` | own; Linux 6.18; Set of argument 0 of `uprobeC` to 20 | it returns 41. Also v1.7.1, where the agent reports SET and the function still returns 1 |
| `usdt-observe` | own; `usdts` on `tvw:main` with an `int32`, an `int32` and an `int64` argument; a step passes it, one passes `other`, one makes no probe | one `process_usdt` event with `path`, `provider`, `name` and the values; also v1.7.1 |
| `usdt-matchargs` | own; Equal on argument 1 | the equal value is posted; also v1.7.1 |
| `usdt-matchbinaries` | own; `tvw:main` with matchBinaries In one of the two helper copies | only that copy is posted; also v1.7.1 |
| `usdt-string`, `usdt-two-strings` | own; one and two `string` arguments | the string is in the event; v1.7.1 takes one and refuses two |
| `usdt-auto` | own; arguments without a type | the policy loads and the event has no arguments; also v1.7.1 |
| `usdt-sigkill` | own; Sigkill on a matched value | the matched step is killed; also v1.7.1 |
| `usdt-override` | own; Override | the event has action OVERRIDE and nothing changes; also v1.7.1 |
| `usdt-set` | own; Set on argument 0, a pointer to the variable the helper returns | the helper returns the value; the event has the one from before; also v1.7.1 |
| `usdt-set-second` | own; two Set actions, the second with an `argIndex` past the end | the policy loads and the first Set works; also v1.7.1 |
| `usdt-set-register` | own; Set on an argument in a register | refused; also v1.7.1 |
| `usdt-set-index-past-end` | own; Set with `argIndex` past the args of the policy | refused |
| `usdt-index-past-end`, `usdt-no-args-index` | own; an index equal to the number of arguments of the probe | v1.8.0 refuses the policy, v1.7.1 loads it and reads 0 |
| `usdt-unknown-form` | own; an argument in a form the agent does not know | it is read as 0; also v1.7.1 |
| `usdt-unknown-register`, `usdt-unknown-register-after` | own; the last argument the agent counts, and one after an unknown register | the first is read, the second is refused; also v1.7.1 |
| `usdt-twice` | own; a probe at two places | an event for each place; on v1.7.1 the second event lists the arguments again, as 0 |
| `usdt-geturl` | own; GetUrl | refused; also v1.7.1 |
| `usdt-returnargs` | own; matchReturnArgs, which a USDT probe does not have | the filter is ignored; also v1.7.1 |
| `usdt-two-inmap`, `usdt-two-matchbinaries` | own; two probes whose filters have the same map ID, with uprobe-multi | the filter of the first probe has the values of the second; also v1.7.1 |
| `usdt-two-inmap-no-multi`, `usdt-two-matchbinaries-no-multi` | own; the same with `disable-uprobe-multi` | each probe keeps its own; also v1.7.1 |
| `usdt-two-string-filters` | own; two probes with a string filter each | v1.8.0 keeps them apart; on v1.7.1 one can replace the other |
| `uprobe-two-matchbinaries`, `uprobe-two-matchbinaries-no-multi` | own; two uprobes with matchBinaries, with and without uprobe-multi | as for USDT probes; also v1.7.1 |
| `inmap-multi-shared-maps` | own; two kprobes with InMap | the filter of the first kprobe has the values of the second; also v1.7.1 |

Not recorded: the Override examples on `sys_*` (`hardlink-override.yaml`,
`symlink-override.yaml`), which the agent refuses on this kernel (no
`bpf_override_return`), and every example that needs `security_path_*`
functions.

## The baseline of the changes filters

`matchNamespaceChanges` and `matchCapabilityChanges` compare the process with
a baseline that starts as the state at its first exec. The `*-reset` cases
show that the agent replaces the baseline when a call is posted after one of
these filters saw a change, identically in v1.7.1 and v1.8.0 and on both
architectures (the eight steps of each case post the same events everywhere):

- The baseline belongs to the process. After a hook posted a change, no hook
  of the policy posts that change again (`same-hook-repeated`,
  `other-hook-after-match`).
- The whole state is replaced: all namespace types, and all three capability
  sets. After `unshare uts|net` and a posted Uts change, an In `[Net]` hook
  stays silent, and after a posted change of the effective set, a hook on the
  permitted set stays silent (`both-changed-first-hook-a` and `-c`).
- The call has to be posted. A NoPost call (`match-with-nopost`) and a call
  whose arguments no selector accepts (`match-without-event`) leave the
  baseline alone.
- The mark is made by any selector of the hook whose process filters reached
  the changes filter, and a later failure does not clear it: a selector with
  the filter that fails on an argument still updates the baseline when
  another selector of the hook posts the call (`match-in-failed-selector`).
- A further change after the update is reported against the new baseline.
  The recordings do not hold one; the unit tests and the agent's code do.

The guest helper has `seq` to run several calls in one process after a single
`unshare` or `capset-drop`, so the hook-time state in `current.jsonl` is the
same for all calls of a step. `TestOracleChangesReset` replays the calls of
each step in order in one `Session` and compares the hooks that post with the
agent's events; without a session the evaluator posts the later calls too.

## What the agent decided that differs from the documentation

- A matchBinaries operator is shared by all hooks of one policy: with In and
  NotIn, or Prefix and Postfix, on different hooks, the later hook's operator
  applies to all of them.
- `followChildren` is shared in the same way. In `followchildren` the second hook
  has no `followChildren`, and that switches it off for the first hook too. With
  `--disable-kprobe-multi` the same policy follows.
- The agent refuses a syscall list InMap on a tracepoint arg that is not
  typed `syscall64`.
- `rateLimit` with `rateLimitScope: global` posted every event.

## Calls the agent did not post

`TestOracleCorpus` starts from the agent's events. `TestOracleSilence` starts
from the calls: for each step it builds the kernel-side events of the calls
the helper made (a table in `oracle_synth_test.go` maps each subcommand to the
kernel functions and tracepoints it reaches and the argument values there,
plus the Go runtime's own startup opens and the final write of the report),
evaluates them against every hook of the policy, and compares with the export.
No extra files are needed; the expectation is the export itself.

- A synthesized event the agent has no event for (same pid, binary, function,
  argument values, return value and `message`) must not be posted. One it has
  an event for must be posted with the same action, as often as the agent
  posted it.
- A step ended by SIGKILL or SIGTERM needs a verdict that sends the signal,
  and the other way round. A call that failed with the errno of an Override in
  the policy needs a verdict with Override and that errno. Calls after the one
  that kills are not synthesized.
- Hooks the table cannot make an event for are skipped and logged. Calls the
  table does not know (reads of the helper binary at exec, the permission
  checks of the runtime's reads and of the stdout write, `security_path_*`)
  are not checked; the log counts the agent events with no synthesized
  counterpart.

`silentKnown` in `oracle_silent_test.go` lists cases where the evaluator posts
what the agent did not.
