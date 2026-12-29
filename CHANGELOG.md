# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project intends to follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.8.0] - 2026-12-29

### Changed

- The `seccomp` system call tables and uapi constants come from Linux 7.4
  instead of 6.12. Policies can name the calls of 6.13 to 7.4, and Docker and
  OCI profiles that allow them now allow them. `PER_HPUX`, which 7.4 no longer
  defines, is gone.
- `@mount` holds `open_tree_attr`, `@xattr` the `*xattrat` calls, `@chroot`
  `fchroot` and `@process` `rseq_slice_yield`. The `internet-facing-daemon`
  and `ssh-shell-*` baselines now deny `open_tree_attr` with the rest of
  `@mount`, so their digests change.
- `runtime-default` allows `setxattrat`, `getxattrat`, `listxattrat` and
  `removexattrat`, as containerd's profile does, so its digest changes. Update
  any pinned digest of it and of the baselines above.
- **Warning:** with `seccomp.UnknownSyscallsNotInTable` and a default action
  that allows, the 11 calls of Linux 6.13 to 7.4 used to fail with ENOSYS and
  are now allowed unless a rule covers them.

## [0.7.0] - 2026-12-28

### Added

- `bpf-verify -map NAME=ENTRIES` sizes maps that the object leaves to the
  loader. Perf event arrays get the CPU count, and other unsized maps except
  arrays get a stand-in size.
- `ebpf/verifier` judges programs that call `bpf_task_pt_regs` (Linux 5.15 and
  later).
- `ebpf/verifier` judges `tp_btf` programs from Linux 5.10.
- `ebpf/verifier` judges programs that use a cgroup array with
  `bpf_current_task_under_cgroup` or `bpf_skb_under_cgroup`, and `maps.New`
  makes such a map.
- `docs/verifier.md` compares public tools with real kernels and lists what
  stays unverified.

### Fixed

- `ebpf/verifier` refuses the packet loads that Linux 7.1 and 7.2 refuse.
- `ebpf/verifier` no longer accepts some `may_goto` loops and nested `bpf_loop`
  calls that the kernel refuses. Some of them are now reported unverified.
- From Linux 7.4, a program whose counted loop fails with the counter ranges
  the kernel gives it is reported unverified instead of accepted.
- From Linux 7.1, `ebpf/verifier` refuses an access through a map value,
  memory or packet pointer whose offset may be below its start, as the kernel
  does.
- `ebpf/object` loads subprograms with hidden or internal visibility as static
  functions, as libbpf does.

## [0.6.0] - 2026-12-27

### Added

- `policy.Marshal` writes a `seccomp.Policy` as a policy document, using the
  built-in groups.
- `bpf-seccomp fmt` formats policy files (`-l`, `-w`, `-d`).
- `bpf-seccomp import` writes a policy from an OCI, Docker or Security Profiles
  Operator profile.
- Builtin `runtime-default`: containerd's RuntimeDefault profile as a policy
  that others can extend.

### Fixed

- A socket or SysV IPC rule scoped away from i386 no longer applies there
  through `socketcall` or `ipc`, in policy compilation and `seccomp.Stack`.
- `bpf-seccomp check` reports kernel system calls that the compiler's tables
  (Linux 6.12) cannot name, such as the 6.13 xattr calls.

## [0.5.0] - 2026-12-27

### Added

- `seccomp`: `CompileOptions.Features` compiles a filter for what a kernel has
  rather than for its release, and `seccomp/kernelset` makes one from a
  distribution kernel profile.
- Policies take `target.profile`, such as `rhel-9.4`, and `bpf-seccomp` takes
  `-profile`. The profile also picks that distribution's systemd release and
  build.
- `bpf-seccomp check` compares a policy or compiled profile with the host:
  system calls our tables don't know, rules the host's libseccomp drops,
  missing actions and flags, and whether a filter is in force.
- `lint` notes that deny lists pass system calls our tables don't know (SP2012),
  and warns about rule names the target profile's libseccomp cannot resolve
  (SP2013).

## [0.4.0] - 2026-12-27

### Added

- `bpf-verify`: a command that says for every program of a BPF object whether
  the verifier of a kernel accepts it, for mainline releases and distribution
  profiles, as text or JSON.
- `bpf-verify -btf` judges programs that need the kernel's BTF, and warns when
  the file looks like that of another kernel.
- `bpf-verify -set` sets global variables before the check, and `-log` prints
  the verifier's walk.
- `bpf-verify -attach` gives a program the function, hook or iterator that its
  loader chooses at run time.
- `bpf-verify` judges a program for a kernel without `bpf_probe_read_kernel` as
  libbpf and cilium/ebpf load it, and says which helpers were replaced.
- Releases have `bpf-verify` binaries next to `bpf-seccomp`.
- The documentation site covers `ebpf/object`, `ebpf/verifier` with
  `bpf-verify`, and Tetragon with `bpf-tracing`.
- `ebpf/verifier`: `ErrNeedKernelBTF` and `ErrNeedAttachTarget` name the input
  that an unjudged program lacks.
- Linux 7.4 kernel tables and profiles. `bpf-verify` judges for 7.4 by
  default.
- `ebpf/verifier` follows Linux 7.4: 2048 bytes of stack on x86_64 and arm64
  (512 with `bpf_clone_redirect`), and it reports callx and unwinding as
  unverified.

### Fixed

- `ebpf/verifier` on Linux 7.4 refuses packet memory where the program may not
  write packets, and accepts pointer-to-number ALU ops, `bpf_kptr_xchg` of a
  held possibly-NULL pointer and unused function addresses.
- `ebpf`: the interpreter gives a frame 2048 bytes of stack where the verifier
  does, and `bpf_dynptr_copy` returns -E2BIG for an oversized copy on Linux
  6.18, as 6.18.70 does.
- `ebpf/verifier`: `Checker` no longer panics on a program whose object has a
  map that the interpreter cannot build.
- `ebpf/verifier` and `ebpf.New` refuse an instruction with a value in a field
  it does not use, such as an exit with a source register, as the kernel does.
- `bpf-seccomp compile -to systemd` no longer writes `MemoryDenyWriteExecute=`
  for systemd 254, which installs no filter for it on Linux 6.3 and later. Such
  a policy fails with SP1040, as for 255 and later.

## [0.3.0] - 2026-12-26

### Added

- `seccomp`: `EquivalentStack` compares two stacks of filters, as the kernel
  runs them, and returns an input on which they differ.
- `seccomp`: `DecompilePaths` and `DecompileMemory` bound the paths and the
  symbolic state `Decompile` and `Equivalent` hold, next to `DecompileBudget`;
  a filter that exceeds one fails with `ErrDecompileBudget` that names it.
- `seccomp`: `ParseOCIStrict` parses an OCI profile but rejects unknown,
  duplicate and wrongly cased keys, null, wrongly typed or out-of-range values
  and empty `names`, naming the JSON path.
- `seccomp`: `SystemdOptions.Build` selects the group tables of a distribution
  build of systemd, `el9` (RHEL 9 and clones) or `el10` (RHEL 10 and clones).
  `SystemdBuilds` lists the builds of a release.
- `seccomp`: `ParseSystemdGroups` reads the output of `systemd-analyze
  syscall-filter`, and `SystemdOptions.GroupTable` uses those groups in place
  of the built-in tables, for a host whose systemd is patched.
- `seccomp`: every systemd release from 245 to 262 has a group table, each
  checked against the filters of a running systemd of that release.
- `bpf-seccomp`: `compile -to systemd` takes `-systemd-groups FILE` and
  `-systemd-build NAME`; `seccomp/policy` has the same options on
  `SystemdOptions`. `-systemd-groups host` asks the systemd of the machine,
  and a compile with neither flag notes that the built-in groups are in use.
- `seccomp`: `Policy.Evaluator` prepares a policy for allocation-free repeated
  evaluation. `Evaluator.Evaluate` returns a `Decision` that names the rule,
  default, bad-architecture or unknown-syscall answer that decided the call.
- `seccomp`: `Arch.Data` builds the `Data` of a call, with the audit
  architecture of the ABI.
- `seccomp`: `Equivalent` decides whether two seccomp programs return the same
  verdict for every input and returns a distinguishing `Data` when they do not.
- `seccomp`: `DecompileError` is the error for a program `Decompile` cannot
  express. It names the instruction (`PC`, or -1) and wraps `ErrNotRepresentable`.
- `seccomp`: `SyscallTable` holds per-architecture syscall tables as a value.
  `CompileOptions.Syscalls` and `DecompileSyscalls` select it for compiling,
  evaluating and decompiling.
- `seccomp`: `UnknownSyscallsNotInTable` fails every syscall number without a
  table entry, for any default action.
- `seccomp`: `CompileOptions.UnresolvedSyscalls` can turn a rule with an
  unknown syscall name into an `UnresolvedSyscallError`.
- `seccomp`: `SystemdBehaviorOf` returns what each pinned systemd release does
  with the seccomp directives as data.
- `seccomp`: `Policy.CompileReport` returns the compiled program with a
  `Report` of the layout, skipped, duplicate and shadowed rules, rules the
  unknown-syscall stub overrides, and the number ranges answered as unknown.
- `ebpf/object`: reads clang `.o` files and cilium/ebpf-style objects into
  programs, maps, global data and relocations, and builds VMs from them.
- `ebpf/object`: `WithTargetBTF` resolves CO-RE relocations against a kernel's
  BTF; `WithFuncs`, `WithCPUs`, `WithVMOptions` and `KernelKsyms` bind the
  rest of what a program needs.
- `ebpf/object`: `WithSharedMaps` shares maps between collections by name,
  checked against each map's definition.
- `ebpf/object`: `WithSectionPrefixes` types programs in sections named after
  a known one, such as `tc/entry` or `xdp/tail`, as cilium/ebpf does.
- `ebpf/object`: accepts section names with a leading `?` and marks those
  programs as not loaded automatically.
- `ebpf/object`: set global variables, `.rodata` included, before load with
  `VariableSpec.Set`.
- `ebpf/object`: relocates `__arena` global variables into the object's arena
  map.
- `ebpf/btf`: reads BTF types, function info and line info.
- `ebpf/ciliumebpf` (separate module): converts cilium/ebpf instructions and
  collection specs to and from this module's types.
- `ebpf/maps`: LRU, per-CPU, LPM trie, ring buffer, perf event array, queue,
  stack, bloom filter, stack trace, task storage, cgroup storage, socket
  storage, and array and hash of maps.
- `ebpf/maps`: arrays can be frozen, and `ebpf/object` freezes read-only data,
  so that `ebpf/verifier` knows the values a program loads from `.rodata`.
- `ebpf/maps`: maps keep their flags, so a program can no longer store into a
  map with `BPF_F_RDONLY_PROG`, such as `.rodata`, or load from one with
  `BPF_F_WRONLY_PROG`. `New` refuses these flags for a value with a spin
  lock, a timer or a kptr. A map of maps refuses an inner map whose flags
  differ from the template's.
- `ebpf/maps`: updates leave a value's `struct bpf_spin_lock` alone and accept
  `BPF_F_LOCK`; `LookupElem` gives user space a copy with the lock cleared.
- `ebpf/ctx`: XDP, skb (also for LWT programs), kprobe, tracepoint, raw
  tracepoint, perf event and fentry/fexit contexts, and kernel memory modelled
  from BTF.
- `ebpf/ctx`: layouts for the cgroup device, sysctl and sockopt contexts.
- `ebpf/ctx`: context layouts for the socket program types.
- `ebpf/ctx`: sk_skb programs may write `priority` and `tc_index`, as the
  kernel allows.
- `ebpf/ctx`: the sk_msg, sk_reuseport and sock_ops contexts have their socket
  and packet pointers, and sock_ops programs may store to `reply` and
  `sk_txhash`. `ebpf/verifier` judges what a program does with them.
- `ebpf/ctx`: the socket program contexts take the byte and half-word loads
  the kernel takes, and 8-byte loads of the sk_skb control buffer.
- `ebpf/ctx`: the sk_lookup context has `ingress_ifindex`, sock_ops has
  `skb_tcp_flags`, and the sk_skb context has its socket fields (addresses,
  ports, `napi_id`, `family` and the GSO fields).
- Run cgroup device, sysctl and sockopt programs: `ctx.CgroupDevice`,
  `ctx.Sysctl`, `ctx.Sockopt` and the `bpf_sysctl_*` helpers.
- `bpf_strtol` and `bpf_strtoul` follow the target kernel: before Linux 6.1
  they are for sysctl programs only and leave the result alone on an error.
- `ebpf/ctx`: fentry, fexit and LSM contexts take narrow loads at the start
  of an argument slot, and LSM contexts take stores, where the kernel does.
- `ebpf`: loads through BTF pointers in tracing, LSM and struct_ops programs
  read 0 for NULL and unmapped addresses, as the kernel's probe loads do.
- `ebpf/ctx`: `NewTracingFunc` builds an fentry, fexit, fmod_ret or LSM
  context from the BTF prototype of the attached function, with its return
  value.
- `ebpf`: kfuncs by name, ksyms and externs, and helpers for tracing, task
  storage, stack traces and IMA; `HelperSet.Lookup` and `KfuncSet.Lookup`.
- `ebpf`: socket lookup helpers over a socket table in `ctx.Env.Sockets`, the
  string helpers `strncmp`, `snprintf`, `strtol` and `strtoul`, spin locks,
  `get_local_storage` and `ktime_get_coarse_ns`.
- `ebpf`: packet metadata helpers with network devices and a netns cookie in
  `ctx.Env`, `get_retval` and `set_retval`, socket storage, dynptrs, and
  `d_path`, `get_task_stack`, `find_vma` and `copy_from_user_task` over
  per-task stacks, memory and memory maps in `ctx.Task`.
- `ebpf`: the packet helpers of Cilium's tc and XDP datapath (checksum
  replace, tunnel key, redirect, change tail and type, XDP load bytes and
  buffer length).
- `ebpf`: `bpf_fib_lookup`, `bpf_redirect_neigh` and `bpf_redirect_peer`,
  over routes, neighbours and device settings in `ctx.Env`.
- `ebpf`: `bpf_skb_adjust_room`, `bpf_skb_change_proto` and the tunnel option
  helpers, with tunnel options on `ctx.TunnelKey`.
- `ebpf`: cgroup sock_addr and cgroup sock programs run on `ctx.SockAddr` and
  `ctx.CgroupSock`, and `bpf_sk_assign` works at tc ingress.
- `ebpf`: kptr fields in map values, `bpf_kptr_xchg`, and the
  `bpf_task_acquire`, `bpf_task_release` and `bpf_task_from_pid` kfuncs; a run
  that ends holding a reference fails.
- `ebpf`: iterator programs run on a `ctx.Iter` through `VM.RunIter`, with
  `bpf_seq_printf` and the `bpf_sock_destroy` kfunc.
- `ebpf`: runs the dynptr kfuncs (`bpf_dynptr_from_skb`, `bpf_dynptr_slice`,
  `bpf_dynptr_adjust`, `bpf_dynptr_copy` and others), gated by `WithKernel`;
  `KfuncSince` names the release that added one.
- `ebpf`: runs `bpf_cpumask_create`, `bpf_cpumask_acquire`,
  `bpf_cpumask_release`, `bpf_cpumask_set_cpu` and `bpf_cpumask_test_cpu`.
- `ebpf`: `bpf_kallsyms_lookup_name` looks symbols up in the table of
  `WithKsyms`.
- `ebpf`: the `bpf_timer` helpers; map values can hold a `struct bpf_timer`,
  and `WithTimers` with `Timers.Advance` fires due callbacks on the host's
  schedule.
- `ebpf`: XDP, tc and socket filter programs give the same results in the
  interpreter as `BPF_PROG_TEST_RUN` on Linux 4.19 to 7.3.
- `ebpf/verifier`: a tracking verifier that judges programs as a chosen
  kernel release would, with its agreement against 13 kernels published.
- `ebpf/verifier`: judges socket filter, tc, XDP, cgroup, kprobe, tracepoint,
  raw tracepoint (also writable), perf event, flow dissector and LWT programs,
  checks global functions on their own from their BTF, and refuses helpers
  that the program type may not call. `MapSpec.Frozen` and `MapSpec.Value`
  let it check snprintf and strncmp calls whose strings live in read-only
  maps.
- `ebpf/verifier`: follows socket pointers from `__sk_buff.sk` through
  `bpf_sk_fullsock`, `bpf_tcp_sock` and `bpf_get_listener_sock`, and tracks
  the references that socket lookups and ring buffer reservations take,
  rejecting programs that leak or misuse them.
- `ebpf/verifier`: judges open-coded numeric iterators and the `bpf_strnstr`,
  `bpf_strncasestr` and `bpf_copy_from_user_str` kfuncs; `Program.Externs`
  names the kfuncs a program calls, and `ebpf.New` passes them on.
- `ebpf/verifier`: judges `sk_storage_get`, `sk_storage_delete`,
  `get_netns_cookie`, `check_mtu`, `set_retval`, `get_retval`, `csum_update`,
  `skb_load_bytes_relative` and `xdp_store_bytes`.
- `ebpf/verifier`: judges cgroup device, sysctl and sockopt programs.
- `ebpf/verifier`: judges sk_skb, sk_msg, sk_reuseport, sk_lookup and sock_ops
  programs.
- `ebpf/verifier`: judges fentry, fexit and LSM programs given the attach
  target (`Program.AttachTo`) and the kernel's BTF (`WithKernelBTF`).
- `ebpf/verifier`: judges the sysctl helpers in cgroup sysctl programs, and
  `bpf_strtol` and `bpf_strtoul` there and, from Linux 6.1, in the other
  program types that may call them.
- `ebpf/verifier`: judges the dynptr kfuncs (`bpf_dynptr_from_skb`,
  `bpf_dynptr_from_xdp`, `bpf_dynptr_slice`, `bpf_dynptr_adjust`,
  `bpf_dynptr_clone`, `bpf_dynptr_copy` and others) per release, stores over
  dynptr stack slots, and the end of a dynptr's slices.
- `ebpf/verifier`: judges syscall programs: context access, the context
  passed to helpers and kfuncs, and the `bpf_sys_bpf`, `bpf_sys_close`,
  `bpf_btf_find_by_name_kind` and `bpf_kallsyms_lookup_name` helpers. `Result.CtxSize` gives the smallest
  context buffer such a program may run with.
- `ebpf/verifier`: judges `bpf_fib_lookup`, `bpf_xdp_get_buff_len`,
  `bpf_xdp_load_bytes`, `bpf_redirect_peer`, `bpf_redirect_neigh`,
  `bpf_sk_assign` and the `bpf_skb_get_tunnel_opt` and
  `bpf_skb_set_tunnel_opt` helpers.
- `ebpf/verifier`: judges the kfuncs that take and release task, cgroup and
  cpumask references, and programs that use maps with kptrs as long as they
  leave the kptr fields alone (`MapSpec.Kptrs`).
- `ebpf/verifier`: leaves a program unjudged when its func_info does not
  cover every function.
- `ebpf/verifier`: judges `gotox` through jump tables from Linux 6.19
  (`MapSpec.JumpTable`), and lookups in maps of maps and the inner maps they
  return.
- `ebpf/verifier`: judges loads through BTF pointers and narrow argument
  loads in fentry, fexit and LSM programs.
- `ebpf/verifier`: a load through `mmap_file`'s first argument needs a null
  check from Linux 7.0.
- `ebpf/verifier`: negation keeps its bounds only from Linux 6.18, as the
  kernel does.
- `ebpf/verifier`: `bpf_ringbuf_submit` and `bpf_ringbuf_discard` take only
  memory that `bpf_ringbuf_reserve` returned.
- `ebpf/verifier`: judges calls of more helpers in fentry, fexit and LSM
  programs, checked against each release's helper probes.
- `ebpf/verifier`: judges `bpf_skc_to_tcp_sock` and
  `bpf_skc_to_tcp_request_sock`, and `bpf_sk_release` of their result.
- `ebpf/verifier`: judges the dynptr helpers: `bpf_dynptr_from_mem`, the ring
  buffer dynptr helpers, and `bpf_dynptr_read`, `_write` and `_data`.
- `ebpf/verifier`: packet pointers go stale after a call of a global function
  that changes packet data, or after a tail call from a subprogram, on every
  release.
- `ebpf/verifier`: judges LD_ABS and LD_IND in subprograms, following the path
  where a failed load returns 0 to the caller.
- `ebpf/verifier`: judges programs that call `bpf_loop`, checking every
  callback iteration as Linux 6.6 and later do.
- `ebpf/verifier`: compares only the values and stack slots a check relies on,
  so large programs such as Cilium's and Tetragon's verify within the
  instruction limit.
- `ebpf/verifier`: judges `bpf_get_local_storage`, `bpf_spin_lock` and
  `bpf_spin_unlock`; `MapSpec.HasSpinLock` and `MapSpec.SpinLockOff` give the
  lock's place in the map value.
- `ebpf/verifier`: checks global functions that take pointers to memory.
- `ebpf/verifier`: judges loads and stores of any size and offset in the
  context of syscall programs.
- `ebpf/verifier`: judges programs that use `bpf_timer`, including their
  callbacks; `MapSpec.HasTimer` and `MapSpec.TimerOff` give the timer's place
  in the map value.
- `ebpf/verifier`: judges programs that use kptr fields and `bpf_kptr_xchg`.
- `ebpf/verifier`: judges `bpf_task_acquire` and `bpf_cgroup_acquire` on a
  pointer loaded from a kptr field and on the current task.
- `ebpf/verifier`: judges per-CPU kernel variables through `bpf_this_cpu_ptr`
  and `bpf_per_cpu_ptr`.
- `ebpf/verifier`: judges tail calls in fentry, fexit and LSM programs.
- `ebpf/verifier`: judges `bpf_get_stackid`, `bpf_get_stack`,
  `bpf_perf_event_output` and `bpf_loop` in fentry, fexit and LSM programs.
- `ebpf/verifier`: judges `bpf_strnstr`, `bpf_strncasestr` and the number
  iterator in fentry, fexit and LSM programs.
- `ebpf/verifier`: skips a call guarded by a test for a weak kfunc the kernel
  BTF lacks.
- `ebpf/verifier`: judges `fmod_ret` programs, `bpf_get_current_task_btf` with
  task storage, and `bpf_get_func_ret`, `bpf_get_func_arg` and
  `bpf_get_func_arg_cnt`.
- `ebpf/verifier`: judges pointers to kernel objects moved by a constant, and
  `bpf_ima_file_hash` and `bpf_ima_inode_hash`.
- `ebpf/verifier`: judges `iter/` programs for `bpf_prog`, `bpf_map`,
  `bpf_link` and `task`, and the `bpf_iter_task_vma` kfuncs from Linux 6.12.
- `ebpf/verifier`: judges loops closed by a conditional jump's fall-through
  from Linux 5.4, and `bpf_loop` callbacks on Linux 6.1.
- `ebpf`: `WithVerifier` makes `New` run a tracking verifier such as
  `verifier.New()`; programs it cannot judge still load, and `VM.Unverified`
  says why. Those include cgroup socket and socket address programs whose
  attach type is not known and decides the verdict. A verified syscall program
  refuses to run with a context shorter than it needs.
- `docs/verifier.md` says what the verdicts of `ebpf/verifier` mean, what to
  supply, and how they compare with real kernels.
- `ebpf`: `WithLoadInfo` gives the verifier a program's attach type, flags,
  license, BTF and func_info, so that it checks global functions on their own
  as the kernel does. `ebpf/object` passes them for every program, with the
  program type.
- The Tetragon TracingPolicy layer, `bpf-tracing` and their schemas are a
  separate module, `github.com/tehmaze/bpf/tetragon`, with its own changelog
  in `tetragon/CHANGELOG.md`.
- `kernel`: a `Feature` category for kernel behaviour that a release
  introduced, starting with uprobe register writes.
- `kernel/symbols`: `BuildProfile` builds a kernel profile from a kernel's raw
  tracefs files, with a format version and the kprobe blacklist.
- `kernel`: `Mainline` knows which helpers each program type may call, from the
  recorded mainline profiles.
- `kernel`: `FeatureBPFLSM` (the BPF LSM is active) and
  `FeatureMainlineTracepointFields` (tracepoint fields have the positions they
  have on mainline), recorded in every kernel profile.
- `kernel`: the feature profile `oracle-10-uek8`, the UEK 8 kernel of Oracle
  Linux 10.
- `kernel`: feature profiles of three arm64 kernels: `oracle-9-uek8-arm64`,
  `mainline-6.12-arm64` and `mainline-6.18-arm64`. `Mainline` describes x86_64
  and says so.
- `kernel/symbols`: recorded profiles for CentOS Stream 9 and for the UEK8
  kernels of Oracle Linux 9 and 10 (x86_64, and arm64 for Oracle Linux 9).
  `Profile.Modules` lists the modules a profile covers.

### Changed

- The module download no longer includes test data.
- `ebpf`: `Verify` is renamed `Validate`, as in `cbpf`; the kernel-style
  check is `ebpf/verifier`.
- `ebpf`: `VM.RunContext` is renamed `VM.RunRaw`, and `VM.RunContext` now
  takes a typed context from `ebpf/ctx`.
- `ebpf/verifier`: `MapSpec.Kptrs` holds `maps.KptrField` values instead of
  offsets.
- `seccomp`: `Decompile` and `Equivalent` allocate far less per step on programs
  that fork at every test.
- `seccomp`: without a release, the systemd formats mean 262, not 259.
- `seccomp/policy`: the `Restrict` directives follow the release that brought
  each rule: `clone3` from 250, `openat2` from 248, no `fchmodat2` on 253, and
  the 32-bit comparisons and `sched_setattr` of 262.1.
- `seccomp`: `Decompile` checks that its result is equivalent to the input and
  fails otherwise, unless `DecompileLossy` is set.
- `seccomp`: `Decompile` refuses libseccomp's exact `ipc` compare on i386, as in
  filters read back from runc or Docker on i386 hosts, with
  `ErrNotRepresentable`. Use `DecompileLossy`, or `Equivalent` to compare such
  programs without decompiling them.
- `features` is now `kernel`.

### Fixed

- `ebpf/verifier`: reads narrow and eight-byte stack spills as older kernels
  read them, and gives up values that change between `bpf_loop` iterations and
  the link Linux 7.0 drops, so programs those kernels reject no longer verify.
- `ebpf/verifier`: checks loads from a map value on a path that is never taken,
  as the kernel does.
- `ebpf/verifier`: refuses programs that rely on spilled values that Linux 5.10
  to 7.2 forget.
- `ebpf/verifier`: refuses ring buffer memory as a map key or value before
  Linux 6.6.
- `ebpf/verifier`: refuses a syscall program that moves its context pointer
  below the context, as Linux 7.1 and later do.
- `ebpf/verifier`: refuses an out-of-range pointer passed to a helper with a
  size of zero.
- `ebpf/verifier`: counts the stack of every function the code calls or takes
  the address of, as Linux does.
- `ebpf/verifier`: refuses read-only memory as a map key or value, and checks
  both branches of a repeated NULL check before Linux 6.6.
- `ebpf/verifier`: accepts LSM return values that 64-bit comparisons limit to
  the errno range, on Linux 6.18 and later.
- `ebpf/verifier`: refuses tail calls and `LD_ABS` in functions where kernels
  refuse them, and fentry and fexit programs that do not return zero.
- `ebpf/verifier`: refuses a function address taken without func_info, and an
  unset `bpf_get_stack` buffer in raw tracepoint, tracing and LSM programs
  before Linux 6.1.
- `ebpf/verifier`: refuses map helpers on map types no kernel allows, and
  sleepable programs of types that cannot sleep.
- `ebpf/verifier`: refuses a stack pointer stored in the stack frame of a
  calling function.
- `kernel`: the `debian-12` profile says that kprobe-multi is absent; it said
  unknown.
- `ebpf`: `bpf_ima_file_hash` and `bpf_ima_inode_hash` require a non-zero
  buffer, as every kernel does.
- `ebpf`: `bpf_probe_read_str` and `bpf_probe_read_user_str` on user memory
  zero the rest of the word after the NUL from Linux 5.5, and return 0 for an
  empty string from 5.5 to 6.17, as the kernel does.
- `ebpf`: `WithKernel` and `WithFeatures` no longer reject helpers, kfuncs or
  instructions in code that a branch on a constant makes unreachable, as the
  kernel does for CO-RE guarded calls.
- `kernel`: the mainline-7.3 profile said every program type may
  call every helper.
- `seccomp`: `Policy.MarshalOCI` rewrites overlapping rules with different
  actions so that runc and crun apply the most restrictive one, as the policy
  does. It fails with `ErrNotRepresentable` where OCI cannot say that exactly,
  as for containers-common's own profile.
- `seccomp`: `Decompile` and `Equivalent` no longer split a path at a jump
  whose two targets are the same, so such a filter costs linear time and
  memory instead of exhausting both.
- `seccomp`: on i386, rules on SysV IPC calls also match `ipc` calls that set
  version bits in the first argument.
- `seccomp`: `Decompile` no longer drops a `socketcall` or `ipc` rule that
  equals the default action when the named sub-call has a rule that differs.

### Removed

- Package `loadcheck` and the `bpf-loadcheck` commands are no longer part of
  the module; they moved to the repository's internal test harness. The module
  no longer depends on `golang.org/x/sys`.

## [0.2.0] - 2026-12-18

### Added

- Each release has `bpf-seccomp` binaries for Linux, macOS, Windows and
  FreeBSD, with SHA-256 and SHA3-256 checksums and a build provenance
  attestation for each binary.

### Changed

- `ebpf/progs`: `bpf.ProgType` and `bpf.AttachType` moved to `progs.Type` and
  `progs.AttachType`; the program type constants are now `progs.Type*`.

## [0.1.1] - 2026-12-18

### Changed

- The module needs Go 1.26 or later, down from 1.27.3.

## [0.1.0] - 2026-12-18

### Added

- `cbpf`: classic BPF decoder, encoder, `tcpdump -dd` parser, kernel-compatible
  validator, label assembler, and a VM with every Linux ancillary load.
- `ebpf`: instruction codec with LLVM-syntax disassembly, structural verifier,
  interpreter with maps and helpers, and label assembler. `WithKernel` and
  `WithFeatures` reject what a target kernel lacks.
- `ebpf/maps`: `Array`, `Hash`, `ProgArray` and `InsnArray`.
- `features`: kernel feature sets, mainline sets for Linux 4.19 to 7.3, and
  measured profiles of RHEL, CentOS Stream, Oracle Linux, Debian and Ubuntu
  kernels.
- `loadcheck`: asks a real kernel whether a program or seccomp filter loads,
  and probes the kernel's features. `bpf-loadcheck` runs it in qemu on pinned
  kernels.
- `seccomp`: policy compiler to classic BPF with an optimizer, evaluator,
  decompiler, syscall tables for six architectures, and codecs for OCI, Docker,
  containers-common and systemd directives.
- `seccomp/yamlprofile`: Security Profiles Operator `SeccompProfile` and
  go-seccomp-bpf YAML.
- `seccomp/policy` and `bpf-seccomp`: a YAML policy language with argument
  rules, layers, lint and a JSON Schema, compiled to OCI, Docker, systemd
  drop-ins or raw BPF.
- Built-in baselines `internet-facing-daemon`, `ssh-shell-production`,
  `ssh-shell-staging` and `ssh-shell-development`. See `docs/baselines.md`.
- Tests against independent oracles: libpcap, libseccomp, LLVM, the
  bpf_conformance suite, the Linux verifier selftests and real systemd
  releases, plus weekly workflows for kernels, profiles and systemd drift.
- `bpf-seccomp compile -to spo` writes a Security Profiles Operator
  `SeccompProfile`, optionally on a base baseline with `-spo-base`.

### Changed

- Classic BPF moved from the root package to `cbpf`. The root package keeps
  only shared types.
- `internet-facing-daemon` denies `@io-uring` and no longer denies `@numa`.
- `seccomp`: `Policy.MarshalSystemd` refuses a `KillProcess` bad-architecture
  action, which systemd cannot express, instead of dropping it.
- `bpf-seccomp`: clearer lint and error messages; SP2005 only for raw BPF
  output; OCI and Docker output ends with a newline; `-no-optimize` outside
  `-to bpf` is a usage error; `target.kernel` below 4.19 is an error.

### Fixed

- `seccomp`: a deny rule on an `int` argument could be bypassed through the
  upper 32 bits. `Cond.Width` and the policy language's argument widths close
  it.
- `seccomp`: conditional rules for socket and IPC calls on i386 now fail with
  `ErrMultiplexedConds` instead of compiling to a filter that ignores the
  conditions. `CompileOptions.Multiplexed` restores the old behaviour.
- `seccomp`: `ParseSystemd` and the systemd drop-in output now match real
  systemd for `@obsolete` on 255 and later, `RestrictNamespaces=` on 252 to 257,
  `RestrictSUIDSGID=` and `MemoryDenyWriteExecute=`.
- `ebpf` failed to compile where `int` is 32 bits.
- `seccomp/yamlprofile`: `MarshalSPO` left out `value: 0` of a condition.

### Known limitations

- No ELF loader or pcap-expression compiler in the public API.
- No BTF; kfunc calls are rejected.
- The eBPF verifier is structural only and accepts loops.
- The eBPF guest is little endian.
