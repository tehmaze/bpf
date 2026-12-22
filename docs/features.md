# Features

This page lists what each package of `github.com/tehmaze/bpf` provides. The
[README](../README.md) has the overview and short examples.

The root package `bpf` has no dependencies. It holds the types the other
packages share: the sentinel errors, `*InstructionError` with the failing
program counter, and `KernelVersion`.

## `cbpf`: classic BPF

- `Decode`, `Encode` (either byte order) and `ParseDD` for `tcpdump -dd` text.
- `Validate`: the kernel's `bpf_check_classic` rules (program length, opcodes,
  forward jumps in range, scratch memory index, constant division by zero,
  constant shifts, scratch words read before written, ancillary load numbers,
  final return).
- `VM` (`Run`, `RunPacket`, `RunMeta`): immutable, safe for concurrent use,
  `Run` does not allocate (checked by `TestRunZeroAllocs`).
- All Linux ancillary loads (`SKF_AD_*`) through `Metadata`: protocol, packet
  type, interface index, mark, queue, hardware type, RX hash, CPU, VLAN tag,
  tag present, TPID, payload offset, netlink attributes, random, XOR X.
  Negative `SKF_LL_OFF` and `SKF_NET_OFF` offsets.
- Fixed-size contexts (`WithContext`): loads in a given byte order, `LEN`
  is the context size, out-of-context loads rejected; extra checks with
  `WithValidator`.
- `Assembler`: labels, forward jumps with automatic trampolines beyond 255
  instructions, every `JumpTest`, collected `*AsmError`s; compared with the
  kernel's `bpf_asm`.
- `Accept` and `Drop`, the return instructions that keep the whole packet and
  drop it.

## `ebpf`: extended BPF

- `Decode`/`Encode` that round-trip every input exactly, including unknown
  opcodes; `Instruction.String()` in LLVM syntax.
- All instruction classes of the instruction set up to the v4 CPU level: ALU and
  ALU64 (including signed division, sign-extending moves and loads, byte
  swaps), JMP and JMP32, `gotol`, atomics (add, or, and, xor, fetch variants,
  xchg, cmpxchg, load-acquire and store-release), LD_IMM64 with map and
  function pseudo sources, legacy `LD_ABS`/`LD_IND` (including the
  `SKF_LL_OFF` and `SKF_NET_OFF` offsets), bpf-to-bpf calls, `may_goto`,
  `addr_space_cast` (without an arena) and `gotox` through jump table maps.
- `Validate`: structural checks, run by `New` (see Limitations).
- `WithVerifier`: runs a tracking verifier such as `ebpf/verifier` in `New`.
- Bounds-checked memory model; per-run instruction limit (default 1,000,000);
  at most 8 call frames of 512 bytes each.
- Helpers (`DefaultHelpers`, 129 in all):
  - maps: `map_lookup_elem`, `map_update_elem`, `map_delete_elem`,
    `map_push_elem`, `map_pop_elem`, `map_peek_elem`,
    `map_lookup_percpu_elem`, `for_each_map_elem`, `tail_call`;
  - ring buffer and perf: `ringbuf_output`, `ringbuf_reserve`,
    `ringbuf_submit`, `ringbuf_discard`, `ringbuf_query`,
    `perf_event_output`;
  - packets: `skb_load_bytes`, `skb_store_bytes`, `skb_load_bytes_relative`,
    `skb_pull_data`, `skb_change_head`, `skb_change_tail`,
    `skb_change_type`, `csum_diff`, `csum_update`, `l3_csum_replace`,
    `l4_csum_replace`, `skb_get_tunnel_key`, `skb_set_tunnel_key`, `redirect`,
    `redirect_neigh`, `redirect_peer`, `fib_lookup` (over routes and
    neighbours in `ctx.Env`), `skb_adjust_room`, `skb_change_proto`,
    `skb_get_tunnel_opt`, `skb_set_tunnel_opt`, `sk_assign` (tc ingress),
    `get_hash_recalc`, `check_mtu`, `get_netns_cookie`, `get_socket_cookie`,
    `xdp_adjust_head`, `xdp_adjust_meta`, `xdp_adjust_tail`,
    `xdp_load_bytes`, `xdp_store_bytes`, `xdp_get_buff_len`;
  - sockets, over a table in `ctx.Env.Sockets`: `sk_lookup_tcp`,
    `sk_lookup_udp`, `skc_lookup_tcp`, `sk_release`, `sk_fullsock`,
    `tcp_sock`, `skc_to_tcp_sock`, `skc_to_tcp_request_sock`,
    `get_listener_sock`, `sk_storage_get`, `sk_storage_delete`;
  - strings: `strncmp`, `snprintf`, `seq_printf`, `strtol`, `strtoul`;
  - locks and storage: `spin_lock`, `spin_unlock`, `get_local_storage`,
    `kptr_xchg`;
  - timers, fired by `Timers.Advance` (see `WithTimers`): `timer_init`,
    `timer_set_callback`, `timer_start`, `timer_cancel`;
  - dynptrs: `dynptr_from_mem`, `dynptr_read`, `dynptr_write`,
    `dynptr_data`, `ringbuf_reserve_dynptr`, `ringbuf_submit_dynptr`,
    `ringbuf_discard_dynptr`;
  - cgroup: `get_retval`, `set_retval`, `sysctl_get_name`,
    `sysctl_get_current_value`, `sysctl_get_new_value`,
    `sysctl_set_new_value`;
  - memory reads: `probe_read`, `probe_read_str`, `probe_read_user`,
    `probe_read_user_str`, `probe_read_kernel`, `probe_read_kernel_str`,
    `copy_from_user`, `probe_write_user`, `per_cpu_ptr`, `this_cpu_ptr`;
  - the current task: `get_current_pid_tgid`, `get_current_uid_gid`,
    `get_current_comm`, `get_current_task`, `get_current_task_btf`,
    `get_current_cgroup_id`, `get_ns_current_pid_tgid`, `task_storage_get`,
    `task_storage_delete`, `send_signal`, `send_signal_thread`, `d_path`,
    `get_task_stack`, `find_vma`, `copy_from_user_task`;
  - tracing: `get_stackid`, `get_stack`, `override_return`, `get_func_ip`,
    `get_attach_cookie`, `get_func_arg`, `get_func_ret`, `get_func_arg_cnt`,
    `seq_write`, `ima_inode_hash`, `ima_file_hash`, `trace_printk`;
  - time and other: `ktime_get_ns`, `ktime_get_boot_ns`,
    `ktime_get_coarse_ns`, `jiffies64`, `get_prandom_u32`,
    `get_smp_processor_id`, `kallsyms_lookup_name` (over the `WithKsyms`
    table), and `loop`, which calls a subprogram through a function address.
- Custom helpers via `HelperSet.Register`, and `HelperSet.Lookup` to wrap
  one; `Call.Bytes`, `CString`, `Map`, `MapValue`, `Exit` and `Callback` for
  helper authors. kfuncs by name with `KfuncSet` (`bpf_task_acquire`,
  `bpf_task_release`, `bpf_task_from_pid`, the dynptr kfuncs and five cpumask
  kfuncs are built in), and ksyms with `WithKsyms`.
- Iterator programs run on a `ctx.Iter` through `VM.RunIter`, once per
  object, with the `bpf_sock_destroy` kfunc.
- `VM` is immutable and safe for concurrent use.

## `ebpf/maps`: 21 map types

- `Array`, `PerCPUArray`, `Hash`, `PerCPUHash`, `LRUHash`, `LRUPerCPUHash`,
  `LPMTrie`, `ProgArray`, `PerfEventArray`, `RingBuf`, `Queue`, `Stack`,
  `BloomFilter`, `StackTrace`, `TaskStorage`, `CgroupStorage`,
  `PerCPUCgroupStorage`, `SkStorage`, array and hash of maps
  (`MapOfMaps`), and `InsnArray` (the jump tables of `gotox`), behind a
  common `Map` interface. `New` creates one from a `Spec`. They have the
  kernel's update flags (`UpdateAny`, `UpdateNoExist`, `UpdateExist`) and
  error conditions, and `Errno` to map errors to Linux errno values.
- A value's `struct bpf_spin_lock` is left alone by updates, which accept
  `BPF_F_LOCK`; `LookupElem` returns user space a copy with the lock cleared.
- Maps with `FlagRdonlyProg` or `FlagWronlyProg` refuse a program's stores or
  loads, for the map types that take these flags in the kernel.
- Values can hold kptrs (`Spec.Kptrs`, found from BTF by `ebpf/object`). Only
  `task_struct` references are modelled; user-space updates release them as
  each kernel release does, and other pointees are refused.
- Safe for concurrent use; `Array.All` and `Hash.All` iterate with `iter.Seq2`.
- `RingBufReader` and `PerfReader` read what programs write, as user space
  does.

## `seccomp`: filters, policies, compiler and decompiler

- `Filter` (`NewFilter`, `Run`): the seccomp VM over `Data`
  (`struct seccomp_data`) in the target's byte order; `Run` does not
  allocate. `ValidateFilter` applies `seccomp_check_filter`. `Action` has the
  `SECCOMP_RET_*` values, masks and `Kind`/`Data` helpers.
- `Policy`: a default action, a bad-architecture action, architectures, and
  per-syscall `Rule`s with argument conditions (`Op`: NE, LT, LE, EQ, GE,
  GT, masked EQ) over all 64 bits or, with `Cond.Width`, the low 32.
  `Rule.Arches` limits a rule to some of the policy's architectures. When
  several rules match, the most restrictive action wins.
- `Policy.Compile` / `CompileWith` produce classic BPF that passes
  `ValidateFilter`: architecture dispatch (x86_64 and x32 share an audit
  value and are told apart by the x32 bit), a binary search on the syscall
  number, exact 64-bit comparisons from 32-bit words, and `JA` trampolines
  for jumps longer than 255 instructions. An optimizer then removes
  redundant loads, merges identical blocks and RETs, and turns small parts
  of the search into equality tests where no call runs more instructions,
  without changing any verdict. `CompileOptions.NoOptimize` skips it.
  `CompileOptions.Layout` set to `LayoutCompact` tests the syscall numbers
  one after another, as libseccomp does. That is smaller but slower for
  calls late in the sequence. The compiler falls back to it by itself when
  the tree would exceed 4096 instructions.
- `Policy.Evaluate`: a pure-Go reference evaluator of the same semantics.
- `Decompile`: recovers a `Policy` from a seccomp program, including
  libseccomp output, by symbolic execution. Programs that use constructs a
  `Policy` cannot express fail with `ErrNotRepresentable`.
- `ParseOCI` / `MarshalOCI` (runtime-spec `LinuxSeccomp`) and `ParseDocker`
  (moby profiles with `archMap`, capability and kernel-version
  includes/excludes).
- Syscall tables generated from Linux v6.12 for x86_64, x32, i386, aarch64,
  arm and riscv64 (`Arch.Syscall`, `Arch.SyscallName`, `Arch.Syscalls`),
  with the release that introduced each call since v4.19
  (`Arch.SyscallSince`, `Arch.SyscallsAt`).
- libseccomp compatibility: on i386, socket and SysV IPC calls also match
  their `socketcall`/`ipc` multiplexed forms, and conditional rules on them
  are rejected with `ErrMultiplexedConds` unless `CompileOptions.Multiplexed`
  says otherwise; on 32-bit ABIs (i386, arm, x32) only the low 32 bits of
  arguments are compared; nr -1 is native on an x86_64-only filter.

## `kernel`: what a kernel has

- `*kernel.Set`: an immutable, three-state (`Unknown`, `Absent`, `Present`)
  description of a kernel: instruction set features, program, map and attach
  types, map flags, helper IDs (global and per program type), BTF kinds,
  verifier limits (program size, processed instructions, stack, call depth,
  tail calls, subprograms, maps, log size), seccomp actions, filter flags and
  notification features, and the system calls of each architecture. A nil
  `*Set` is the latest kernel and answers `Present` to everything.
- `Mainline(v)` computes the set of a mainline release from the since tables
  (the kernel sources at the tags v4.19 to v7.3); what the tables do not name,
  such as the helpers per program type, is `Unknown`. Releases older than 4.19
  answer as 4.19.
- `Builder` for producers, `Intersect` and `Diff`, and a JSON codec with a
  stable key order, ID ranges and no timestamps.
- `ebpf.WithFeatures(set)` makes `Validate` and `New` reject the instruction set
  features, helper IDs (per program type with `ebpf.WithProgramType`), kfunc
  calls and map-value loads that the set marks `Absent`, and `New` the maps of
  `WithMaps` whose type is `Absent`; `Unknown` is allowed unless
  `ebpf.WithStrictFeatures()` is set. `ebpf.WithKernel(v)` is
  `WithFeatures(kernel.Mainline(v))`. `seccomp` does not take a `Set` in this
  release.

## Limitations

- No tcpdump-expression (pcap filter) compiler. Obtain cBPF bytecode from
  `tcpdump -dd` or libpcap, or build it with `cbpf.Assembler`. eBPF programs
  come from `ebpf.Assembler`, `ebpf.Decode` or `ebpf/object`.
- `ebpf.Validate` is structural only. It does no type, range or reachability
  tracking and accepts loops and back edges, so a program the kernel would
  refuse may run here, and a program `Validate` accepts can still fail at run
  time. Memory safety rests on run-time bounds checks and the instruction
  limit. `ebpf/verifier` does the tracking, but only for socket filter, tc,
  XDP, cgroup, kprobe, tracepoint, raw tracepoint (also writable), perf
  event, flow dissector, LWT, socket, syscall, fentry, fexit and LSM
  programs (the last three given the attach target and the kernel's BTF).
  [How far to trust a verdict](verifier.md) has the comparison with real
  kernels.
- The eBPF guest is little endian regardless of the host. Big-endian bytecode
  can be decoded and disassembled (the clang fixtures cover `bpfeb`), but
  memory accesses are little endian.
- Only the map types listed above are implemented, and tail calls follow only
  `*ebpf.VM` entries. There are no arenas: `addr_space_cast` only converts
  the register, and nothing can be dereferenced through the result.
- `may_goto` allows 8M passes per frame (`BPF_MAX_LOOPS`); the timed variant
  that the kernel's JITs use is not modelled. The check that `gotox` jumps
  through a jump table entry follows loads and additions only, so an entry
  spilled to the stack first is rejected.
- Only the helpers listed above are implemented. `get_smp_processor_id` and
  `get_current_pid_tgid` return what the run's `ctx.Env` says.
- The built-in payload-offset dissector for `SKF_AD_PAY_OFFSET` does not parse
  tunnels, MPLS or PPPoE; set `Metadata.PayloadOffset` to override it.
- `ErrRegionLimit`: one run can map at most 256 distinct map values.
- `seccomp` syscall numbers come from Linux v6.12, and introduction
  versions are recorded from v4.19 to v6.12 only: calls older than v4.19
  report v4.19.
- `Decompile` checks that rules shared across architectures agree by testing
  probe values, which is not a proof. A decompiled policy of overlapping
  rules can exceed 4096 instructions when recompiled.
- The seccomp compiler does not reorder or merge rules for size the way
  libseccomp's optimiser does; the Docker default profile compiles to 653
  instructions for x86_64.
