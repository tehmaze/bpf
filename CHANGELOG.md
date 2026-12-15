# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project intends to follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Package `seccomp`: `Policy.MarshalDocker` writes a Docker (moby) profile
  that `ParseDocker` reads back, with `Rule.Arches` as `includes.arches` or
  `excludes.arches`. The containers-common dialect of Podman and CRI-O is
  supported by `DockerOptions.ContainersCommon` (errno names in `errno` and
  `defaultErrno`, no `minKernel`, capability conditions skipped when no
  capabilities are given) and `Policy.MarshalDockerWith`. `MoreRestrictive`
  orders actions as a policy does.
- Package `seccomp/yamlprofile` (new; the only package that needs the YAML
  module go.yaml.in/yaml/v3): `ParseSPO`, `ParseSPOAll` and `MarshalSPO` for
  the SeccompProfile resource of the Kubernetes Security Profiles Operator,
  with `baseProfileName` resolved by a callback and merged by union as the
  operator does; `ParseGoSeccomp` and `MarshalGoSeccomp` for the YAML policy
  of elastic/go-seccomp-bpf, turning its first-match groups into an equivalent
  policy. Errors carry the line and column of the offending node. The
  decoders are checked against the output of the tools' own code (generator
  modules under `seccomp/testdata`), and the encoders against their readers.
- Package `features`: `*features.Set`, an immutable description of a kernel in
  three states (`Unknown`, `Absent`, `Present`): instruction set features,
  program, map and attach types, map flags, helper IDs, BTF kinds, verifier
  limits, seccomp actions, flags and notification features, and the system
  calls of each architecture. `Mainline(v)` computes the set of a mainline
  release from the since tables; `Intersect`, `Diff`, `Builder` and a
  deterministic JSON codec (`MarshalJSON`, `UnmarshalJSON`) complete it. A
  nil set is the latest kernel and restricts nothing.
- The since tables now have the verifier and loader limits (program size,
  processed instructions, stack, call frames, tail calls, subprograms, maps
  and log size) from v4.19 to v7.3, derived from the kernel sources with the
  evidence of each row.
- Package `bpf`: `ProgType` and `AttachType`, the eBPF program and attach
  types, with their constants and names.
- Package `cbpf`: `Accept` and `Drop`, the packet filter verdicts that keep
  the whole packet and drop it.
- Package `ebpf`: the instructions that the Linux 7.3 verifier selftests use
  and the package rejected before. `may_goto` (`MayGoto`, `OpMayGoto`,
  `Assembler.Jump`) jumps when the frame's counter of 8M passes is exhausted,
  as the kernel's rewrite does. Atomic load-acquire and store-release of 8 to
  64 bits (`AtomicLoadAcq64`, `AtomicStoreRel8`, ...). `addr_space_cast`
  (`AddrSpaceCast`), a 32-bit move without an arena. `gotox` (`Gotox`) through
  jump tables, with the new `maps.InsnArray` (`maps.TypeInsnArray`) and a
  structural check that the register holds a table entry. LD_IMM64 with
  `PseudoFunc` (`LdFunc`, `Assembler.LdFunc`) and `Call.Callback`, with
  `bpf_loop` and `bpf_for_each_map_elem` in `DefaultHelpers`. `LD_ABS` and
  `LD_IND` at `SKF_LL_OFF` and `SKF_NET_OFF` offsets, with
  `WithNetworkOffset`. All of them decode, disassemble in LLVM syntax
  (checked against `llvm-mc`), and are dated for `WithKernel`.
- Package `ebpf`: the version tables of `WithKernel` now go up to Linux 7.3,
  with `ldimm64_func` (5.13), `may_goto` and `addr_space_cast` (6.9),
  `atomic_load_store` (6.15) and `gotox` (6.19).
- Package layout: classic BPF lives in `cbpf`, the seccomp filter VM in
  `seccomp`, and the root package `bpf` keeps only the shared, dependency-free
  types (sentinel errors, `InstructionError`, `KernelVersion`).
- Package `cbpf`: `WithContext` runs a program over a fixed-size context
  (loads in a given byte order, `LEN` is the context size, out-of-context
  loads rejected) and `WithValidator` adds checks after `Validate`. `Run`
  stays allocation-free, and packet filters pay nothing for the mode.
- Package `seccomp`: `Filter` (`NewFilter`, `Run`), the seccomp VM over
  `Data` (`struct seccomp_data`), built on `cbpf.WithContext`; `Run` does
  not allocate. `ValidateFilter` applies `seccomp_check_filter`. `Action`
  gains the `RetActionFull`, `RetAction` and `RetData` masks and the `Kind`
  and `Data` methods.
- Package `cbpf`: `Assembler` builds classic programs from instructions and
  labels (`Emit`, `Label`, `JumpIf`, `JumpIfX`, `Jump`, `Assemble`). Every
  `JumpTest` is accepted (the negated ones by swapping the targets), jumps
  beyond 255 instructions get JA trampolines, and all problems are reported
  as `*AsmError` values wrapping `ErrUndefinedLabel`, `ErrDuplicateLabel`,
  `ErrJumpRange` or `ErrUnusedLabel` (`WithStrictLabels`). Output is compared
  with the kernel's `bpf_asm` (`cbpf/testdata/asm/gen.sh`) and fuzzed. The seccomp
  compiler now uses it for label resolution; compiled sizes are unchanged.
- Package `ebpf`: `Assembler` builds programs from instructions and labels
  (`Emit`, `Label`, `Jump`, `Call`, `Assemble`), computing jump and call
  offsets in slots and reporting every problem as an `*AsmError` wrapping
  `ErrUndefinedLabel`, `ErrDuplicateLabel`, `ErrJumpRange`, `ErrUnusedLabel`
  or `ErrNotJump`. `WithLongJumps` promotes out-of-range jumps to `gotol`
  sequences (cpu v4, Linux 6.6) and `WithStrictLabels` rejects unused labels.
  Output is compared with `llvm-mc` (`ebpf/testdata/asm/gen.sh`) and fuzzed.
- Package `ebpf`: `WithKernel` makes `Verify` and `New` reject instructions
  and helpers that a given Linux release (4.19 to 7.3) does not have, with
  `ErrUnsupportedByKernel`; `HelperName` and `HelperSince` expose the helper
  table. The version tables are derived from the kernel sources by
  `internal/since/gen.sh`. The check says what a program uses that is missing
  from a kernel, not whether that kernel would load it.
- Package `cbpf`: classic BPF decoder and encoder (`Decode`, `Encode`), a
  `tcpdump -dd` parser (`ParseDD`), kernel-compatible validation (`Validate`)
  and a virtual machine (`New`, `NewRaw`, `VM.Run`, `VM.RunPacket`,
  `VM.RunMeta`) that is immutable and safe for concurrent use.
- Instruction types shared with `golang.org/x/net/bpf` as type aliases.
- Kernel-faithful classic BPF semantics: out-of-bounds loads and division by a
  zero X end the program with verdict 0, shifts by X use the low five bits,
  wire length is kept apart from captured length (`RunPacket`).
- All Linux ancillary loads (`SKF_AD_*`) through `Metadata`, including VLAN
  tag, packet type, interface index, payload offset and netlink attributes, and
  negative `SKF_LL_OFF` / `SKF_NET_OFF` offsets.
- Package `ebpf`: instruction codec (`Decode`, `Encode`) that round-trips
  unknown opcodes, LLVM-syntax disassembly (`Instruction.String`), a
  structural verifier (`Verify`) and an interpreter (`New`, `VM.Run`,
  `VM.RunContext`) with a bounds-checked memory model, an instruction limit,
  atomics, bpf-to-bpf calls and the v4 instruction set additions.
- Package `ebpf`: named opcode constants (`OpAdd64Imm`, `OpJeq32Reg`, `OpLdxW`,
  `OpAtomicDW`, `OpLe`, ...) and instruction builder functions (`Add64Imm`,
  `JeqReg`, `LdxW`, `AtomicAdd64`, `LdImm64`, `LdMapFD`, `CallImm`, `Exit`,
  ...), generated from one table and checked against `llvm-mc` encodings and
  `llvm-objdump` text.
- eBPF helpers: map lookup, update and delete, `ktime_get_ns`, `trace_printk`,
  `get_prandom_u32`, `get_smp_processor_id`, `tail_call` and
  `get_current_pid_tgid`; custom helpers through `HelperSet` and `WithHelpers`.
- Package `ebpf/maps`: `Array`, `Hash` and `ProgArray` maps with kernel update
  flags and errors, and `Errno`.
- Testable examples for all three packages, package documentation and a README.
- Test fixtures checked against independent oracles: libpcap/tcpdump, Linux
  libpcap extension bytecode, libseccomp's simulator, `llvm-objdump`, the `bpf_conformance` suite (MIT), clang-compiled
  programs against native execution, and tshark-derived map contents. See the
  README for counts and for how to regenerate them.

- Package `seccomp`: policy model, compiler to classic BPF with long-jump
  relaxation, reference evaluator, decompiler, OCI and Docker profile JSON,
  and syscall tables for x86_64, x32, i386, aarch64, arm and riscv64
  generated from Linux v6.12. Verdicts match libseccomp 2.5.5 on 10
  policies, including i386 socketcall/ipc multiplexing and 32-bit argument
  truncation.
- `seccomp.Data.Unmarshal`.
- GitHub Actions CI: tests on Linux with the race detector, 32-bit and
  big-endian builds, vet and test compilation for darwin,
  golangci-lint, govulncheck, a coverage floor and a weekly fuzz run; a
  Makefile mirrors it.
- Package `loadcheck` (Linux only; the first dependency on `golang.org/x/sys`)
  asks a real kernel whether a program loads: `LoadEBPF` (maps created and
  patched in, verifier log with growing buffer, `ParseLog` for the failing
  instruction), `LoadSocketFilter` (SO_ATTACH_FILTER) and `LoadSeccomp` (in a
  re-executed child, as a filter cannot be removed), plus `Available` with
  actionable privilege messages. Its tests are the oracle for the version
  tables and the validators: the ISA features and every helper against
  `ebpf.HelperSince`, `seccomp.ActionSince` against the kernel's
  `actions_avail`, the libpcap and libseccomp fixtures, and `cbpf.Validate`
  against the kernel over generated programs and every 16-bit opcode. They
  skip without privilege and append JSON lines to `$LOADCHECK_RESULTS`.
- `bpf-loadcheck`: boots pinned Linux kernels (cilium/ci-kernels images,
  4.19 to 6.18, by digest) in qemu with a stdlib-built initramfs, runs the
  `loadcheck` test binary in each, and aggregates the results into a matrix
  that flags checks disagreeing with their predicted `since`. `make loadcheck`
  and `make loadcheck-matrix` run it locally (docker on macOS, KVM on Linux);
  `.github/workflows/loadcheck.yml` runs it weekly and on demand.
- Package `seccomp`: `Cond.Width` (0 or 64 compare all 64 bits as before, 32
  compares the low word on every ABI). The kernel ignores the upper half of
  an `int` argument, so a deny rule on `socket` family 1 was bypassed by
  `0x100000001`; set `Width: 32` for such arguments. `MarshalOCI` writes a
  width-32 equality as `SCMP_CMP_MASKED_EQ` with mask `0xffffffff` and
  fails with `ErrNotRepresentable` for the other width-32 operators.
- Package `seccomp`: `Rule.Arches` limits a rule to some of the policy's
  architectures (nil means all). It carries per-architecture values and
  scopes conditional rules away from i386. `MarshalOCI` fails with
  `ErrNotRepresentable` for a rule that covers only some of several
  architectures.
- Package `seccomp`: `CompileOptions.Multiplexed` (`MultiplexReject`,
  `MultiplexLibseccomp`) and `ErrMultiplexedConds`.

### Fixed

- Package `ebpf` failed to compile where `int` is 32 bits.
- Package `seccomp`: behaviour change for i386. A conditional rule for a
  socket or SysV IPC call (`socket`, `bind`, `shmget`, ...) used to be
  compiled the way libseccomp does it: the conditions on argument 0 were
  dropped and the others tested against the arguments of `socketcall` or
  `ipc`, so an AF_UNIX-only allow rule allowed every family and a deny rule
  for AF_PACKET denied every socket call. `Compile`, `CompileWith` and
  `EvaluateWith` now fail with `ErrMultiplexedConds`, naming the rule, when
  such a rule applies to i386. Profiles parsed with `ParseOCI` or
  `ParseDocker` (Docker's default profile restricts `socket`) that include
  i386 no longer compile by default. Limit the rule to other architectures
  with `Rule.Arches`, or set `CompileOptions.Multiplexed` to
  `MultiplexLibseccomp` for the old behaviour. Rules without conditions are
  unaffected. `Policy.Evaluate`, which has no error result, still gives the
  libseccomp verdict.

### Known limitations

- No ELF loader, assembler or pcap-expression compiler in the public API.
- No BTF; kfunc calls are rejected.
- The eBPF verifier is structural only and accepts loops.
- The eBPF guest is little endian.
