# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project intends to follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- The `internet-facing-daemon` baseline now denies `@io-uring` (with EPERM):
  io_uring runs its operations without passing them through seccomp and has a
  long CVE record, and the default profiles of Docker and containers-common deny
  it. It no longer denies `@numa` (`mbind`, `set_mempolicy`, `get_mempolicy`,
  `migrate_pages`, `move_pages`, `set_mempolicy_home_node`), which NUMA-aware
  runtimes such as the JVM with UseNUMA and libnuma need. The rule comments now
  say why `AF_NETLINK` stays allowed and why `@keyring` stays denied.

### Added

- The seccomp compiler optimizes the filters it writes. It shares return
  instructions and identical blocks, turns short subtrees of the binary search
  into chains of `jeq` where that makes no call slower, threads jumps and drops
  repeated loads. The built-in baselines come out 40 to 44% smaller (for
  example `ssh-shell-production` goes from 650 to 376 instructions), and common
  calls such as `read`, `write` and `futex` still run 8 to 12 instructions.
  `CompileOptions.NoOptimize` and `bpf-seccomp compile -to bpf -no-optimize`
  turn it off.
  `CompileOptions.Layout = LayoutCompact` asks for a smaller program that is
  slower for some calls, and the compiler falls back to it when the default
  layout would go over 4096 instructions. Tests compare every optimized
  program with the unoptimized one on every syscall number and on every
  argument value the conditions tell apart, and a VM test loads all variants
  into the 13 pinned kernels.

- The systemd oracle covers x86_64 as well as aarch64. Every pinned release
  (v245 to v259) has dumps of both machines in `seccomp/testdata/systemd` and
  `seccomp/policy/testdata/systemd`, and a test fails when a release has the
  dumps of one machine only. The policy oracle installs a drop-in per directive
  the systemd output writes (`RestrictAddressFamilies=` as an allow and a deny
  list, `RestrictNamespaces=`, `LockPersonality=`, `MemoryDenyWriteExecute=`,
  `RestrictSUIDSGID=` and `RestrictRealtime=`), and the replay tries every
  argument value the conditions tell apart, the upper half of 64-bit arguments
  included. The `systemd-oracle` workflow runs `oracle/drift.sh` weekly and on
  demand on an x86_64 runner: it makes the dumps anew with real systemd and fails
  when they differ from the committed ones, uploading the dumps and the diff.

- Built-in baselines for interactive SSH hosts: `ssh-shell-production`,
  `ssh-shell-staging` and `ssh-shell-development`. Production is a deny list
  for every login session that keeps login, sudo, su and the key rings
  working; it kills on module loading, kexec, raw I/O and CPU emulation and
  fails every other denied call with EPERM. Staging extends it and drops the
  ptrace family and `perf_event_open` for debuggers; development drops `@bpf`
  as well. Each sets `SECCOMP_FILTER_FLAG_LOG`, so OCI and Docker profiles
  log every denial; `docs/baselines.md` gives audit rules that do the same on
  a systemd host. Each has verdict tests, a workload suite in Docker and as a systemd
  drop-in on sshd, libseccomp and systemd oracles, and a section in
  `docs/baselines.md`. The documentation test now checks the comment of every
  drop.

- Layers in the seccomp policy language (`seccomp/policy`). `spec.extends` lists
  builtin baselines and policy files, each a layer with its own default. A call
  gets the verdict of the layers installed as separate filters: the most
  restrictive class wins, and within a class the newest layer. `drop` makes a
  layer abstain on some calls, and `digest` pins a layer's content hash: one
  `<algorithm>:<hex>` digest or a list with one per algorithm (sha256, sha384 or
  sha512), so a pin can move to a new algorithm; an unknown algorithm is a
  warning (SP2033) next to a known one and an error alone. New codes: SP1060 to
  SP1064 for bad entries, cycles, architectures that differ, drops without
  effect and digests, and lint SP2030 (a layer overrides a rule), SP2031 (every
  drop) and SP2032 (the hash of a builtin layer). The systemd drop-in finds
  directives per layer and lists the layers and their hashes in its header.
  `bpf-seccomp compile -manifest FILE` writes the layers, their hashes and the
  calls of every verdict as JSON. The JSON Schema has `extends`.
  `testdata/examples/echo-server.yaml` is an allow list over the baseline with a
  conflict and a drop.

- `seccomp.Stack`, `seccomp.CompileLayers` and `seccomp.CombineVerdicts`.
  `Stack` merges policies into one whose rules never overlap, with the verdict
  the separate filters give on every call and argument, so libseccomp can take
  it; it fails with `ErrPolicyTooLarge` past 4096 rules and with
  `ErrNotStackable` for conditions i386 would need behind `socketcall` or
  `ipc`. A loadcheck test installs both forms in a VM and compares the
  kernel's verdicts.

- Tests of every built-in group and baseline. Verdict tests evaluate each group
  on every architecture, and the baseline's argument rules on both sides of each
  condition. Behind the `docker` tag, `grouptests.yaml` runs commands each group
  must block (each with an unfiltered control) and commands it must allow, in
  pinned containers. `testdata/workloads` runs nginx under the whole
  `internet-facing-daemon` baseline in Docker and as a systemd drop-in. A
  coverage test requires a `blocks` entry for every group and a workload suite
  for every baseline. `make grouptests` runs the container tests; CI runs them
  when a builtin changes, and the weekly loadcheck workflow always. See
  `docs/policy.md`.

- Documentation of the built-in baselines (`seccomp/policy`). The comment above
  each rule of `internet-facing-daemon` gives the reason for the rule, the risk
  of the calls it denies, the errno, and the references to MITRE ATT&CK 20.1,
  NIST CSF 2.0, NIST SP 800-53 Rev. 5, MITRE D3FEND 1.6.0 and CIS Benchmarks,
  with the relation of the rule to each. A test fails when a builtin lacks a
  framework version in its header, or a rule lacks a risk sentence or a valid
  ATT&CK or CSF ID, SP 800-53 control and D3FEND technique. `docs/baselines.md`
  is a short overview of the baselines that links to those comments. The
  baseline denies the same calls with the same errnos, and `groups.yaml` is
  unchanged.
- `matchArgs` in the policy language (`seccomp/policy`): conditions on the
  arguments of a call, ANDed, with the operators `Equal`, `NotEqual`,
  `GreaterThan`, `LessThan`, `GreaterEqual`, `LessEqual`, `InRange`,
  `NotInRange`, `Mask` (any bit set, as Tetragon's), `AllBitsSet`, `NoBitsSet`
  and `MaskedEqual`. Values are integers, constants (`AF_INET`, `O_DIRECTORY`,
  `CLONE_NEWNS`, `PROT_EXEC`, ...) or `|`-joined lists, with the value of each
  architecture: the tables (`policy.Constant`, 658 constants for x86_64, x32,
  i386, arm, aarch64 and riscv64) come from the Linux v6.12 uapi headers through
  `seccomp/testdata/uapi/gen.sh` (a pinned container, clang `-dM -E`), and a
  constant that differs between architectures splits the rule with
  `seccomp.Rule.Arches`. A comparison has the declared C width of its argument
  (`policy.ArgWidth`, 506 calls from `include/linux/syscalls.h`), so a deny rule
  on the family of `socket` also denies `socket(0x100000001, ...)`; `width: 32`
  and `width: 64` override it, and lint warns about a deny rule with `Equal` that
  compares more bits than the kernel reads (SP2020). A conditional rule on a call
  that i386 passes through `socketcall` or `ipc` is an error (SP1055) unless its
  `architectures` leave i386 out. OCI and Docker output write what libseccomp
  takes: `NotEqual` with several values and small ranges become alternative
  rules, since libseccomp takes one comparison per argument and a rule, and
  rules that can overlap with different actions are an error. The JSON Schema
  has `matchArgs`. New diagnostics: SP1050 to SP1055, SP2020 to SP2023.
- The systemd drop-in writes argument rules as `RestrictAddressFamilies=`,
  `RestrictNamespaces=`, `LockPersonality=`, `MemoryDenyWriteExecute=`,
  `RestrictSUIDSGID=` or `RestrictRealtime=` when the verdicts are proven equal
  to the filter the release installs for the directive (the policy without
  those rules, stacked with the filter, answers every call and argument value
  tried as the policy does); other argument rules stay SP1040. The real systemd
  has not judged these drop-ins; the oracle goldens of the baseline are of the
  drop-in without argument rules.
- The baseline `internet-facing-daemon` has argument rules, from the directives
  that daemons set in their units (`testdata/baselines/arg-rules.tsv` has the
  evidence): `socket` fails with `EAFNOSUPPORT` for every family but `AF_UNIX`,
  `AF_INET`, `AF_INET6` and `AF_NETLINK`; `clone` and `unshare` fail with
  `EPERM` for any `CLONE_NEW*` flag; `clone3` fails with `ENOSYS`, so that
  callers fall back to `clone`; and `personality` fails for any persona but the
  default. They are not for i386. OCI output of the baseline is now per
  architecture. `clone3` is in the table of denied calls.
- `testdata/docker-default.yaml` is the whole of Docker's default profile, with
  its `socket`, `socketpair`, `personality` and `clone` entries. Oracle 1
  compares it with `ParseDocker` on moby's JSON on every architecture, argument
  values included. The libseccomp oracle covers argument conditions (its
  loader adds them) for the baseline, Docker's default and an example with every
  operator, per architecture. A virtual machine run (`make loadcheck`,
  `TestOracleSeccompPolicy*`) shows that the width default blocks the
  upper-bits bypass and that the constants are the kernel's.
- `policy.Compiled.Systemd` and `bpf-seccomp compile -to systemd`: a policy
  as a systemd drop-in, through `seccomp.Policy.MarshalSystemd`, with errno
  classes, `SystemCallLog=` where the release has it, `SystemCallArchitectures=`,
  the reset line and compression into the `@groups` of the release (`-groups`).
  `target.systemd` (`-systemd`) picks the dialect and the groups;
  `spec.groupVersions.systemd` only fixes what `@systemd:` selectors mean.
  What a drop-in cannot say is an error at the rule with `file:line:column` and
  code SP1040; `Lossy: LossyStrict` (`-lossy strict`) writes the most restrictive
  verdict instead and reports each replacement (SP2010), and rules cut because
  they are for architectures of another machine are reported (SP2011). The
  baseline drop-in for each pinned release is a golden, and the real systemd
  of the oracle containers (Ubuntu 20.04 and 22.04 and 24.04, Debian 12 and 13,
  Fedora 41 and 43, Ubuntu 26.04) gives the verdicts of the compiled policy on
  every call; a unit under the drop-in sees EPERM for a denied call. The
  oracle harness `gen.sh` can install a drop-in fixture (`SDO_UNITS`), and
  `oraclectl probe` records the errno of a few denied calls.
- Distro kernel profiles. `features.Profile(name)` returns the measured set of
  a distribution kernel and `features.Profiles()` lists them: RHEL 9.0 to 9.8
  and 10.0 to 10.2 (AlmaLinux kernels, with `rhel-9` and `rhel-10` as aliases
  of the newest minor release), CentOS Stream 9 and 10, Oracle Linux 9
  (RHCK, UEK 7, UEK 8), Debian 12 and 13, Ubuntu 22.04, 24.04 and 26.04 with
  their HWE kernels, and `mainline-<series>` for the 13 pinned mainline
  kernels. Each is a JSON file in `features/profiles`, probed in a qemu VM on
  the pinned kernel package, with the package hash, about 40 kernel config
  options and the versions of systemd, libseccomp, runc and crun. Use one with
  `ebpf.WithFeatures`. `bpf-loadcheck profile` has `generate` (boots the
  kernels and probes them), `show`, `diff` (text, or `-markdown` for a pull
  request body), `aliases` and `table`. The tests check the profiles against
  their manifest lines, that the AlmaLinux and Rocky builds of one RHEL
  release agree, that Debian, Ubuntu and UEK 8 equal the mainline set of
  their base release apart from the differences explained in
  `features/testdata/profile_exceptions.txt`, and that probing again gives the
  same bytes. `features/testdata/backports.txt` lists what each kernel has
  beyond its base (RHEL 9.8: 77 features). See `docs/profiles.md`.
- The workflow `profiles.yml` refreshes the distro kernel pins weekly, probes
  the profiles that changed, tests them and keeps one pull request on the
  branch `chore/profiles-refresh` up to date with the diff in its body; it
  closes the pull request when nothing differs. It uses a GitHub App
  (`PROFILES_APP_ID`, `PROFILES_APP_PRIVATE_KEY`) so that CI runs on the
  pull request. `profiles-merge.yml` squash-merges that pull request when CI
  is green, the app opened it, nothing was pushed since and it changes only
  profile files. The decisions are in `internal/profilesbot`, with tests.
  `make profiles` and `make profiles-refresh` do the same locally.
- Package `loadcheck`: `Probe` measures the running kernel and returns a
  `features.Set` with a `ProbeReport` of the evidence (errno and the end of
  the verifier log of each probe): program, attach and map types, map flags,
  helper IDs globally and per program type, instruction set features
  (including may_goto, load-acquire and store-release, address space casts,
  gotox, bounded loops and callbacks), BTF kinds and the program size limit.
  Every rejection is judged against a control program. The command
  `bpf-loadcheck-probe` runs it and writes the set as JSON. On the 13 pinned
  kernels the probed set equals `features.Mainline` of the series, except
  for the differences that `features/testdata/mainline_exceptions.txt`
  explains. `loadcheck.ProgType` is now an alias of `bpf.ProgType`.
- Package `seccomp/policy` (new), command `bpf-seccomp` and a JSON Schema:
  a YAML language for seccomp policies (`apiVersion
  seccomp.tehmaze.github.io/v1alpha1`, `kind: SeccompPolicy`) with Tetragon's
  spelling where the meaning matches. `Parse` reads documents with
  `file:line:column` errors, `Document.Validate` and `Document.Lint` return
  diagnostics with stable codes (SP1xxx errors, SP2xxx warnings and infos),
  and `Document.Compile` turns the rules into a `seccomp.Policy` that
  `Compiled.OCI`, `Compiled.Docker` and `Compiled.BPF` write. A rule names
  system calls, built-in or user `@groups`, `@systemd:` groups of a pinned
  systemd release and `!exclusions`, with an action (`Allow`, `Log`, `Errno`,
  `Trap`, `Trace`, `Notify`, `KillThread`, `KillProcess`), per-ABI
  `architectures`, a target (architectures, kernel, action fallback) and the
  runtime pass-through of OCI. The most restrictive action wins and the order
  of rules never matters. Tetragon spellings the language does not use get an
  error that says what to write. `extends` and `target.profile` are
  reported as not supported yet (`matchArgs` is covered below). The 56 built-in groups are in
  `groups.yaml`; the baseline `internet-facing-daemon` (69 calls on x86_64)
  is a builtin, `policy.Builtin`, and its source table is in
  `seccomp/policy/testdata/baselines`. The baseline evolves while the
  language is v1alpha1; every change to it, and to a group, is listed here
  with the calls added or removed. The tests compare Docker's default profile
  in the language with `ParseDocker` on moby's JSON, and libseccomp 2.6.0
  with our OCI output on all six architectures; `nginx:stable` runs under
  the compiled baseline (`go test -tags docker`). The command has `validate`,
  `lint`, `compile -to oci|docker|bpf|systemd` and `groups`. The schema is
  `schema/seccomppolicy.v1alpha1.json`; `make schema-test` checks it with a
  validator in a module of its own, and a workflow publishes it with GitHub
  Pages from tags when Pages is available. See `docs/policy.md`.
- Package `loadcheck`: `Probe` also measures the seccomp actions (from
  `actions_avail`, or `SECCOMP_GET_ACTION_AVAIL` where the file is missing),
  the filter flags (each tried with an allow filter in a child process), the
  user notification features (`SECCOMP_GET_NOTIF_SIZES`, `NOTIF_ADDFD` and
  the `CONTINUE` flag, asked of a listener in a child) and which system calls
  the kernel implements on its architecture. `ProbeOptions.Syscalls` picks the
  method: `SyscallTracefs` (default) looks for the `sys_enter_*` event,
  `SyscallKallsyms` for the entry point in `/proc/kallsyms`, and
  `SyscallExecute` calls every system call with invalid arguments and takes
  `ENOSYS` as absent. The last one returns `ErrNotDisposableKernel` unless
  `LOADCHECK_DISPOSABLE_KERNEL=1`, which the virtual machines of `make
  loadcheck` set. On the 13 pinned kernels the three methods agree and the
  probed set equals `features.Mainline` of the series, apart from the
  differences listed in `features/testdata/mainline_exceptions.txt`.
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
- Package `ebpf`: `WithFeatures` makes `Verify` and `New` reject the
  instruction set features, helper IDs, kfunc calls and map-value loads that a
  `*features.Set` marks absent, and `New` the map types of `WithMaps` that it
  marks absent. `WithProgramType` makes the helper check per program type for
  sets that have that data, and `WithStrictFeatures` also rejects what the set
  does not know. `WithKernel(v)` is now `WithFeatures(features.Mainline(v))`,
  with the same errors as before for programs; it also rejects the maps of
  `WithMaps` whose type is newer than `v`.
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
- Package `seccomp`: systemd seccomp directives. `ParseSystemd` reads
  `SystemCallFilter=`, `SystemCallErrorNumber=`, `SystemCallArchitectures=`
  and `SystemCallLog=` into a `Policy` with the exact semantics of a pinned
  systemd release (`SystemdOptions.Release`): the `@default` baseline of an
  allow list, `~` lists, `:errno` and `:kill`, accumulation and reset, the
  ENOSYS of allow lists from v255, the `write` exemption from v256, and the
  architecture filter. `Policy.MarshalSystemd` writes a drop-in, failing with
  `ErrNotRepresentable` for argument conditions and the rest of what systemd
  cannot say, with a `Lossy` mode that only ever tightens and a `Groups`
  mode that compresses into `@groups`. `SystemdDirectives` is the layer
  between text and `Policy` (`ParseSystemdDirectives`, `Marshal`,
  `Policy`, `Policy.SystemdDirectives`). The group tables of systemd 245,
  249, 252, 255, 256, 257, 258 and 259 are pinned per patch release and
  listed by `SystemdReleases`, `SystemdGroups` and `SystemdGroup`; they are
  generated by `internal/mksystemd` as name lists from the systemd sources
  (LGPL-2.1, attribution in the file; see `testdata/systemd/SOURCES.md`).
- Package `seccomp`: a systemd oracle. `testdata/systemd/oracle/gen.sh` boots
  each distro's own systemd (Ubuntu 20.04, 22.04, 24.04 and 26.04, Debian 12
  and 13, Fedora 41 and 43, images pinned by digest) in a privileged
  container, starts fixture units and dumps the installed filters with
  `PTRACE_SECCOMP_GET_FILTER`; the goldens are committed and the tests check
  that the policy of `ParseSystemd` gives the same verdicts on every call, and
  that the group tables equal `systemd-analyze syscall-filter`.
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

- Package `seccomp`: `ParseSystemd` of an allow list for systemd 255 and later
  gave the configured error to the calls that `@known` has only through its
  nested `@obsolete` group (`tuxcall`, `uselib`, `vserver` and others on
  x86_64). systemd does not expand that group there and answers them with
  ENOSYS, as the x86_64 oracle shows.
- Package `seccomp/policy`, systemd output: on systemd 252 to 257
  `RestrictNamespaces=~...` also blocks the time namespace, so the drop-in now
  lists the namespaces that stay allowed for those releases.
  `RestrictSUIDSGID=` stands for a policy with the `fchmodat2` rule from 252 on
  (the pinned v252.39 has it), and before 252 for one without an `open` rule for
  arm on aarch64. `MemoryDenyWriteExecute=` is no longer written for systemd 255
  and later, which use `prctl(PR_SET_MDWE)` instead of the filter on Linux 6.3
  and later; such a policy fails with SP1040 there.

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
