# Changelog

All notable changes to the `tetragon` module are documented in this file. The
module versions on its own, tagged `tetragon/vX.Y.Z`, so that it tracks
Tetragon's releases and not the core library's.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the module intends to follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.3] - 2026-12-29

### Fixed

- Syscall lists match the system calls of Linux 6.13 to 7.4, such as
  `sys_fchroot`, which had no name in the tables of `github.com/tehmaze/bpf`
  v0.7.0. The module now requires v0.8.0.

## [0.1.2] - 2026-12-28

### Changed

- Requires `github.com/tehmaze/bpf` v0.7.0, so `go install` builds
  `bpf-tracing` with the core fixes up to that release.

## [0.1.1] - 2026-12-26

### Added

- Releases have `bpf-tracing` binaries for Linux, macOS, Windows and FreeBSD,
  with checksums and build attestations.

### Fixed

- `go install github.com/tehmaze/bpf/tetragon/cmd/bpf-tracing@latest` works. It
  failed because `go.mod` had a `replace` directive.

## [0.1.0] - 2026-12-26

### Added

- `tetragon`: parses, evaluates and lints USDT probes;
  `bpf-tracing lint -binary PATH=FILE` checks them against the binary.
- `tetragon`: `ReadExport` and `Session` keep the processes of different nodes
  apart; `Event.Node` names the node.
- `tetragon`: reads Tetragon TracingPolicy resources and exported events,
  evaluates kprobe, tracepoint, LSM and uprobe hooks, explains each verdict,
  and reports which selectors, values and actions never fired.
- `bpf-tracing`: `test`, `explain` and `coverage` commands for TracingPolicy
  files and recorded events.
- `bpf-tracing lint` checks a policy against a recorded kernel profile: that
  its hooks exist, that Override targets allow error injection, and that the
  kernel has the features the policy needs.
- `bpf-tracing diff` searches for events on which two policies act differently
  and prints a counterexample for each. `DiffReport.Capped` tells when the
  per-identity cap cut that search short.
- `bpf-tracing lint` flags a kprobe on a function in the kernel's kprobe
  blacklist.
- `schema/tracingpolicy.v1.8.0.json`, `v1.7.1.json` and `v1.7.0.json`: JSON
  Schemas for TracingPolicy files, for editors and CI.
- `tetragon`: checks policies against Tetragon v1.7.0 as well.
- `tetragon`: rejects uprobes in a `TracingPolicyNamespaced` from Tetragon
  v1.7.1 on; v1.7.0 still loads them, with a warning.
- `tetragon`: reads the uprobe fields `data`, `btfPath`, `binaryDigests` and
  `ignore` and the fd actions, and reports them as not evaluated;
  `bpf-tracing` always prints such warnings.
- `tetragon`: a verdict that depends on a part of the policy that is not
  evaluated is unknown (`Verdict.Unknown`), also for later events of a
  process whose baseline is in doubt, and `bpf-tracing test` does not count
  it as passed.
- `bpf-tracing lint` checks an `Override` by how it is carried out: fmod_ret
  for `security_` functions, `bpf_override_return` for system calls. It
  always prints what it cannot tell from the kernel's data, and warns about
  features of another architecture.
- `bpf-tracing lint` reports tracepoint arguments whose index is another field
  on the kernel (RHEL 9.3 and later 9.x), and LSM hooks on a kernel whose BPF
  LSM is not active.
- `bpf-tracing lint` cannot tell, instead of reporting an error, when a
  function or tracepoint is not in the kernel profile, because a module can
  have it. It suggests a listed name that is one typing error away.
- `docs/tetragon.md` lists the results that depend on the kernel or the agent's
  flags.
- `bpf-tracing lint` accepts kernels without kprobe-multi, and reports an
  `Override` on a `security_` function that Tetragon refuses with
  kprobe-multi.
- `tetragon`: a verdict that depends on namespaces or capabilities missing from
  the event is unknown instead of no match.
- `SubString` and `SubStringIgnCase` matches name the kernels they never match
  on, and `bpf-tracing lint` reports them there.
- `bpf-tracing lint` warns when it judges an arm64 kernel by the features of an
  x86_64 one, also those of a mainline release.
- `bpf-tracing lint` reports two kprobes on one function, which Tetragon
  refuses with kprobe-multi, a kprobe on a system call that arm64 programs do
  not make, and registers that a uprobe action cannot write.
- `bpf-tracing lint` flags a uprobe `Override` on kernels without uprobe
  register writes (Linux 6.18).

- `tetragon`: shared filter maps cover `InMap`, `NotInMap`, uprobe and USDT
  hooks, so a policy with several hooks can change verdict, as Tetragon does.
- `-no-uprobe-multi` and `EvalOptions.NoUprobeMulti` evaluate uprobes and USDT
  probes attached one by one, as Tetragon does on arm64.
