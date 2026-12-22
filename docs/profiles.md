# Feature profiles

A kernel version says little about what a distribution kernel can do. RHEL 9
runs Linux 5.14, and its BPF subsystem carries most of what mainline has
gained up to 6.x: bpf_loop, timers, dynptrs, the BTF kinds, the bloom filter
map. Gating on "5.14" would reject programs that load there, and "6.1" would
accept programs that do not. This module gates on features instead.

A `kernel.Set` says, for one kernel, whether each feature is present,
absent or unknown. A profile is a set that was measured, in a virtual machine,
on the kernel package of a distribution. `kernel.Profile` returns one by
name:

```go
rhel, err := kernel.Profile("rhel-9") // the newest RHEL 9 minor release
if err != nil {
	return err // wraps kernel.ErrUnknownProfile, and lists the names there are
}
err = ebpf.Validate(prog, ebpf.WithFeatures(rhel), ebpf.WithProgramType(progs.TypeXDP))
```

`kernel.Mainline(v)` is the same kind of set for a mainline release, computed
from the tables of the kernel sources, and `ebpf.WithKernel(v)` is
`ebpf.WithFeatures(kernel.Mainline(v))`. `kernel.Intersect` answers "runs
on all of these": a program that passes `Intersect(rhel9, ubuntu2404,
debian12)` loads on each of them.

## Features versus versions

| | Mainline set | Profile |
|---|---|---|
| Source | the uapi headers and verifier sources at each tag | a probe in a VM on the pinned kernel package |
| Covers | helpers, instruction set features, program, map and attach types, map flags, BTF kinds, limits, seccomp actions and flags, system calls | the same, measured, plus helpers and attach types per program type, the kernel configuration and the userspace versions |
| Per program type | unknown (the kernel decides in `get_func_proto`) | measured |
| Distribution backports | not seen | seen |

What a source does not know stays Unknown, and Unknown is allowed by default:
`ebpf.WithStrictFeatures` rejects it.

## The profiles

The names are rolling for the distributions that roll (`debian-12`,
`ubuntu-24.04-hwe`, `centos-stream-9`, `oracle-9-uek8`): the JSON pins the
exact kernel package and its hash, and the git history is the archive. RHEL
keeps one profile per minor release, since each is a fixed release; the kernel
is the newest z-stream of that minor release in the AlmaLinux vault, and
`rhel-9` and `rhel-10` are aliases of the newest minor release. The
`mainline-<series>` profiles are probed from the pinned mainline kernels of
the test matrix (ghcr.io/cilium/ci-kernels), which makes them the baseline the
distribution kernels are compared with.

A name that ends in `-arm64` is a profile of an arm64 kernel:
`oracle-9-uek8-arm64`, `mainline-6.12-arm64` and `mainline-6.18-arm64`. All
other profiles are of x86_64 kernels. The two architectures of one release can
differ. `Set.Arch` returns the architecture a profile was measured on, `x86_64`
or `aarch64`.

"Base" is the mainline release the kernel's version string starts with.
"Backported" counts the features that the profile has and that base lacks;
"missing" counts the features that base has and the profile lacks, mostly
configuration the distribution leaves out (`BPF_LIRC_MODE2`, the BPF LSM in
the boot list). Only features that both sides know are counted. The full list,
by feature, is in `kernel/testdata/backports.txt`.

<!-- profiles:begin -->

| Profile | Aliases | Kernel | Base | Backported | Missing |
|---|---|---|---|---|---|
| `centos-stream-10` |  | `6.12.0-295.el10.x86_64` | 6.12 | 9 | 3 |
| `centos-stream-9` |  | `5.14.0-775.el9.x86_64` | 5.14 | 82 | 2 |
| `debian-12` |  | `6.1.0-59-amd64` | 6.1 | 1 | 3 |
| `debian-13` |  | `6.12.122+deb13-amd64` | 6.12 | 0 | 2 |
| `oracle-10-uek8` |  | `6.12.0-209.119.7.2.el10uek.x86_64` | 6.12 | 1 | 2 |
| `oracle-9-rhck` |  | `5.14.0-741.37.1.el9_9.x86_64` | 5.14 | 82 | 2 |
| `oracle-9-uek7` |  | `5.15.0-327.226.5.4.el9uek.x86_64` | 5.15 | 3 | 2 |
| `oracle-9-uek8` |  | `6.12.0-209.119.7.2.el9uek.x86_64` | 6.12 | 1 | 2 |
| `oracle-9-uek8-arm64` |  | `6.12.0-209.119.7.2.el9uek.aarch64` | 6.12 | 0 | 5 |
| `rhel-10.0` |  | `6.12.0-55.43.1.el10_0.x86_64` | 6.12 | 0 | 3 |
| `rhel-10.1` |  | `6.12.0-124.56.5.el10_1.x86_64` | 6.12 | 1 | 3 |
| `rhel-10.2` | `rhel-10` | `6.12.0-211.74.2.el10_2.x86_64` | 6.12 | 3 | 3 |
| `rhel-9.0` |  | `5.14.0-70.30.1.el9_0.x86_64` | 5.14 | 1 | 8 |
| `rhel-9.1` |  | `5.14.0-162.23.1.el9_1.x86_64` | 5.14 | 16 | 8 |
| `rhel-9.2` |  | `5.14.0-284.30.1.el9_2.x86_64` | 5.14 | 48 | 8 |
| `rhel-9.3` |  | `5.14.0-362.24.2.el9_3.x86_64` | 5.14 | 55 | 5 |
| `rhel-9.4` |  | `5.14.0-427.42.1.el9_4.x86_64` | 5.14 | 69 | 5 |
| `rhel-9.5` |  | `5.14.0-503.40.1.el9_5.x86_64` | 5.14 | 73 | 5 |
| `rhel-9.6` |  | `5.14.0-570.62.1.el9_6.x86_64` | 5.14 | 81 | 2 |
| `rhel-9.7` |  | `5.14.0-611.55.1.el9_7.x86_64` | 5.14 | 82 | 2 |
| `rhel-9.8` | `rhel-9` | `5.14.0-687.66.2.el9_8.x86_64` | 5.14 | 82 | 2 |
| `ubuntu-22.04` |  | `5.15.0-208-generic` | 5.15 | 0 | 3 |
| `ubuntu-22.04-hwe` |  | `6.8.0-149-generic` | 6.8 | 0 | 3 |
| `ubuntu-24.04` |  | `6.8.0-155-generic` | 6.8 | 0 | 3 |
| `ubuntu-24.04-hwe` |  | `7.0.0-44-generic` | 7.0 | 0 | 3 |
| `ubuntu-26.04` |  | `7.0.0-48-generic` | 7.0 | 0 | 3 |
| `ubuntu-26.04-hwe` |  | `7.0.0-48-generic` | 7.0 | 0 | 3 |

<!-- profiles:end -->

## How they are made

The repository's test harness makes them. It is the Go module in
`internal/harness`, which is not part of the library download and is never
released. Its `bpf-loadcheck profile generate` boots the kernel of each profile
in qemu, runs a probe (`loadcheck.Probe`) in the guest, and combines the measurement with what the manifest pins: the package name,
hash and URL, a fixed list of about forty `CONFIG_` options read from the
packaged kernel config, and the versions of systemd, libseccomp, runc and
crun from the package index pinned next to the kernel. The probe loads small
programs and never attaches anything. It needs a kernel that can be lost, so
it runs only in the VM (`LOADCHECK_DISPOSABLE_KERNEL=1`).

The files are `kernel/profiles/<name>.json`, embedded in the package. They
have no timestamps, so probing the same kernel again gives the same bytes.

Run in `internal/harness`, the harness command shows and compares them:

```
bpf-loadcheck profile show rhel-9.4          what it is and how it differs from mainline 5.14
bpf-loadcheck profile diff rhel-9.4 rhel-9.5  what two profiles answer differently
bpf-loadcheck profile diff -markdown old/ new/ a pull request body for two directories
```

`make -C internal/harness profiles` regenerates all of them (it needs qemu, and
the kernels from `go run -C internal/harness ./cmd/bpf-distro fetch`).
`make -C internal/harness profiles-refresh` first resolves the newest kernel of
each profile and rewrites the manifest.

## Keeping them current

The workflow `.github/workflows/profiles.yml` runs weekly. It refreshes the
manifest, probes the profiles that changed, runs the profile tests and, when
something differs, force-pushes the branch `chore/profiles-refresh` and opens or
updates one pull request whose body is the readable diff ("helper bpf_loop:
absent -> present (xdp, sched_cls)"). When nothing differs it closes an open
pull request. The pull request is made with a GitHub App, so that CI runs on
it like on any other. A second workflow, `profiles-merge.yml`, squash-merges
that pull request when CI is green, the pull request is the app's, nobody
pushed since CI ran, and it changes only the manifest, the profiles, the two
files generated from them and the exceptions file. Anything else stays open for
a person. From the exceptions file the refresh only removes entries that no
profile needs any more, because the probe now decides them. A new difference
still fails the tests until someone adds it with a reason.

The setup is: a GitHub App installed on this repository only, with Contents
and Pull requests read and write; its ID as the repository variable
`PROFILES_APP_ID` and its private key as the secret
`PROFILES_APP_PRIVATE_KEY`.

## What the tests check

- Every profile parses, matches its manifest line (name and sha256) or its
  pinned mainline kernel, and round-trips byte for byte.
- Builds of one RHEL minor release by different projects (AlmaLinux and
  Rocky) have identical sets (`kernel/testdata/crosscheck`).
- The distributions that do not backport (Debian, Ubuntu, UEK 8) equal the
  mainline set of their base release, apart from the differences listed with
  a reason in `kernel/testdata/profile_exceptions.txt`. An entry that no
  difference needs fails too; `go test ./profiles -run TestNonBackporting
  -update` in `internal/harness` removes it.
- `kernel/testdata/backports.txt` and the table above are what the profiles
  say.

## Limits

- A profile has the system calls of its own architecture. Those of the others
  follow the since tables of the mainline release.
- `kernel.Mainline` describes x86_64, apart from the system calls. Use an
  `-arm64` profile for a feature on arm64.
- The sysctls are not recorded yet, and kfuncs and kernel modules are not
  part of a profile.
- A profile describes the kernel package, not a machine: a boot parameter,
  a loaded LSM or a lockdown can still change what a running system allows. The
  `bpf_lsm` capability is that of a kernel started without an `lsm=` parameter.
