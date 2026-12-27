# The seccomp policy language

Package `seccomp/policy` reads a YAML language for seccomp policies and
compiles it to OCI or Docker seccomp JSON, to a Security Profiles Operator
`SeccompProfile`, to a systemd drop-in and to raw classic BPF. The command `bpf-seccomp` wraps it. The language is `v1alpha1`: it can still change.

This release covers rules that name system calls and test their arguments
(`matchArgs`), and layers over a baseline or another policy (`extends`).
Distribution profiles (`target.profile`) come later and are reported as "not
supported yet" (code SP1006) instead of being ignored.

## A policy

```yaml
apiVersion: seccomp.maze.io/v1alpha1
kind: SeccompPolicy
metadata:
  name: static-server
spec:
  defaultAction: Errno
  defaultArgError: EPERM
  groups:
    "@serve": ["@epoll", "@socket", "@read", "@write", "@futex", "@time", "@memory"]
  rules:
    - name: allow-serve
      syscalls: ["@serve", "@open", "@stat", "@fd", "@signal", exit_group, "!socketcall"]
      action: Allow
```

A `syscalls` list holds names (`read`), built-in or user groups (`@open`),
groups of systemd (`@systemd:system-service`, fixed by
`spec.groupVersions.systemd`) and exclusions (`!read`, `!@open`). They apply
from left to right and the first must not be an exclusion. Rules do not have
an order: when several match a call, the most restrictive action wins
(KillProcess, KillThread, Trap, Errno with the smaller errno first, Notify,
Trace, Log, Allow). A call no rule names gets `defaultAction`.

Actions are `Allow`, `Log`, `Errno` (with `argError`), `Trap`, `Trace` (with
`argMessage`), `Notify`, `KillThread` and `KillProcess`. `argError` is an
errno name, a number from 1 to 4095, or its negative, as Tetragon writes it.
A rule can be limited to some ABIs with `architectures`.

`badArchAction` is the verdict for a call from an architecture outside the
target. Its values are `KillThread` (the default), `KillProcess`, `Trap`, `Log`
and `Allow`; `Errno` and `Trace` cannot carry their argument there and are an
error. `KillProcess` also stops the other threads of a process that switches
ABI, so raw BPF output reports a `KillThread` as SP2005. OCI and Docker JSON
cannot say `KillProcess` and systemd refuses it (SP1040), so the other formats
do not report SP2005.

In OCI and Docker JSON the message of `Trace` goes out as `errnoRet`, which is
where the format carries it. Docker JSON omits `errnoRet` for `EPERM`, because
Docker returns `EPERM` for an entry without one.

`target.kernel` must be 4.19 or newer, the oldest release whose system call
tables are recorded (SP1024). `metadata.labels` and `metadata.annotations` are
validated and not written to any output.

The spelling follows Tetragon's TracingPolicy where the meaning is the same.
Where it differs, the error says what to write: `Override` is `Errno`,
`Sigkill` is `KillProcess`, `sys_write` is `write`, `list:name` is `@name`.

## Arguments

A rule applies to a call only when its `matchArgs` hold. The entries are
ANDed, as in a Tetragon selector, and the same `index` may appear twice.

```yaml
rules:
  - name: address-families
    syscalls: [socket]
    matchArgs:
      - index: 0
        operator: NotEqual
        values: [AF_UNIX, AF_INET, AF_INET6, AF_NETLINK]
        width: 64
    action: Errno
    argError: EAFNOSUPPORT
    architectures: [x86_64, x32, aarch64, arm, riscv64]
```

`index` is the position of the argument, 0 to 5. `operator` is one of:

| Operator | The argument is |
|---|---|
| `Equal` | equal to one of the values |
| `NotEqual` | equal to none of the values |
| `GreaterThan`, `LessThan`, `GreaterEqual`, `LessEqual` | above, below, at least or at most the one value (unsigned) |
| `InRange` | in one of the `"min:max"` ranges, inclusive |
| `NotInRange` | in none of them |
| `Mask` | has any bit of any value set (as Tetragon's `Mask`, `arg & 1 OR arg & 0x200`) |
| `AllBitsSet` | has every bit of the values set |
| `NoBitsSet` | has no bit of the values set |
| `MaskedEqual` | equal to one of the values after `arg & mask` (libseccomp's `SCMP_CMP_MASKED_EQ`) |

`Equal`, `NotEqual` and `Mask` follow Tetragon; `GT`, `LT`, `In`, `NotIn` and
`AnyBitSet` are errors that say what to write. The operators of Tetragon that
read strings, paths, ports or addresses have no equivalent: a seccomp filter
sees six integers and cannot follow a pointer.

A value is an integer (decimal, `0x`, `0o`, `0b`, or with a leading `0` for
octal; a negative one is taken modulo 2^width, so `-100` is `AT_FDCWD`), a
constant of the Linux uapi headers (`AF_INET`, `O_DIRECTORY`, `CLONE_NEWNS`,
`PROT_EXEC`, and so on: `AF_*`, `SOCK_*`, `IPPROTO_*`, `O_*`, `AT_*`,
`CLONE_*`, `PROT_*`, `MAP_*`, `PR_*`, `PER_*`, `F_*`, `MADV_*`, `FUTEX_*`,
`S_I*` and a few more), or constants joined with `|` (`O_RDWR|O_CREAT`). The
tables are generated per architecture from Linux v6.12 (see below), so a
constant that differs between architectures, `O_DIRECTORY` for one, makes the
rule apply with its own value on each of them; one that an architecture does
not define (`MAP_32BIT` on aarch64) is an error for a rule that applies there,
and `architectures` limits the rule. A value must fit the argument: 32 bits for
an `int`, and on i386, arm and x32 for every argument. Spellings of the C
library that the kernel headers lack are not there either, except
`SCHED_OTHER` and `MAP_ANON`.

### Width

The kernel takes many arguments as a C `int` and ignores the upper 32 bits of
the 64-bit register, but a filter sees the whole register. A deny rule that
compares all 64 bits of a family, written as `Equal [AF_UNIX]`, is bypassed by
`socket(0x100000001, ...)`, which creates the socket anyway. So a comparison
has the declared width of its argument, from a table generated from
`include/linux/syscalls.h` (`int`, `unsigned int`, `pid_t` are 32; pointers,
`long` and `size_t` are 64), and `width: 32` or `width: 64` overrides it. The
width table is `ArgWidth`. Lint warns about a deny rule with `Equal`,
`LessThan`, `LessEqual` or `InRange` that compares 64 bits of a 32-bit argument
(SP2020); `NotEqual` and the ordering operators in the other direction are safe
on the whole register, which is what systemd's own filters do and what OCI and
Docker JSON can say (libseccomp has no 32-bit compare, only a masked equality).
A mask below bit 32 gives the same verdict at both widths.

### i386

On i386 `socket`, `accept4` and the other socket calls, and the SysV IPC calls,
go through the multiplexers `socketcall` and `ipc`, which carry the arguments
behind a pointer where no filter can test them. A rule with `matchArgs` on such
a call is an error (SP1055) for a target that includes i386, unless the rule
has `architectures` that leave i386 out. The docker default profile and the
baseline do that and say so.

### What libseccomp can say

An OCI runtime hands the profile to libseccomp, which takes one comparison of
an argument per rule and which does not choose the most restrictive of rules
that overlap. `Compiled.OCI` and `Compiled.Docker` therefore write
`NotEqual` with several values as the arguments below the lowest value, above
the highest and equal to one in between (as systemd writes
`RestrictAddressFamilies=`), and a range of at most 64 values as those values;
a rule that cannot be said that way, and two rules that can match the same call
with different actions, are errors that wrap `seccomp.ErrNotRepresentable`.

## Layers

A policy can extend baselines and other policies. Each entry of `extends` is a
layer with its own rules and its own `defaultAction`, and the policy itself is
the last layer:

```yaml
spec:
  extends:
    - builtin: internet-facing-daemon
      drop: ["@keyring"]
      digest: sha256:eefca2a510201bc9b017b706e8d0a6f0d89bb0028c9c5068a185bbb055a81611
    - path: ../baselines/team.yaml
  defaultAction: Errno
  defaultArgError: EPERM
  rules:
    - name: serve
      syscalls: ["@socket", "@epoll", "@read", "@write"]
      action: Allow
```

An entry names a shipped baseline (`builtin`) or a file (`path`, relative to
the file that extends it, holding one policy). Layers nest, and a cycle is an
error (SP1061). A layer that sets `target.architectures` must set the same
ones as the policy (SP1062) unless `-arch` overrides both; the other fields of
`target` come from the policy at the top, which checks every layer with them.

A call gets the verdict that the layers would give as separate filters
installed one after the other, the layers of an entry first and the policy
last. The kernel keeps the most restrictive class of all the verdicts:
kill-process, kill-thread, trap, errno, notify, trace, log, allow. Between two
verdicts of the same class the newest filter wins, so when a baseline denies a
call with `EPERM` and the policy denies it with `EACCES`, the call fails with
`EACCES`. An allow list over a deny list allows a call only when both allow
it. Lint reports a rule of the policy that a layer overrides (SP2030), with
the rule or default of the layer that wins.

`drop` takes selectors, as `syscalls` does, and makes the layer abstain on
those calls: they count as allowed by that layer, and the other layers decide
them. It applies to the layers the entry extends as well. A drop of a call the
layer already allows on every target architecture is an error (SP1063), which
catches typos and stale drops. Lint reports every drop as a warning (SP2031),
so drops show in review.

Lint reports the content hash of every builtin layer as an info (SP2032): the
SHA-256 of the layer's canonical expansion, its rules per architecture after
groups are expanded, compiled for all architectures and the newest kernel,
before drops. A `digest` on an entry pins it: when the content changes,
compilation fails (SP1064) and the error points to the changelog. Without a pin
a changed baseline compiles, and the hash in the manifest and in the drop-in
header shows the change.

A digest is an algorithm, a colon and the lower-case hex hash. This release
knows `sha256`, `sha384` and `sha512`; lint, the manifest and the drop-in
header report `sha256`. `digest` takes one digest or a list with at most one
per algorithm, and every digest of a known algorithm must match. A digest of an
algorithm the compiler does not know is a warning (SP2033) and is skipped, so a
pin can carry a new algorithm next to the old one while the tools that read it
are upgraded; a pin with no known algorithm is an error, because it would check
nothing.

```yaml
extends:
  - builtin: internet-facing-daemon
    digest:
      - sha256:eefca2a510201bc9b017b706e8d0a6f0d89bb0028c9c5068a185bbb055a81611
      - sha512:<128 hex digits>
```

Several layers compile to one filter for OCI, Docker and `bpf` output with
`seccomp.Stack`. The stacked policy has rules that never overlap, so it gives
the verdict of the separate filters on every call and every argument, and
libseccomp can take it. `seccomp.Stack` fails with `seccomp.ErrPolicyTooLarge`
when the rules grow past 4096, and with `seccomp.ErrNotStackable` when i386
would need a condition on a call behind `socketcall` or `ipc`.
`Compiled.CompileLayers` returns one program per layer instead, in the order
to install them. A test in a qemu VM installs both forms and compares the
kernel's verdict on every call number and on both sides of every condition.

`compile -manifest FILE` writes a JSON manifest next to the output: the
compiler and its version, the source, every layer with its hash and the calls
it drops, the default action and, per architecture, the calls of every
verdict (`"conditional"` for calls whose verdict depends on the arguments).
Commit the output and the manifest, and a change to a baseline shows as a
diff in CI.

## The command

```sh
bpf-seccomp validate policy.yaml
bpf-seccomp lint policy.yaml
bpf-seccomp compile -to oci -arch x86_64 policy.yaml > seccomp.json
bpf-seccomp compile -to docker -builtin internet-facing-daemon > profile.json
bpf-seccomp compile -to bpf -o filter.bin policy.yaml
bpf-seccomp compile -to oci -manifest seccomp.manifest.json policy.yaml > seccomp.json
bpf-seccomp compile -to systemd -systemd 257 -arch x86_64,x86,x32 policy.yaml > 10-seccomp.conf
bpf-seccomp import -from docker -arch x86_64,x32 default.json > policy.yaml
bpf-seccomp groups [NAME]
```

`import` turns an OCI, Docker or SPO profile into a policy with the same
verdicts. A Docker profile is resolved for one set of capabilities (`-caps`,
Docker's default set), architectures (`-arch`) and kernel (`-kernel`), which a
note names. A profile the language cannot say is an error that names the rule.

`-arch`, `-kernel`, `-fallback` and `-systemd` override the `target` of the file;
a bad `-arch` or `-kernel` is a usage error that names the flag. `spo` writes a
`SeccompProfile` of the Security Profiles Operator, named by `-spo-name` (by
default the name of the policy) and without a namespace, since the resource is
cluster scoped; like OCI it has no rules per architecture. `-spo-base NAME` writes `spec.baseProfileName` and
only the rules beyond the shipped baseline `NAME`; the operator merges a base by
union, so a policy that denies what the baseline allows is refused. The resource
has no field for a default errno other than `EPERM` (SeccompProfile v1 of
security-profiles-operator 1.1.3), so such a policy is refused too. `oci`, `docker` and `spo` output ends with a newline.
`bpf` writes `struct sock_filter` records, little endian; `-no-optimize` writes
the program as the compiler lays it out, without the optimizer, and is a usage
error with another format. OCI JSON has no per
architecture rules; a policy that has them goes out as Docker JSON, or for one
architecture.

Every diagnostic has `file:line:column` (just the file when it has no position),
a code and the rule name. A file that is not YAML is reported the same way, with
SP1001, and the exit status is 1 as for any policy with errors:

```
policy.yaml:8:18: error SP1010: unknown syscall "wirte" (did you mean write?) (rule allow-serve)
```

Codes SP1xxx are errors, SP2xxx are warnings and infos. They keep their
meaning across releases.

## The systemd drop-in

`compile -to systemd` (`Compiled.Systemd`) writes the `[Service]` directives
that make systemd install the filter of the policy: `SystemCallFilter=`
(an allow list, or `~` lines per errno for a deny list), `SystemCallErrorNumber=`,
`SystemCallArchitectures=` and, from systemd 249, `SystemCallLog=`. The drop-in
starts with empty assignments that reset what the vendor unit sets (`-no-reset`
leaves them out) and has a header with the source file, the policy name and
the release and machine it was written for. Install it as
`/etc/systemd/system/NAME.service.d/10-seccomp.conf`.

Two settings pick the systemd, and they do different things. `target.systemd`
(or `-systemd`) is the release that reads the drop-in: it decides which
directives exist (no `SystemCallLog=` and no `:ERRNO` suffix before 249) and
which `@groups` the compressed form may use. `spec.groupVersions.systemd` only
fixes what a `@systemd:` selector in the policy means. With neither set the
newest release is used, which is 262 (every release from 245 to 262
has a group table; any other release, such as 244 or 263, is rejected with SP1026). `-groups` compresses call lists into the groups of the target release
wherever a group's calls all get the same verdict; without it the drop-in lists
names, so its meaning does not depend on the systemd that reads it.

systemd installs filters for the architectures of the machine only (x86_64 with
x86 and x32; aarch64 with arm). The machine comes from `target.architectures`
when they are one family or one architecture, or from `-native`. A policy for
more than one family, which is the default of all six architectures, is cut
down to the family of x86_64 and the rules left out are reported (SP2011).
`-native ARCH` names the machine and cuts the policy to the family of that
machine. `SystemCallArchitectures=` is written with `native` when the policy has
one architecture, with the names of the architectures when it has some but not
all of the family of the machine, and not at all (only the empty reset) when it
has the whole family.

What a drop-in cannot say is an error at the rule, with `file:line:column` and
the code SP1040:

```
policy.yaml:10:7: error SP1040: systemd cannot express kill-thread (systemd kills the whole process) (calls: reboot) (rule nuke)
```

That covers `KillThread` (systemd kills the process), `Trap`, `Trace` and
`Notify`, a rule for some architectures only on a unit that has more, a
`badArchAction` other than systemd's, a default that is not an errno, kill or
allow, and a deny of a call systemd always lets through (`write` from v256.17;
no deny of it works). `-lossy strict` (`Lossy: LossyStrict`) writes the most
restrictive verdict systemd has instead and reports every replacement as an
info (SP2010): kill-thread, trap and a rule that applies to some architectures
only become kill-process or an errno on all of them. It never allows more than
the policy does, and fails for what only a looser verdict could express. That
includes `badArchAction: KillProcess`: systemd kills only the thread for other
architectures, so use `KillThread` (or an errno) for systemd targets.

### Arguments in a drop-in

A systemd service can filter arguments only through directives that install
filters of their own: `RestrictAddressFamilies=`, `RestrictNamespaces=`,
`LockPersonality=`, `MemoryDenyWriteExecute=`, `RestrictSUIDSGID=` and
`RestrictRealtime=`. The drop-in uses one when the rules of the policy for its
calls give the verdicts of that filter: the policy without those rules, stacked
with the filter that the pinned release installs, answers every call as the
policy does, on every combination of the argument values the conditions tell
apart (and the same with garbage in the upper half). The filters are written
from `seccomp-util.c` of systemd 245 to 259; for instance
`RestrictAddressFamilies=AF_UNIX AF_INET` is a 64-bit test of the family, so
`socket` is `NotEqual [AF_UNIX, AF_INET]` with `width: 64` and the error
`EAFNOSUPPORT`, and `LockPersonality=yes` is `personality` `NotEqual [PER_LINUX]`
with `width: 64` and `EPERM`. Such a rule at the default width is stricter than
systemd's filter, and is an error in a drop-in (SP1040), as is any other
argument condition. Each directive written is reported as an info (SP2023).
Before systemd 252 there is no `RestrictNamespaces=` that says what the baseline's
namespace rules say: its `yes` lacks `CLONE_NEWTIME` (from 247) and the `clone3`
rule (from 252). In systemd 252 to 257 the `~` form blocks the time namespace
as well, so for those releases the drop-in lists the namespaces that stay
allowed (`RestrictNamespaces=cgroup ipc mnt pid uts time` where 258 gets
`~net user`). `RestrictSUIDSGID=` filters `fchmodat2` from the pinned 252
(v252.39) on, and before 252 a systemd built for aarch64 leaves `open` out of
the filter of arm. From systemd 254 `MemoryDenyWriteExecute=` installs no
filter on a kernel with `prctl(PR_SET_MDWE)` (Linux 6.3 and later); the kernel's
rule is not the filter of the model, so a drop-in for 254 and later never uses
the directive. Each of these models is checked against real systemd (see
[Tests](#tests)).

systemd's own libseccomp decides which call names it knows. A call newer than
that is left out of the filter without an error: on Debian 12 and Ubuntu 24.04
(libseccomp 2.5.x) `statmount` and `listmount` are not denied by a drop-in that
names them. Set `target.kernel` to the kernel of the libseccomp to say so.

### Layers in a drop-in

A directive such as `RestrictAddressFamilies=` is found per layer, from that
layer's rules alone. Two layers that need the same directive are an error
(SP1040), because systemd merges the lists of repeated assignments instead of
intersecting them. The rest of the layers is stacked as for OCI and written as
one `SystemCallFilter=` set. The header names every layer, its policy, its
content hash and the calls it drops.

## The groups

The built-in groups are our own set, kept in `seccomp/policy/groups.yaml`
with a description and a rationale for each. `bpf-seccomp groups` lists them
with their size, and `bpf-seccomp groups open` lists the calls of one. A name
an architecture does not have is skipped there, and a group member that the
target kernel does not have yet is left out.

There are 56 groups: accounting, admin-host, aio, bpf, chown, chroot, clock-
set, copy, cpu-emulation, cwd, debug, epoll, eventfd, exec, fd, fs-attr, fs-
create, futex, handle, identity, io-uring, ioctl, ipc-posix-mq, ipc-sysv,
keyring, landlock, memfd, memory, module, mount, namespace, notify, numa,
obsolete, open, personality, poll, process, random, raw-io, read, reboot,
rlimit, sched, seccomp, setid, signal, socket, stat, swap, sync, sysinfo,
time, userfaultfd, write and xattr.

## The baseline

`internet-facing-daemon` is a deny list (default `Allow`, denied calls fail
with `EPERM`) of calls a network daemon has no use for: mounting, kernel
modules, rebooting, swap, setting the clock, debugging other processes, raw
hardware access, key rings, io_uring, eBPF, userfaultfd and obsolete
calls. It is a builtin: `bpf-seccomp compile -builtin internet-facing-daemon`
or `policy.Builtin`. It leaves out the calls a daemon needs to drop
privileges (`setuid` and friends, `chown`, `chroot`).

Its argument rules are the ones daemons set in their unit files
(`seccomp/policy/testdata/baselines/arg-rules.tsv` has the evidence: how many
of the units of Debian, Ubuntu, Fedora and AlmaLinux packages set each
directive, and what the profiles of Docker and containers-common do):
`socket` fails with `EAFNOSUPPORT` for every family but `AF_UNIX`, `AF_INET`,
`AF_INET6` and `AF_NETLINK` (as `RestrictAddressFamilies=`); `clone` and
`unshare` fail with `EPERM` with any `CLONE_NEW*` flag, `clone3` fails with
`ENOSYS` so that callers fall back to `clone`, and `setns` is denied (as
`RestrictNamespaces=yes`); and `personality` fails for every persona but the
default (as `LockPersonality=yes`). They leave i386 out, as systemd does: the
socket calls go through `socketcall` there. OCI JSON has no per architecture
rules, so the baseline goes out as OCI per architecture, or as Docker JSON for
all of them.

Three more builtins are for interactive SSH hosts. `ssh-shell-production`
is a deny list that keeps login, `sudo` and `su` working and kills on module
loading, kexec, raw I/O and CPU emulation. `ssh-shell-staging` and
`ssh-shell-development` extend it and drop the debugging calls, and in
development `@bpf` as well.

`runtime-default` is the allow list that containerd gives a Kubernetes
`RuntimeDefault` pod with the default capabilities, for a policy to extend.

[Built-in baselines](baselines.md) summarizes the baselines. The reason for each
rule of a builtin, the risk of the calls it denies and its references to MITRE
ATT&CK, NIST CSF, NIST SP 800-53, MITRE D3FEND and CIS Benchmarks are the
comment above the rule in its file under `seccomp/policy/builtin`, and a test
fails when a rule lacks it.

The baseline evolves while the language is `v1alpha1`, and every change is in
the CHANGELOG. The table it was drafted from is
`seccomp/policy/testdata/baselines/sources.tsv`, with the decision for every
call on which the sources disagree.

## The schema

`schema/seccomppolicy.v1alpha1.json` is a JSON Schema (draft 2020-12) for
editors. Put this line first in a policy file to use it:

```yaml
# yaml-language-server: $schema=https://bpf.maze.io/schema/seccomppolicy.v1alpha1.json
```

A workflow publishes the file with GitHub Pages from tags. It needs a public
repository or a plan with Pages for private ones; without Pages it skips the
step with a warning. `make schema-test` checks the schema with a third-party
validator in a module of its own, `seccomp/policy/schematest`.

## The constants and widths

`seccomp/testdata/uapi/gen.sh` reads the uapi headers of Linux v6.12 for
x86_64, x32, i386, arm, aarch64 and riscv64 in a pinned container (clang
`-dM -E`, and the compiler evaluates each constant for its target) and
`include/linux/syscalls.h`, and keeps names and numbers only: `consts.tsv` (658
constants) and `widths.tsv` (506 system calls). `internal/mkconsts` turns them
into the Go tables `zconsts.go` and `zwidths.go`. `policy.Constant` and
`policy.ArgWidth` read them. The uapi headers are GPL-2.0 with the Linux
syscall note; the extracted values are facts and the headers are not kept (see
`provenance.md`). The calls whose prototype is not in `syscalls.h` (removed
long ago, or private to an architecture) have no width and are compared as 64
bits, with an info from Lint (SP2022). A width for a type narrower than 32 bits
(`umode_t`, for one) is 32, the narrowest the filter can test.

## Tests

The tests check the language against other implementations: Docker's default
profile written in the language, argument conditions included (`socket`,
`socketpair`, `personality`, `clone`), gives the verdicts of `ParseDocker` on
moby's JSON for every system call number and for the argument values its
conditions test, on every architecture, with two intended differences that the
test lists (i386's socket calls, whose conditions no filter can test, and
`personality`, which reads an `unsigned int`). libseccomp 2.6.0 compiles our OCI
output to the same verdicts on all six architectures, argument values included
(`go generate -tags fixtures` refreshes it). The constants agree with the tables
of package `syscall`, which come from another pipeline, and with the kernel of
a virtual machine (`make -C internal/harness loadcheck`), where a deny rule on a socket family is
tried against `socket(0x100000001, ...)`. The workload tests below run nginx
under the compiled baseline.

Layers are checked three ways. `seccomp.Stack` is compared with the separate
layers on random policies and under a fuzzer, on every call and on both sides
of every condition. `testdata/examples/echo-server.yaml` and the nested
fixtures in `testdata/layers` give the same verdicts stacked, as Docker JSON
and as separate layers, and libseccomp compiles the stacked echo server to the
same verdicts on all six architectures. In the VM the kernel runs both forms,
and its verdicts must match each other and `Evaluate` on every x86_64 call
number and every boundary value.

The systemd output is checked against real systemd. For each pinned release
the drop-ins are in `seccomp/policy/testdata/systemd/<distro>/`, for x86_64
and aarch64: the baseline with and without `-groups`, the baseline with its
argument rules (`baseline-args*`, from 252), and a policy per directive
(`directive-*`, from `testdata/systemd/directives/*.yaml`) on each release
where the directive says that policy exactly. The oracle (`SDO_UNITS` mode of
`seccomp/testdata/systemd/oracle/gen.sh`, which needs Docker) installs each as
a drop-in in a privileged container with the distro's own systemd as init,
dumps the filters the kernel holds for the service with
`PTRACE_SECCOMP_GET_FILTER`, and the tests run those filters on every call of
every architecture of the machine and compare them with the compiled policy.
For a call with argument rules they try every argument value the conditions
tell apart, with garbage in the upper half too. A one-shot unit with the
baseline drop-in calls `mount`, `reboot`, `swapoff` and `settimeofday` and
records `EPERM` for each, next to a control run that gets other errors. The
aarch64 goldens are made on a developer machine and the x86_64 ones on an
x86_64 host, and a test fails when a release lacks the dumps of one machine.
The `systemd-oracle` workflow makes them anew weekly on x86_64 and fails when
they differ from the committed ones. No eBPF program is loaded. The
drop-ins of the ssh-shell baselines (`ssh-shell-*`, from 252) are among them.

## Tests of the built-in groups and baselines

Each built-in group and baseline has tests that it blocks what it names and
that ordinary use keeps working.

The verdict tests (`TestGroupVerdicts`, `TestGroupAnchors`,
`TestInternetFacingDaemonArgs`) run on every push and need nothing but
`groups.yaml`. For each group they compile a policy that denies only that group
and evaluate every system call number on every architecture with the compiled
filter: members get the denial, everything else is allowed, and a member an
architecture lacks is skipped there. The expected members come from the data
file itself, so a table of anchor calls written in the test (`groupAnchors`)
catches a call that is dropped from a group. The argument rules of the baseline
are tried on both sides of each condition, including values with bits set in the
upper half of the register.

The real-command tests need Docker and the network, so they sit behind the
`docker` build tag. `make grouptests` runs them.

- `seccomp/policy/testdata/grouptests.yaml` holds, for each group, `blocks`
  (commands that must fail under a policy that denies only that group) and
  `allows` (ordinary commands that must keep working under the same policy). The
  commands run in pinned images (by digest) with the profile written as Docker
  seccomp JSON (`docker run --security-opt seccomp=FILE`). The test data lives
  here, not in `groups.yaml` or the policy language.
- Every `blocks` entry also runs without the filter, with the same capabilities,
  as a control. The control must succeed or fail with a different error;
  otherwise the block would prove nothing, as a `mount` without `CAP_SYS_ADMIN`
  is `EPERM` either way. An entry adds only the capabilities its control needs,
  and no container is privileged. The helper `testdata/scall` makes one raw
  system call with arguments that fail before they act. The groups that
  container startup needs (`@exec`, `@memory`, `@read`, `@setid` and similar)
  stop the container from starting or crash the command; their entries say so,
  and their control is what makes them meaningful.
- `seccomp/policy/testdata/workloads/<builtin>/` holds a real workload of each
  baseline: `workload.yaml`, a script and the files it needs. The script runs on
  the host with `WORKLOAD_MODE` (`docker` or `systemd`), `WORKLOAD_BUILTIN` (the
  baseline), `WORKLOAD_FILTERED` (`0` in the control, `1` in the filtered run),
  `WORKLOAD_HTTP` and `WORKLOAD_HTTPS` (the published addresses), `WORKLOAD_SSH`
  (the published address of the port that the manifest's `ssh` names),
  `WORKLOAD_EXEC` (a prefix that runs a program inside the workload) and
  `WORKLOAD_RELOAD` (a command that reloads the service). `TestDockerWorkloads`
  runs it against the container under the whole compiled baseline, and
  `TestSystemdWorkloads` runs it against the distro's own service as a unit of
  the oracle's systemd containers (`seccomp/testdata/systemd/oracle`) with the
  baseline as a drop-in. Both run a control first and read `Seccomp:` from
  `/proc` to confirm that the filter is in force. The manifest names a pinned
  `image`, or a `dockerfile` whose `FROM` lines are pinned the same way, and may
  add capabilities with `caps` for one suite. `systemd.units` gives the unit per
  package family when the distros name it differently, and `build` lists Go
  programs of the module that the test builds for the container's architecture
  and copies in. A script may be shared by suites: the manifest's `script` is a
  path relative to the suite directory. The nginx workload serves a page over
  HTTP and TLS, writes its logs and reloads on `HUP`. The three `ssh-shell`
  workloads log in to the distro's sshd with a key made for the run, as an
  unprivileged user with passwordless sudo, and work as an administrator does:
  an interactive shell on a pty (`ls`, `ps`, `top`, `vi`, `tar` and `curl` to a
  local server), `sudo -i`, `su` and `passwd` with their passwords, and the
  `Seccomp:` line of the login shell, `sudo -i` and `su`, and its `NoNewPrivs:`. Staging and development
  add `strace`, `gdb` and `perf`, and development loads one trivial eBPF
  program; production and staging check that `strace` and the `bpf` call fail
  with a permission error.

`TestGroupTestsCoverage`, an ordinary test, enforces that each group has at
least one `blocks` entry, that each baseline has a workload suite, and that the
data names no unknown group.

In CI the job `builtin-tests` runs the real-command tests when `groups.yaml`, a
baseline, `grouptests.yaml` or a workload changed. It always starts, and finishes
at once when none of them changed. The weekly loadcheck workflow runs them
regardless.
