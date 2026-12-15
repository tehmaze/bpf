# The seccomp policy language

Package `seccomp/policy` reads a YAML language for seccomp policies and
compiles it to OCI or Docker seccomp JSON, to a systemd drop-in and to raw
classic BPF. The command `bpf-seccomp` wraps it. The language is `v1alpha1`: it can still change.

This release covers rules that name system calls. Argument conditions
(`matchArgs`), layering over a baseline (`extends`) and distribution profiles
come later and are reported as "not supported yet"
(code SP1006), not ignored.

## A policy

```yaml
apiVersion: seccomp.tehmaze.github.io/v1alpha1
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

The spelling follows Tetragon's TracingPolicy where the meaning is the same.
Where it differs, the error says what to write: `Override` is `Errno`,
`Sigkill` is `KillProcess`, `sys_write` is `write`, `list:name` is `@name`.

## The command

```sh
bpf-seccomp validate policy.yaml
bpf-seccomp lint policy.yaml
bpf-seccomp compile -to oci -arch x86_64 policy.yaml > seccomp.json
bpf-seccomp compile -to docker -builtin internet-facing-daemon > profile.json
bpf-seccomp compile -to bpf -o filter.bin policy.yaml
bpf-seccomp compile -to systemd -systemd 257 -arch x86_64,x86,x32 policy.yaml > 10-seccomp.conf
bpf-seccomp groups [NAME]
```

`-arch`, `-kernel`, `-fallback` and `-systemd` override the `target` of the file. `bpf`
writes `struct sock_filter` records, little endian. OCI JSON has no per
architecture rules; a policy that has them goes out as Docker JSON, or for one
architecture.

Every diagnostic has `file:line:column`, a code and the rule name:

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
newest pinned release is used (245, 249, 252, 255, 256, 257, 258 and 259 are
pinned). `-groups` compresses call lists into the groups of the target release
wherever a group's calls all get the same verdict; without it the drop-in lists
names, so its meaning does not depend on the systemd that reads it.

systemd installs filters for the architectures of the machine only (x86_64 with
x86 and x32; aarch64 with arm). The machine comes from `target.architectures`
when they are one family or one architecture, or from `-native`. A policy for
more than one family, which is the default of all six architectures, is cut
down to the family of x86_64 and the rules left out are reported (SP2011).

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
the policy does, and fails for what only a looser verdict could express.
Argument conditions will not be representable either, when `matchArgs` arrives.

systemd's own libseccomp decides which call names it knows. A call newer than
that is left out of the filter without an error: on Debian 12 and Ubuntu 24.04
(libseccomp 2.5.x) `statmount` and `listmount` are not denied by a drop-in that
names them. Set `target.kernel` to the kernel of the libseccomp to say so.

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
hardware access, key rings, eBPF, userfaultfd, NUMA placement and obsolete
calls. It is a builtin: `bpf-seccomp compile -builtin internet-facing-daemon`
or `policy.Builtin`. It leaves out the calls a daemon needs to drop
privileges (`setuid` and friends, `chown`, `chroot`) and the argument rules,
which wait for `matchArgs`.

The baseline evolves while the language is `v1alpha1`, and every change is in
the CHANGELOG. The table it was drafted from is
`seccomp/policy/testdata/baselines/sources.tsv`, with the decision for every
call on which the sources disagree.

## The schema

`schema/seccomppolicy.v1alpha1.json` is a JSON Schema (draft 2020-12) for
editors. Put this line first in a policy file to use it:

```yaml
# yaml-language-server: $schema=https://tehmaze.github.io/bpf/schema/seccomppolicy.v1alpha1.json
```

A workflow publishes the file with GitHub Pages from tags. It needs a public
repository or a plan with Pages for private ones; without Pages it skips the
step with a warning. `make schema-test` checks the schema with a third-party
validator in a module of its own, `seccomp/policy/schematest`.

## Tests

The tests check the language against other implementations: Docker's default
profile written in the language gives the verdicts of `ParseDocker` on moby's
JSON for every system call number, and libseccomp 2.6.0 compiles our OCI
output to the same verdicts on all six architectures (`go generate -tags
fixtures` refreshes it). `go test -tags docker -run TestDockerNginx
./seccomp/policy` runs `nginx:stable` under the compiled baseline.

The systemd output is checked against real systemd. For each pinned release the
baseline drop-in is in `seccomp/policy/testdata/systemd/<distro>/`, for x86_64
and aarch64, with and without `-groups`. The oracle (`SDO_UNITS` mode of
`seccomp/testdata/systemd/oracle/gen.sh`, which needs Docker) installs it as a
drop-in in a privileged container with the distro's own systemd as init, dumps
the filters the kernel holds for the service with `PTRACE_SECCOMP_GET_FILTER`,
and the tests run those filters on every call of every architecture of the
machine and compare them with the compiled policy. A one-shot unit with the same
drop-in calls `mount`, `reboot`, `swapoff` and `settimeofday` and records
`EPERM` for each, next to a control run that gets other errors. The goldens are
from an aarch64 host; no eBPF program is loaded.
