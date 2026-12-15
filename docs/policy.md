# The seccomp policy language

Package `seccomp/policy` reads a YAML language for seccomp policies and
compiles it to OCI or Docker seccomp JSON and to raw classic BPF. The command
`bpf-seccomp` wraps it. The language is `v1alpha1`: it can still change.

This release covers rules that name system calls. Argument conditions
(`matchArgs`), layering over a baseline (`extends`), systemd drop-ins and
distribution profiles come later and are reported as "not supported yet"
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
bpf-seccomp groups [NAME]
```

`-arch`, `-kernel` and `-fallback` override the `target` of the file. `bpf`
writes `struct sock_filter` records, little endian. OCI JSON has no per
architecture rules; a policy that has them goes out as Docker JSON, or for one
architecture.

Every diagnostic has `file:line:column`, a code and the rule name:

```
policy.yaml:8:18: error SP1010: unknown syscall "wirte" (did you mean write?) (rule allow-serve)
```

Codes SP1xxx are errors, SP2xxx are warnings and infos. They keep their
meaning across releases.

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
