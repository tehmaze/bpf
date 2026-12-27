# Built-in baselines

A built-in baseline is a seccomp policy of the [policy language](policy.md)
that ships with the module. It is selected by name on the command line or in
Go, and compiles to the same outputs as a policy file: OCI and Docker JSON,
classic BPF and a systemd drop-in. A workload policy adds its own rules on top
of a baseline.

## Available baselines

| Name | Workloads | Default action | Summary |
|---|---|---|---|
| [`internet-facing-daemon`](#internet-facing-daemon) | Network daemons that serve requests from the internet | Allow | Deny list: no mounting, modules, rebooting, swapping, clock changes, debugging of other processes, raw hardware access, kernel key rings, io_uring, eBPF or obsolete calls. |
| [`runtime-default`](#runtime-default) | Containers, as the base that a workload policy narrows or widens | Errno | Allow list: what containerd gives a Kubernetes `RuntimeDefault` pod with the default capabilities. |
| [`ssh-shell-production`](#ssh-shell-production) | Interactive SSH hosts in production | Allow | Deny list for every login session: kills on kernel modules, kexec, raw I/O and CPU emulation; no mounting, swap, clock or host changes, debugging of other processes, eBPF, io_uring or new namespaces. Login, sudo, su and key rings keep working. |
| [`ssh-shell-staging`](#ssh-shell-staging) | Interactive SSH hosts in staging | Allow | `ssh-shell-production` with the debuggers allowed: `ptrace`, the calls that read other processes, and `perf_event_open`. |
| [`ssh-shell-development`](#ssh-shell-development) | Interactive SSH hosts for development | Allow | `ssh-shell-staging`'s drops plus eBPF, for bpftrace, bcc and bpftool. |

## internet-facing-daemon

### Purpose

Network daemons such as web servers, proxies, DNS servers and mail servers
process untrusted input. The baseline limits what an attacker can do after
compromising one by denying the calls such a daemon has no use for.

### What it denies

Everything else is allowed, so the baseline fits a daemon without a list of
the calls that daemon uses.

- Host administration: mounts, kernel modules, reboot and kexec, swap, setting
  the clock, the host and domain name, process accounting, quotas and the
  kernel log.
- Debugging of other processes: `ptrace`, `process_vm_readv`,
  `process_vm_writev`, `kcmp`, `pidfd_getfd` and `perf_event_open`.
- Raw hardware and CPU modes: I/O ports, PCI configuration space, the x86
  descriptor tables and `vm86`.
- Kernel interfaces with a record of privilege escalations and container
  escapes: eBPF, `userfaultfd`, the kernel key rings, io_uring,
  `open_by_handle_at`, `fanotify_init` and `setns`.
- Obsolete calls that no current libc uses.
- Argument rules: `socket` for every address family except `AF_UNIX`,
  `AF_INET`, `AF_INET6` and `AF_NETLINK`; `clone` and `unshare` with any
  `CLONE_NEW*` flag; and `personality` for every persona except the default.
  `clone3` is denied outright, so that callers fall back to `clone`.

Denied calls fail with `EPERM`, except that `socket` fails with
`EAFNOSUPPORT` and `clone3` with `ENOSYS`. A program that probes for a feature
takes its unprivileged path instead of being killed. Debuggers and crash-dump
tools need a policy without the debugging rule.

### What it protects against

- Privilege escalation through kernel code that a daemon never needs: eBPF,
  userfaultfd, io_uring, rarely used socket families, user namespaces and
  obsolete calls.
- Container escape through mounts, file handles, namespaces and key rings.
- Rootkits and tampering with the host through kernel modules, kexec, raw
  hardware access and eBPF.
- Process injection and memory theft from other processes.
- Loss of evidence and trust in the host through changes to the clock,
  process accounting and the kernel log.
- Denial of service through reboot and swap changes.
- Network sniffing through packet sockets.

**Deny list caveat.** This baseline allows by default. A system call that the
tables of this release do not know, such as one of a newer, vendor or custom
kernel, passes it, and OCI, Docker and systemd output cannot refuse such a call.
A libseccomp older than a denied call also leaves that call allowed. Check the
host with `bpf-seccomp check -builtin internet-facing-daemon`.

### Usage

On the command line:

```sh
bpf-seccomp compile -to docker -builtin internet-facing-daemon > profile.json
bpf-seccomp compile -to systemd -systemd 257 -arch x86_64 -builtin internet-facing-daemon > 10-seccomp.conf
```

In Go:

```go
file, err := policy.Builtin("internet-facing-daemon")
if err != nil {
	return err
}

compiled, err := file.Documents[0].Compile(policy.Target{Architectures: []string{"x86_64"}})
if err != nil {
	return err
}

profile, err := compiled.OCI()
```

### Reasons, risks and references

The reason for each rule, the risk it mitigates and its references to MITRE
ATT&CK, NIST CSF, NIST SP 800-53, MITRE D3FEND and CIS Benchmarks are the
comment above the rule in
[internet-facing-daemon.yaml](../seccomp/policy/builtin/internet-facing-daemon.yaml).
The header of that file gives the version of each framework and the notices
that go with them. The calls that each group contains are in
[groups.yaml](../seccomp/policy/groups.yaml), and the table the list was drafted
from is in
[testdata/baselines](../seccomp/policy/testdata/baselines).

## runtime-default

### Purpose

The profile a Kubernetes pod gets with `seccompProfile: {type: RuntimeDefault}`
on containerd, as a policy that another policy can extend. It is containerd
v2.4.4's default for its default capabilities (`CHOWN`, `DAC_OVERRIDE`,
`FSETID`, `FOWNER`, `MKNOD`, `NET_RAW`, `SETGID`, `SETUID`, `SETFCAP`,
`SETPCAP`, `NET_BIND_SERVICE`, `SYS_CHROOT`, `KILL`, `AUDIT_WRITE`). Ordinary
containers such as web servers and application runtimes run under it.

### What it denies

Every call that is not on the list fails with `EPERM`: mounting, kernel
modules, reboot and kexec, swap, setting the clock, eBPF, `userfaultfd`,
io_uring, the kernel key rings and `open_by_handle_at` among them. The argument
rules allow `socket` for every address family but `AF_ALG` and `AF_VSOCK`,
`clone` without namespace flags, and `personality` for `PER_LINUX`,
`PER_LINUX32`, `UNAME26` and the query. `clone3` fails with `ENOSYS`.

### Differences from containerd

- The policy does not follow the pod's capabilities. containerd allows more
  calls to a pod that adds one, such as `mount` with `SYS_ADMIN`.
- `setxattrat`, `getxattrat`, `listxattrat` and `removexattrat` (Linux 6.13)
  are not in the tables of this release, so they fail with `EPERM` where
  containerd allows them.
- On i386 the direct `socket` call takes every family. `socketcall`, which
  both profiles allow, takes every family already.

### Extending it

A layer and the policy each give a verdict, and the more restrictive one wins.
To narrow the baseline, allow by default and deny what the workload has no use
for:

```yaml
apiVersion: seccomp.maze.io/v1alpha1
kind: SeccompPolicy
metadata:
  name: web
spec:
  extends:
    - builtin: runtime-default
  defaultAction: Allow
  rules:
    - syscalls: ["@debug"]
      action: Errno
      argError: EPERM
```

To widen it, `drop` the call from the layer, so that the policy alone decides
it. This policy lets a container use io_uring:

```yaml
spec:
  extends:
    - builtin: runtime-default
      drop: ["@io-uring"]
  defaultAction: Allow
```

A drop removes the layer's restrictions on the call, the argument rules
included.

### Usage

```sh
bpf-seccomp compile -to docker -builtin runtime-default > profile.json
bpf-seccomp compile -to oci -arch x86_64,x32,aarch64 -builtin runtime-default > localhost.json
```

Use `profile.json` with `docker run --security-opt seccomp=profile.json`, and
`localhost.json` as a `Localhost` profile on 64-bit nodes. It has no i386, so
32-bit x86 programs do not run under it. A systemd drop-in of this allow list
needs `-lossy strict`.

### Reasons, risks and references

The comment above each rule in
[runtime-default.yaml](../seccomp/policy/builtin/runtime-default.yaml) gives
what it allows, the risk that leaves and its references, with the framework
versions and notices in the header.

## ssh-shell-production

### Purpose

People log in to a shell host and run what they like, including `sudo` and
`su`. A seccomp filter on sshd is inherited by every session and by every root
shell reached from one, so the baseline narrows the kernel that a session can
reach without breaking login or privilege changes.

### What it denies

Everything else is allowed.

- Killed: loading kernel modules, `kexec_load` and `kexec_file_load`, raw I/O
  ports and PCI configuration space, and the x86 descriptor tables and `vm86`.
  The calling process dies with `SIGSYS` and the kernel audits the kill; the
  shell that started it survives.
- Host administration: mounts, swap, `reboot`, setting the clock, the host and
  domain name, `vhangup`, process accounting and the kernel log.
- Debugging of other processes: `ptrace`, `process_vm_readv`,
  `process_vm_writev`, `kcmp`, `pidfd_getfd`, `perf_event_open` and
  `lookup_dcookie`.
- eBPF, io_uring, `userfaultfd`, `open_by_handle_at`, `fanotify_init`,
  `migrate_pages`, `move_pages` and `setns`.
- Obsolete calls that no current libc uses.
- The argument rules of `internet-facing-daemon`: four socket families, no
  new namespaces, `clone3` fails with `ENOSYS`, and the personality is locked.

Other denied calls fail with `EPERM`, `socket` with `EAFNOSUPPORT`. The
baseline allows what `internet-facing-daemon` denies and a session needs: the
key rings (pam_keyinit, Kerberos), `quotactl` and the NUMA memory policy calls.

Administrators keep the tasks that systemd does outside the filter:
`sudo reboot`, `timedatectl`, `hostnamectl`, and mount and swap units. A
sudoer can start a program outside the filter with `systemd-run`; that is the
way to debug on a production host, and sudo and the journal record it.

### What it protects against

- Rootkits and kernel tampering through modules, kexec, raw hardware access
  and eBPF.
- Privilege escalation through kernel code that a session does not need:
  io_uring, userfaultfd, rarely used socket families and user namespaces.
- Process injection and theft of secrets from other processes, such as
  ssh-agent and sshd's privileged monitor.
- Loss of evidence through changes to the clock, process accounting and the
  kernel log.
- Network sniffing through packet sockets.

### Before you install it

- Install it as a drop-in of the sshd unit. The unit is `ssh.service` on Debian
  and Ubuntu and `sshd.service` on Fedora and RHEL; give socket-activated
  instance units the drop-in too.
- Restart sshd. Sessions that were open before keep their old filter, and
  `systemctl reload` does not install a new one.
- Use systemd 252 or later: older releases have no `RestrictNamespaces=` that
  says what the namespace rules say, and the compiler refuses to write the
  drop-in.
- Compile for the native architecture only. With i386 enabled, a 32-bit
  program reaches `socket` through `socketcall`, where no filter can test the
  family.
- Leave `NoNewPrivileges=` off. systemd sets no_new_privs only for a unit that
  runs without privileges, and under it `sudo`, `su` and `passwd` stop working.
  For the same reason a container that runs sshd under this profile must not
  set `no-new-privileges`.

### Logging denied calls

The kernel writes an audit record (`type=SECCOMP`, 1326) for every kill. It
logs a call that fails with `EPERM` only when the filter was installed with
`SECCOMP_FILTER_FLAG_LOG`, so the three baselines set that flag in
`spec.runtime.flags`. The flag reaches OCI and Docker profiles; Docker
honours it. systemd has no directive for it, so a drop-in logs the kills and
nothing else.

On a systemd host, audit rules record the denials instead. They match on the
error a call returns, so they also catch the calls that fail for want of a
capability, and `auid!=unset` keeps them to login sessions, `sudo` included.
For `ssh-shell-production` on x86_64:

```
# /etc/audit/rules.d/50-ssh-shell.rules
-a always,exit -F arch=b64 -S mount,umount2,fsopen,fsmount,fsconfig,fspick,move_mount,open_tree,pivot_root,swapon,swapoff,reboot -F exit=-EPERM -F auid!=unset -k ssh-shell-admin
-a always,exit -F arch=b64 -S settimeofday,clock_settime,adjtimex,clock_adjtime,sethostname,setdomainname,acct,syslog,vhangup -F exit=-EPERM -F auid!=unset -k ssh-shell-admin
-a always,exit -F arch=b64 -S ptrace,process_vm_readv,process_vm_writev,kcmp,pidfd_getfd,perf_event_open -F exit=-EPERM -F auid!=unset -k ssh-shell-debug
-a always,exit -F arch=b64 -S bpf,io_uring_setup,userfaultfd,lookup_dcookie,open_by_handle_at,fanotify_init,migrate_pages,move_pages,setns,unshare -F exit=-EPERM -F auid!=unset -k ssh-shell-kernel
```

Load them with `augenrules --load` and read them with
`ausearch -k ssh-shell-admin`. For staging leave out the `ssh-shell-debug`
line; for development leave out `bpf` as well. The list skips calls that
older auditd releases do not know, such as `mount_setattr`, `listmount` and
`statmount`, because `auditctl` refuses a rule with a name it does not know.
It also leaves out `socket`: a rule on a call that every program makes costs
time on each call.

Expect some records that are not attacks. With the flag, glibc 2.34 and later
log one `clone3` record (`ENOSYS`) for each process that starts a thread; it
falls back to `clone` and remembers that. A program that probes for io_uring
logs one `io_uring_setup` record each time it starts.

### What alternatives are available

Most denied tasks have a way that does not need the call in the session:
systemd or another daemon does the work outside the filter, and the journal
records it. `sudo systemd-run --pty COMMAND` runs any command outside the
filter, as a transient unit that sudo and the journal log; use it as the break
glass for the rest.

| Denied in the session | What to use instead |
|---|---|
| `modprobe`, `insmod` | A file in `/etc/modules-load.d/` and `sudo systemctl restart systemd-modules-load`; udev loads drivers for new hardware on its own. |
| `kexec -l`, `kexec -e` | `sudo systemctl kexec`, which PID 1 carries out. |
| `reboot -f`, `poweroff -f` | `sudo systemctl reboot` and `sudo systemctl poweroff` (`sudo reboot` goes through systemctl already). |
| `mount`, `umount` | `sudo systemd-mount SOURCE DIR` and `sudo systemd-umount DIR` for a one-off mount, for example to test an NFS export; `sudo systemctl start` or `stop` on mount units from `/etc/fstab` or `*.mount` files to fail over storage. |
| `swapon`, `swapoff` | `sudo systemctl start` or `stop` on the swap unit, such as `dev-sdb2.swap`, or on `swap.target`. |
| `date -s`, `hwclock --systohc` | `sudo timedatectl set-time`, `timedatectl set-ntp`, or `chronyc makestep` to make chronyd step the clock. |
| `hostname NAME` | `sudo hostnamectl hostname NAME` (`set-hostname` before systemd 249). |
| `accton` | The accounting service of the distribution: `sudo systemctl start acct` on Debian and Ubuntu, `psacct` on Fedora and RHEL. |
| `dmesg -C`, `dmesg -n` | Reading works: `dmesg` reads `/dev/kmsg`, and `journalctl -k` shows the kernel log. To clear the buffer or set the console level, `sudo systemd-run dmesg -C`. |
| `gdb -p`, `strace -p`, `perf`, `gcore` | `sudo systemd-run --pty gdb -p PID` and so on; `coredumpctl` for the dumps that systemd-coredump keeps of crashed programs; or a staging host. |
| `bpftrace`, `bpftool prog load`, bcc tools | `sudo systemd-run --pty bpftrace ...`, or a development host. |
| io_uring | Nothing to do: liburing, and the runtimes that try io_uring, fall back to ordinary calls. |
| `migratepages`, `move_pages` | `numactl --membind` and `--cpunodebind` for programs started in the session; `sudo systemd-run migratepages PID FROM TO` for others. |
| `nsenter`, `ip netns exec`, `unshare` | `sudo systemd-run --pty nsenter -t PID -a`; `docker exec` and `machinectl shell`, which their daemons carry out. |
| `tcpdump`, other packet capture | `sudo systemd-run --pty tcpdump -i IFACE`. `ping` keeps working through ICMP datagram sockets. |
| `setarch -R` | `sudo systemd-run --pty setarch -R COMMAND`. |
| `clone3` | Nothing to do: glibc, musl and Go fall back to `clone`. |

Port I/O, PCI configuration space, `modify_ldt`, `vm86`, `vhangup` and the
obsolete calls have no alternative in a session; programs that need them run
as services of their own.

**Deny list caveat.** This baseline allows by default. A system call that the
tables of this release do not know, such as one of a newer, vendor or custom
kernel, passes it, and OCI, Docker and systemd output cannot refuse such a call.
A libseccomp older than a denied call also leaves that call allowed. Check the
host with `bpf-seccomp check -builtin ssh-shell-production`.

### Usage

```sh
bpf-seccomp compile -to systemd -systemd 257 -arch x86_64 -builtin ssh-shell-production > 10-seccomp.conf
install -D -m 0644 10-seccomp.conf /etc/systemd/system/ssh.service.d/10-seccomp.conf
systemctl daemon-reload
systemctl restart ssh.service
```

### Reasons, risks and references

The reason for each rule, the risk it mitigates and its references are the
comment above the rule in
[ssh-shell-production.yaml](../seccomp/policy/builtin/ssh-shell-production.yaml),
with the framework versions and notices in its header.

## ssh-shell-staging

### Purpose

Staging hosts are where incidents are reproduced, so the debuggers work: gdb,
strace, ltrace, gcore and perf. eBPF stays denied.

### What it changes

The baseline is `ssh-shell-production` as a layer with two drops and no rules
of its own:

- `@process-inspect`: `ptrace`, `process_vm_readv`, `process_vm_writev`,
  `kcmp` and `pidfd_getfd`.
- `perf_event_open`.

Everything else in production applies, the kills included, and a change to
production changes this baseline. `bpf-seccomp lint` reports each drop as a
warning. The kernel still limits the debuggers: with
`kernel.yama.ptrace_scope=1` a user attaches only to their own descendants, and
`kernel.perf_event_paranoid` limits what perf measures. A sudoer can attach to
any process. gdb cannot turn address randomization off for the program it
starts, because the personality stays locked; it warns and goes on.

### What alternatives are available

The debuggers work in the session. For everything else production denies,
the alternatives of
[`ssh-shell-production`](#what-alternatives-are-available) apply: `bpftrace`
and the bcc tools run with `sudo systemd-run --pty`, or on a development host.

**Deny list caveat.** This baseline allows by default. A system call that the
tables of this release do not know, such as one of a newer, vendor or custom
kernel, passes it, and OCI, Docker and systemd output cannot refuse such a call.
A libseccomp older than a denied call also leaves that call allowed. Check the
host with `bpf-seccomp check -builtin ssh-shell-staging`.

### Usage

```sh
bpf-seccomp compile -to systemd -systemd 257 -arch x86_64 -builtin ssh-shell-staging > 10-seccomp.conf
```

Install it as for production.

### Reasons, risks and references

The comment above each drop in
[ssh-shell-staging.yaml](../seccomp/policy/builtin/ssh-shell-staging.yaml) gives
the reason, the risk the drop accepts and what limits it, and the references
of the production rule that the drop is an exception to.

## ssh-shell-development

### Purpose

Development hosts are where people build, debug and trace programs, so eBPF
tools work as well as the debuggers: bpftrace, bcc and bpftool.

### What it changes

The baseline is `ssh-shell-production` as a layer with three drops: the two of
`ssh-shell-staging` and `@bpf`. It extends production directly, not staging,
so each drop shows next to the production rule it loosens. The kills, the
mount and namespace rules and the socket families of production apply
unchanged, so rootless containers and packet capture do not work in a session.
Loading most eBPF programs still needs `CAP_BPF` or `CAP_SYS_ADMIN`, so in
practice only `sudo` loads them.

### What alternatives are available

The debuggers and eBPF tools work in the session. For everything else
production denies, the alternatives of
[`ssh-shell-production`](#what-alternatives-are-available) apply. Containers
that need namespaces or mounts run through a daemon, such as `docker run`,
whose containers do not inherit the session's filter.

**Deny list caveat.** This baseline allows by default. A system call that the
tables of this release do not know, such as one of a newer, vendor or custom
kernel, passes it, and OCI, Docker and systemd output cannot refuse such a call.
A libseccomp older than a denied call also leaves that call allowed. Check the
host with `bpf-seccomp check -builtin ssh-shell-development`.

### Usage

```sh
bpf-seccomp compile -to systemd -systemd 257 -arch x86_64 -builtin ssh-shell-development > 10-seccomp.conf
```

Install it as for production.

### Reasons, risks and references

The comment above each drop in
[ssh-shell-development.yaml](../seccomp/policy/builtin/ssh-shell-development.yaml)
gives the reason, the risk the drop accepts and what limits it, and the
references of the production rule that the drop is an exception to.
