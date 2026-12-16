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
