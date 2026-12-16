# Built-in baselines

<!-- Generated from seccomp/policy/groups.yaml and seccomp/policy/builtin/ by
go test ./seccomp/policy -run TestBaselinesDoc -update. Do not edit. -->

A built-in baseline is a ready-made policy of the [policy language](policy.md).
This page says what each one is for, which groups it covers and what that
protects against. It does not repeat the detail: the risk of each group, with
its MITRE ATT&CK, NIST Cybersecurity Framework (CSF) 2.0 and CIS references, is
in [seccomp/policy/groups.yaml](../seccomp/policy/groups.yaml), and the reason
for each rule is the comment above it in the baseline's own file under
[seccomp/policy/builtin](../seccomp/policy/builtin).

## internet-facing-daemon

The baseline for internet-facing daemons: a deny list of calls that a network daemon has no use for. Everything else is allowed, so a workload policy layers its own allow list on top.

Default action: Allow.

### What it covers

- Denied with EPERM: [`@mount`](../seccomp/policy/groups.yaml#L247), [`@module`](../seccomp/policy/groups.yaml#L235), [`@reboot`](../seccomp/policy/groups.yaml#L346), [`@swap`](../seccomp/policy/groups.yaml#L400), [`@clock-set`](../seccomp/policy/groups.yaml#L82), [`@admin-host`](../seccomp/policy/groups.yaml#L44), [`@accounting`](../seccomp/policy/groups.yaml#L33), [`syslog`](../seccomp/policy/groups.yaml#L521), [`@debug`](../seccomp/policy/groups.yaml#L114), [`@raw-io`](../seccomp/policy/groups.yaml#L325), [`@cpu-emulation`](../seccomp/policy/groups.yaml#L98), [`@bpf`](../seccomp/policy/groups.yaml#L59), [`@userfaultfd`](../seccomp/policy/groups.yaml#L425), [`@keyring`](../seccomp/policy/groups.yaml#L208), [`@io-uring`](../seccomp/policy/groups.yaml#L182), [`open_by_handle_at`](../seccomp/policy/groups.yaml#L480), [`fanotify_init`](../seccomp/policy/groups.yaml#L471), [`setns`](../seccomp/policy/groups.yaml#L500), [`@obsolete`](../seccomp/policy/groups.yaml#L287).
- Denied with ENOSYS: [`clone3`](../seccomp/policy/groups.yaml#L461).
- address-families: `socket` denied when argument 0 NotEqual AF_UNIX, AF_INET, AF_INET6, AF_NETLINK (64 bits) on x86_64, x32, aarch64, arm, riscv64; fails with EAFNOSUPPORT.
- new-namespaces: `clone`, `unshare` denied when argument 0 Mask CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWUTS, CLONE_NEWIPC, CLONE_NEWUSER, CLONE_NEWPID, CLONE_NEWNET, CLONE_NEWTIME; fails with EPERM.
- lock-personality: `personality` denied when argument 0 NotEqual PER_LINUX (64 bits); fails with EPERM.

### What it protects against

The references of the groups above, without repeats.

MITRE ATT&CK techniques:

- [T1014](https://attack.mitre.org/techniques/T1014/) Rootkit
- [T1040](https://attack.mitre.org/techniques/T1040/) Network Sniffing
- [T1055](https://attack.mitre.org/techniques/T1055/) Process Injection
- [T1055.008](https://attack.mitre.org/techniques/T1055/008/) Process Injection: Ptrace System Calls
- [T1068](https://attack.mitre.org/techniques/T1068/) Exploitation for Privilege Escalation
- [T1082](https://attack.mitre.org/techniques/T1082/) System Information Discovery
- [T1529](https://attack.mitre.org/techniques/T1529/) System Shutdown/Reboot
- [T1547.006](https://attack.mitre.org/techniques/T1547/006/) Boot or Logon Autostart Execution: Kernel Modules and Extensions
- [T1611](https://attack.mitre.org/techniques/T1611/) Escape to Host
- [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools
- [T1685.006](https://attack.mitre.org/techniques/T1685/006/) Disable or Modify Tools: Clear Linux or Mac System Logs

NIST CSF 2.0 subcategories:

- PR.AA-05: Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties
- PR.DS-01: The confidentiality, integrity, and availability of data-at-rest are protected
- PR.DS-10: The confidentiality, integrity, and availability of data-in-use are protected
- PR.IR-01: Networks and environments are protected from unauthorized logical access and usage
- PR.IR-04: Adequate resource capacity to ensure availability is maintained
- PR.PS-01: Configuration management practices are established and applied
- PR.PS-02: Software is maintained, replaced, and removed commensurate with risk
- PR.PS-04: Log records are generated and made available for continuous monitoring
- PR.PS-05: Installation and execution of unauthorized software are prevented

CIS Benchmark recommendations:

- CIS Red Hat Enterprise Linux 10 Benchmark v1.0.1 1.5.7: Ensure kernel.yama.ptrace_scope is configured
- CIS Red Hat Enterprise Linux 10 Benchmark v1.0.1 1.5.8: Ensure kernel.randomize_va_space is configured
- CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0 1.5.3: Ensure kernel.yama.ptrace_scope is configured

Running a container under this baseline, or another seccomp profile, is what the CIS Docker Benchmark recommendation "Ensure the default seccomp profile is not Disabled" (v1.6.0 5.22; the number is to verify) and CIS Kubernetes Benchmark v1.9.0 5.7.2 (Ensure that the seccomp profile is set to docker/default in your pod definitions) ask for.

### How to use it

From the command line: `bpf-seccomp compile -to docker -builtin internet-facing-daemon > profile.json`. In Go: `policy.Builtin("internet-facing-daemon")`.

For the detail, read the comments of [internet-facing-daemon.yaml](../seccomp/policy/builtin/internet-facing-daemon.yaml), the groups in [groups.yaml](../seccomp/policy/groups.yaml) and [the policy language](policy.md).

## Sources of the references

- MITRE ATT&CK: Enterprise techniques as of ATT&CK v20 (October 2026). © 2026
  The MITRE Corporation. This work is reproduced and distributed with the
  permission of The MITRE Corporation.
- NIST CSF 2.0: subcategories of [NIST CSWP 29](https://doi.org/10.6028/NIST.CSWP.29),
  The NIST Cybersecurity Framework (CSF) 2.0, February 26, 2024.
- CIS Benchmarks: benchmark, version, number and title only. The benchmark
  texts are licensed by the Center for Internet Security and are not
  reproduced here.
