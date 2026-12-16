# Built-in baselines

<!-- Generated from seccomp/policy/groups.yaml and seccomp/policy/builtin/ by
go test ./seccomp/policy -run TestBaselinesDoc -update. Do not edit. -->

Each built-in baseline of the [policy language](policy.md) is listed below with
what it denies, what the denied calls allow an attacker, and the MITRE ATT&CK
techniques, NIST Cybersecurity Framework (CSF) 2.0 subcategories and CIS
Benchmark recommendations that apply. The risk and the references are fields of
the groups and calls in `seccomp/policy/groups.yaml`; the reason for a
rule is the comment above it in the baseline. [References](#references) gives
the title of every ID.

## internet-facing-daemon

The baseline for internet-facing daemons: a deny list of calls that a network daemon has no use for. Everything else is allowed, so a workload policy layers its own allow list on top.

Denied calls fail with EPERM, the errno the kernel itself returns to a caller that lacks the privilege; two argument rules use another errno and say why. A program that probes for a feature then takes its unprivileged path or reports the error, instead of being killed the way KillProcess would do it.

What is in the list, and why, is in seccomp/policy/testdata/baselines: each call is compared with the hardening groups of systemd, the default profiles of Docker and containers-common, and the units of Debian and Fedora. The list evolves while the language is v1alpha1; every change is in the CHANGELOG.

The comment above each rule says why it is there and why it uses its errno. What the calls allow an attacker, with the MITRE ATT&CK, NIST CSF 2.0 and CIS references, is in the fields of each group and call in groups.yaml. Running a container under this baseline, or another seccomp profile, is what the CIS Docker Benchmark recommendation "Ensure the default seccomp profile is not Disabled" (v1.6.0 5.22; the number is to verify) and CIS Kubernetes Benchmark v1.9.0 5.7.2 (Ensure that the seccomp profile is set to docker/default in your pod definitions) ask for.

The argument rules at the end match the systemd directives that daemons set (RestrictAddressFamilies=, RestrictNamespaces=, LockPersonality=), and the systemd output writes them as those directives. Each is in testdata/baselines/arg-rules.tsv with its sources. The width: 64 of the two NotEqual rules makes the filter compare the whole register, as systemd's does: a call that is denied unless its argument equals an allowed value is not bypassed by setting bits the kernel ignores, and the OCI and Docker encoders can write it. The rules leave i386 out, as systemd does: it passes the arguments of socket through socketcall, where no filter can test them.

Deny list for network daemons: no mounting, modules, rebooting, swapping, clock changes, debugging of other processes, raw hardware access, kernel key rings, eBPF or obsolete calls.

Default action: Allow.

### Denied groups and calls

| Rule | Group or call | What it does | Risk | ATT&CK | CSF 2.0 | CIS | Errno |
|---|---|---|---|---|---|---|---|
| filesystem-and-module-admin | `@mount` | Mount, unmount and the new mount API. | A mount changes the files that every process in the mount namespace sees. With it a process can mount the host's disk or a procfs or sysfs it should not see, or hide a directory under another mount. Many container escapes start with a mount. | [T1611](https://attack.mitre.org/techniques/T1611/) Escape to Host | PR.AA-05<br>PR.IR-01 | - | EPERM |
| filesystem-and-module-admin | `@module` | Load and unload kernel modules. | A loaded module runs with full kernel privilege, so loading one is how a kernel rootkit installs itself and how a process with CAP_SYS_MODULE takes over the host. Unloading one can remove a driver or a firewall module the host depends on. | [T1547.006](https://attack.mitre.org/techniques/T1547/006/) Boot or Logon Autostart Execution: Kernel Modules and Extensions<br>[T1014](https://attack.mitre.org/techniques/T1014/) Rootkit | PR.PS-05<br>PR.AA-05 | - | EPERM |
| filesystem-and-module-admin | `@reboot` | Reboot, halt and load another kernel. | reboot halts or restarts the machine and stops every service on it. kexec_load and kexec_file_load replace the running kernel with one the caller chooses. | [T1529](https://attack.mitre.org/techniques/T1529/) System Shutdown/Reboot | PR.AA-05<br>PR.PS-05 | - | EPERM |
| filesystem-and-module-admin | `@swap` | Enable and disable swap areas. | Turning swap off can push the host into the out-of-memory killer. A swap area on a file the caller controls receives the paged-out memory of every process. | - | PR.AA-05<br>PR.IR-04 | - | EPERM |
| clock | `@clock-set` | Set or adjust the system clock. | Setting or slewing the clock changes the time of every process on the host. Log timestamps stop matching other machines, certificates and tokens are judged valid or expired at the wrong time, and timers fire early or late. | - | PR.PS-04<br>PR.AA-05 | - | EPERM |
| host-admin | `@admin-host` | Change the host name, domain name or hang up the terminal. | A new host or domain name changes the name that every process in the UTS namespace reports and writes into its logs. vhangup hangs up the terminal of the calling process's session. | - | PR.PS-01<br>PR.AA-05 | - | EPERM |
| host-admin | `@accounting` | Process accounting and disk quotas. | acct can switch process accounting off or send it to another file, which removes the record of what ran. quotactl can turn disk quotas off or raise them, so one user can fill a shared filesystem. | [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools | PR.PS-04<br>PR.AA-05 | - | EPERM |
| host-admin | `syslog` | Read or clear the kernel log, and set the console log level. | The kernel log can hold kernel addresses, which undo kernel address randomization, and messages about other processes and devices. With CAP_SYSLOG a process can also clear the log and the evidence in it. | [T1082](https://attack.mitre.org/techniques/T1082/) System Information Discovery<br>[T1685.006](https://attack.mitre.org/techniques/T1685/006/) Disable or Modify Tools: Clear Linux or Mac System Logs | PR.AA-05<br>PR.PS-04 | - | EPERM |
| debugging | `@debug` | Observe or control other processes and the kernel's profiling. | ptrace, process_vm_readv and process_vm_writev read and rewrite the memory and registers of another process, which is how code is injected into it or its secrets are read. kcmp and pidfd_getfd compare or copy the descriptors of another process. perf_event_open gives access to performance counters, a side channel, and has had many privilege escalation bugs. | [T1055.008](https://attack.mitre.org/techniques/T1055/008/) Process Injection: Ptrace System Calls<br>[T1055](https://attack.mitre.org/techniques/T1055/) Process Injection<br>[T1068](https://attack.mitre.org/techniques/T1068/) Exploitation for Privilege Escalation | PR.DS-10<br>PR.AA-05 | CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0 1.5.3<br>CIS Red Hat Enterprise Linux 10 Benchmark v1.0.1 1.5.7 | EPERM |
| hardware | `@raw-io` | Direct port and PCI access. | ioperm, iopl and the pciconfig calls give a process the I/O ports and the PCI configuration space, past every driver. With them it can reprogram devices or point their DMA at kernel memory, which amounts to control of the host. | - | PR.AA-05<br>PR.PS-01 | - | EPERM |
| hardware | `@cpu-emulation` | Calls that emulate other CPUs or change the descriptor tables of the process. | modify_ldt and vm86 reach the x86 segment and virtual 8086 code of the kernel, which few programs use and which has had privilege escalation bugs. | [T1068](https://attack.mitre.org/techniques/T1068/) Exploitation for Privilege Escalation | PR.PS-02<br>PR.AA-05 | - | EPERM |
| kernel-attack-surface | `@bpf` | Load and manage eBPF programs and maps. | bpf loads programs that run in the kernel and creates maps that programs share. The verifier and the program types are a large, fast-changing part of the kernel with a long record of privilege escalation bugs, and a loaded program can hide files, processes or traffic from the rest of the system. | [T1068](https://attack.mitre.org/techniques/T1068/) Exploitation for Privilege Escalation<br>[T1014](https://attack.mitre.org/techniques/T1014/) Rootkit | PR.PS-05<br>PR.AA-05 | - | EPERM |
| kernel-attack-surface | `@userfaultfd` | Handle page faults in userspace. | userfaultfd lets a process handle the page faults of its own memory, so it can hold the kernel in the middle of a copy from user memory for as long as it likes. Exploits of kernel races use this to win the race reliably. | [T1068](https://attack.mitre.org/techniques/T1068/) Exploitation for Privilege Escalation | PR.AA-05 | - | EPERM |
| kernel-attack-surface | `@keyring` | The kernel key retention service. | The kernel keeps keys per user ID and session, not per container, so on many kernels a process can reach keys that another container stored under the same user ID. keyctl has also had reference counting bugs that gave root (CVE-2016-0728). | [T1611](https://attack.mitre.org/techniques/T1611/) Escape to Host<br>[T1068](https://attack.mitre.org/techniques/T1068/) Exploitation for Privilege Escalation | PR.AA-05<br>PR.DS-01 | - | EPERM |
| kernel-attack-surface | `open_by_handle_at` | Open a file from a handle that name_to_handle_at returned. | Opens a file without a path lookup, so the mount namespace and a chroot do not limit it. With CAP_DAC_READ_SEARCH it reaches any file of a shared filesystem; the Shocker exploit used it to escape Docker in 2014. | [T1611](https://attack.mitre.org/techniques/T1611/) Escape to Host | PR.AA-05<br>PR.DS-01 | - | EPERM |
| kernel-attack-surface | `fanotify_init` | Create an fanotify group. | An fanotify group can watch every file access on a mount or a whole filesystem, and with permission events it can stall or refuse the opens of other processes. | - | PR.AA-05 | - | EPERM |
| kernel-attack-surface | `setns` | Join a namespace through a descriptor. | Joins a namespace of another process, a container's or the host's, given a descriptor for it from /proc or a pidfd. With the capabilities of a container runtime that is an escape to the host. | [T1611](https://attack.mitre.org/techniques/T1611/) Escape to Host | PR.IR-01<br>PR.AA-05 | - | EPERM |
| numa-placement | `@numa` | Memory placement policy and page migration. | migrate_pages and move_pages move the memory of another process between NUMA nodes, which can slow that process down and shows where its pages are. | - | PR.AA-05 | - | EPERM |
| obsolete | `@obsolete` | Calls that no current libc uses. | Calls kept for old binaries get little testing. Any of them that still has code behind it is kernel attack surface that no current program uses. | [T1068](https://attack.mitre.org/techniques/T1068/) Exploitation for Privilege Escalation | PR.PS-02 | - | EPERM |
| clone3-fallback | `clone3` | Create a process or thread from a structure of arguments. | clone3 takes the namespace flags of clone in a structure in memory, which a seccomp filter cannot read. A filter that allows clone3 allows new namespaces. | [T1611](https://attack.mitre.org/techniques/T1611/) Escape to Host<br>[T1068](https://attack.mitre.org/techniques/T1068/) Exploitation for Privilege Escalation | PR.IR-01<br>PR.AA-05 | - | ENOSYS |

### Argument rules

| Rule | Calls | Denied when | Errno | Architectures | ATT&CK | CSF 2.0 | CIS |
|---|---|---|---|---|---|---|---|
| address-families | `socket` | argument 0 NotEqual AF_UNIX, AF_INET, AF_INET6, AF_NETLINK (64 bits) | EAFNOSUPPORT | x86_64, x32, aarch64, arm, riscv64 | [T1068](https://attack.mitre.org/techniques/T1068/) Exploitation for Privilege Escalation<br>[T1040](https://attack.mitre.org/techniques/T1040/) Network Sniffing | PR.IR-01<br>PR.AA-05 | - |
| new-namespaces | `clone`, `unshare` | argument 0 Mask CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWUTS, CLONE_NEWIPC, CLONE_NEWUSER, CLONE_NEWPID, CLONE_NEWNET, CLONE_NEWTIME | EPERM | all | [T1611](https://attack.mitre.org/techniques/T1611/) Escape to Host<br>[T1068](https://attack.mitre.org/techniques/T1068/) Exploitation for Privilege Escalation | PR.IR-01<br>PR.AA-05 | - |
| lock-personality | `personality` | argument 0 NotEqual PER_LINUX (64 bits) | EPERM | all | - | PR.PS-01 | CIS Red Hat Enterprise Linux 10 Benchmark v1.0.1 1.5.8 |

### Why each rule is there

- `filesystem-and-module-admin` (EPERM): Mounts, kernel modules, reboot and kexec, and swap change the host for every process on it, and a daemon never does any of them at run time. @mount and @module are the usual first steps of an escape from a container or of a kernel rootkit. See the risk and references of @mount, @module, @reboot and @swap. EPERM: the kernel's own answer without CAP_SYS_ADMIN, CAP_SYS_MODULE or CAP_SYS_BOOT.
- `clock` (EPERM): Only a time daemon sets the clock. A process that moves it breaks log correlation and the validity checks of certificates and tokens on the whole host; see @clock-set. EPERM, as without CAP_SYS_TIME.
- `host-admin` (EPERM): Host name, process accounting, quotas and the kernel log belong to the administrator. syslog is denied on its own because the rest of @sysinfo (uname, sysinfo) is harmless; the kernel log leaks kernel addresses and can be cleared. See @admin-host, @accounting, and syslog under calls in groups.yaml. EPERM, as without CAP_SYS_ADMIN, CAP_SYS_PACCT or CAP_SYSLOG.
- `debugging` (EPERM): Reading or writing another process's memory, comparing or copying its descriptors, and performance counters. A daemon is not a debugger; debugging and crash-dump tools need a policy without this rule. See @debug. EPERM, as when the ptrace access check fails.
- `hardware` (EPERM): Raw I/O ports, PCI configuration space, the x86 descriptor tables and vm86: hardware and CPU modes that no network daemon touches. See @raw-io and @cpu-emulation. EPERM, as iopl and ioperm return without CAP_SYS_RAWIO.
- `kernel-attack-surface` (EPERM): Kernel interfaces with a record of privilege escalations or container escapes that a daemon does not need: eBPF, userfaultfd, the key rings, open_by_handle_at (the Shocker escape), fanotify_init (watching a whole filesystem) and setns (joining another namespace). See @bpf, @userfaultfd, @keyring, and open_by_handle_at, fanotify_init and setns under calls in groups.yaml. name_to_handle_at and fanotify_mark stay allowed: without the two calls denied here they reach nothing. EPERM, as without the capability each call needs.
- `numa-placement` (EPERM): NUMA memory policy and page migration, which can also move the pages of another process. A daemon leaves placement to the kernel; see @numa. EPERM, as move_pages returns for the pages of another process without CAP_SYS_NICE.
- `obsolete` (EPERM): Calls that no current libc uses. Most are unimplemented and return ENOSYS anyway; the rest are attack surface with no user. See @obsolete. EPERM, like the other rules, so that the verdict does not depend on which of them the kernel still implements.
- `address-families` (EAFNOSUPPORT): socket(2): only the families a network daemon uses. glibc's getaddrinfo uses AF_NETLINK for AI_ADDRCONFIG. Everything else, AF_PACKET and the rarely used protocols with their record of kernel bugs included, is refused; see socket under calls in groups.yaml. EAFNOSUPPORT is what the kernel returns for a family it was built without, so a caller handles it as a missing feature and moves on, where EPERM could read as a permission problem worth retrying or reporting.
- `new-namespaces` (EPERM): No new namespaces: clone and unshare with any CLONE_NEW* flag fail. A new user namespace opens kernel code that is otherwise root only; see @namespace, and clone and unshare under calls in groups.yaml. setns is denied outright above. EPERM, as without CAP_SYS_ADMIN.
- `clone3-fallback` (ENOSYS): The flags of clone3 are in a structure in memory that a filter cannot read, so the rule above cannot test them. clone3 fails with ENOSYS, the errno of a kernel that predates the call: glibc, musl and Go then fall back to clone, which the rule above filters. With EPERM they would report the error and not retry. See clone3 under calls in groups.yaml.
- `lock-personality` (EPERM): personality(2): every persona but the default fails, which is what systemd's LockPersonality= does. ADDR_NO_RANDOMIZE and READ_IMPLIES_EXEC weaken the exploit mitigations of the programs the process runs, and a daemon has no use for a legacy execution domain. See @personality, and personality under calls in groups.yaml. EPERM, as for the other denied calls.

## References

The tables cite identifiers and titles only.

### MITRE ATT&CK

Enterprise techniques as of ATT&CK v20 (October 2026). © 2026 The MITRE
Corporation. This work is reproduced and distributed with the permission of The
MITRE Corporation.

| ID | Technique |
|---|---|
| [T1014](https://attack.mitre.org/techniques/T1014/) | Rootkit |
| [T1040](https://attack.mitre.org/techniques/T1040/) | Network Sniffing |
| [T1055](https://attack.mitre.org/techniques/T1055/) | Process Injection |
| [T1055.008](https://attack.mitre.org/techniques/T1055/008/) | Process Injection: Ptrace System Calls |
| [T1068](https://attack.mitre.org/techniques/T1068/) | Exploitation for Privilege Escalation |
| [T1082](https://attack.mitre.org/techniques/T1082/) | System Information Discovery |
| [T1529](https://attack.mitre.org/techniques/T1529/) | System Shutdown/Reboot |
| [T1547.006](https://attack.mitre.org/techniques/T1547/006/) | Boot or Logon Autostart Execution: Kernel Modules and Extensions |
| [T1611](https://attack.mitre.org/techniques/T1611/) | Escape to Host |
| [T1685](https://attack.mitre.org/techniques/T1685/) | Disable or Modify Tools |
| [T1685.006](https://attack.mitre.org/techniques/T1685/006/) | Disable or Modify Tools: Clear Linux or Mac System Logs |

### NIST CSF 2.0

Subcategories of [NIST CSWP 29](https://doi.org/10.6028/NIST.CSWP.29), The NIST
Cybersecurity Framework (CSF) 2.0, February 26, 2024.

| ID | Subcategory |
|---|---|
| PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |
| PR.DS-01 | The confidentiality, integrity, and availability of data-at-rest are protected |
| PR.DS-10 | The confidentiality, integrity, and availability of data-in-use are protected |
| PR.IR-01 | Networks and environments are protected from unauthorized logical access and usage |
| PR.IR-04 | Adequate resource capacity to ensure availability is maintained |
| PR.PS-01 | Configuration management practices are established and applied |
| PR.PS-02 | Software is maintained, replaced, and removed commensurate with risk |
| PR.PS-04 | Log records are generated and made available for continuous monitoring |
| PR.PS-05 | Installation and execution of unauthorized software are prevented |

### CIS Benchmarks

Recommendations by benchmark, version, number and title. The benchmark texts are
licensed by the Center for Internet Security and are not reproduced here.

| Benchmark | Version | Number | Title |
|---|---|---|---|
| CIS Red Hat Enterprise Linux 10 Benchmark | v1.0.1 | 1.5.7 | Ensure kernel.yama.ptrace_scope is configured |
| CIS Red Hat Enterprise Linux 10 Benchmark | v1.0.1 | 1.5.8 | Ensure kernel.randomize_va_space is configured |
| CIS Ubuntu Linux 24.04 LTS Benchmark | v2.0.0 | 1.5.3 | Ensure kernel.yama.ptrace_scope is configured |
