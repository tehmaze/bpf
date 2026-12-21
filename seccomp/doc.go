// Package seccomp implements Linux seccomp filters and policies.
//
// Seccomp filters are classic BPF programs that the kernel runs over a
// struct seccomp_data for every system call. This package compiles a
// [Policy] to such a program, runs programs in a virtual machine built on
// [github.com/tehmaze/bpf/cbpf], and decompiles programs, libseccomp output
// included, back into policies. It also reads and writes OCI and Docker
// seccomp profiles.
//
// # Filters
//
// [Data] is struct seccomp_data, the 64-byte input of a filter ([DataSize]);
// [Data.Marshal] and [Data.Unmarshal] convert it to and from bytes in a given
// byte order. [ValidateFilter] checks a program as the kernel does when it
// installs a filter: [cbpf.Validate] first, then the extra rules of
// seccomp_check_filter, which allow only aligned 32-bit loads below
// [DataSize]. [NewFilter] validates a program and builds a [Filter], a
// virtual machine made with [cbpf.WithContext] whose [Filter.Run] returns the
// [Action] for a [Data]. A Filter is immutable and safe for concurrent use.
//
// # Actions
//
// An [Action] is a SECCOMP_RET_* value: the action class in the high 16 bits
// and its data (an errno, a trace message) in the low 16 bits. The constants
// [ActKillProcess], [ActKillThread], [ActTrap], [ActNotify], [ActLog] and
// [ActAllow] are classes without data. [ActErrno] and [ActTrace] build the
// actions that carry data. [RetActionFull], [RetAction] and [RetData] are
// the masks of <linux/seccomp.h>, and [Action.Kind] and [Action.Data] split
// an action with them. [ActionSince] reports the first kernel release that
// supports an action class: 4.14 for kill-process and log, 5.0 for
// user notification, 3.5 for the rest.
//
// # Policies
//
// A [Policy] is a default action plus per-syscall [Rule]s, for one or more
// architectures. A rule names a system call, an action and optional [Cond]
// conditions on the arguments, tested with an [Op]. Syscall names are
// resolved per architecture, and when several rules match a call the most
// restrictive action wins.
//
// A name that starts with "@" stands for a group of calls, such as "@fd" or
// "@systemd:basic-io". "@name" is one of the groups listed by [Groups] and
// "@systemd:name" one of systemd's, from the newest release this package
// knows; [SystemdGroup] gives the members of a pinned release, and
// [ExpandGroup] those of either kind. The rule applies to every member, and a
// member an architecture does not have is skipped there, so "@fd" works on
// arm64, which has no dup2. "@call:name" is a call family from [Families]: one
// call under every name it has, so "@call:mkdir" covers mkdir and mkdirat and
// "@call:fcntl" covers fcntl and fcntl64. A family takes no [Cond]s, because
// the forms of a call do not share an argument layout. The tables follow the version of this package,
// so a group can gain or lose members when you upgrade it.
//
// [Policy.Compile] and [Policy.CompileWith] turn a policy into a classic BPF
// program that passes [ValidateFilter]. The [CompileOptions] set the byte
// order, the target kernel with the fallback for actions it lacks, and the
// handling of system calls newer than the policy, the [Layout] of the
// syscall number search, and whether to skip the optimizer that makes the
// program smaller without changing its verdicts. [Policy.CompileReport]
// compiles the same way and also returns a [Report] of the layout used, the
// rules that were skipped, duplicate or shadowed, and the number ranges
// answered as unknown. [Policy.Evaluate] and [Policy.EvaluateWith] are a
// pure-Go reference interpreter that gives the verdict of the compiled
// filter without building it. [Policy.Evaluator] prepares a policy for
// repeated evaluation without allocation and names the rule that decided
// each call. [Decompile] goes the other way and recovers a policy that
// behaves like a given program; it fails with [ErrNotRepresentable] for
// programs a policy cannot express. [Equivalent] decides whether two
// programs return the same verdict for every input and returns an input
// that tells them apart when they do not.
//
// Two traps deserve care. The kernel ignores the upper 32 bits of an int
// argument but a filter sees them, so a deny rule on such an argument needs
// [Cond.Width] 32 or it can be bypassed with a high bit. And on i386 the
// socket and SysV IPC calls go through the socketcall and ipc multiplexers,
// where libseccomp drops conditions on argument 0 and tests the others
// against the multiplexer's own arguments; by default the compiler rejects
// such conditional rules with [ErrMultiplexedConds], and
// [CompileOptions.Multiplexed] set to [MultiplexLibseccomp] restores the
// libseccomp behaviour, which also lets version bits in the first argument of
// ipc bypass the rules on SysV IPC calls. [Rule.Arches] scopes a rule to some architectures.
//
// Several policies installed as separate filters combine in the kernel: the
// most restrictive action class wins, and within a class the newest filter.
// [CombineVerdicts] gives that verdict, [Stack] merges the policies into one
// whose rules never overlap, and [CompileLayers] compiles them as separate
// programs.
//
// A minimal round trip:
//
//	p := &seccomp.Policy{
//		DefaultAction: seccomp.ActErrno(1),
//		Arches:        []seccomp.Arch{seccomp.ArchX86_64},
//		Rules:         []seccomp.Rule{{Syscall: "read", Action: seccomp.ActAllow}},
//	}
//	prog, err := p.Compile()
//	if err != nil {
//		// handle err
//	}
//	f, err := seccomp.NewFilter(prog, binary.NativeEndian)
//
// # Profile formats
//
// [ParseOCI] and [Policy.MarshalOCI] read and write the seccomp object of an
// OCI runtime-spec config.json. [ParseDocker] reads a Docker (moby) profile,
// resolving its conditions against the [DockerOptions] (architecture,
// capabilities, kernel) the way moby does; [DockerDefaultCapabilities] lists
// the capabilities Docker grants by default. [Policy.MarshalDocker] writes
// one, with the [Rule.Arches] of a rule as "includes.arches" or
// "excludes.arches". With [DockerOptions.ContainersCommon] and
// [DockerMarshalOptions.ContainersCommon] the same functions read and write
// the dialect of containers-common, the default profile of Podman and CRI-O,
// which names errnos and has no "minKernel". The YAML formats of the
// Kubernetes Security Profiles Operator and of go-seccomp-bpf are in the
// subpackage github.com/tehmaze/bpf/seccomp/yamlprofile, so that this
// package needs no YAML parser.
//
// # systemd
//
// ParseSystemd reads the SystemCallFilter=, SystemCallErrorNumber=,
// SystemCallArchitectures= and SystemCallLog= directives of a unit or drop-in
// and returns the Policy that systemd's own filters amount to, with the exact
// semantics of one release: allow lists that start with @default, ~ deny
// lists, :errno and :kill suffixes, lines that accumulate and reset, the ENOSYS
// that an allow list answers with from v255, the write exemption from v256, and
// what SystemCallArchitectures= blocks. Policy.MarshalSystemd goes the other
// way and writes a drop-in; it fails with ErrNotRepresentable for what systemd
// cannot say unless SystemdOptions.Lossy asks for a stricter drop-in, and
// SystemdOptions.Groups compresses call lists into @groups. Both work on
// SystemdDirectives, which holds the four directives as assigned.
//
// SystemdOptions.Release selects the group tables and the behaviour. Every
// systemd release from 245 has a table (SystemdReleases), from the newest patch
// release of that series, and the groups are listed by SystemdGroups and
// SystemdGroup. They come from the systemd sources by internal/mksystemd, as
// lists of names. Every release was checked against
// a running systemd of that release (see testdata/systemd/SOURCES.md), and
// testdata/systemd holds the filters it loaded for fixture units, dumped with
// PTRACE_SECCOMP_GET_FILTER, and its systemd-analyze syscall-filter output.
// Release 0 is the newest release. RHEL 9 and 10 and their clones ship
// systemd 252 and 257 with groups of their own: SystemdOptions.Build selects
// the "el9" and "el10" tables (SystemdBuilds), which come from the
// systemd-analyze output of those builds.
// Any other systemd, such as a distribution patch level that differs from the
// pinned release, is covered by the output of its own systemd-analyze
// syscall-filter: ParseSystemdGroups reads it into a SystemdGroupTable and
// SystemdOptions.GroupTable puts it in place of the built-in tables.
//
// # Architectures and system calls
//
// [Arch] identifies a system call ABI: x86_64, x32, i386, aarch64, arm and
// riscv64. [Arch.Syscall], [Arch.SyscallName] and [Arch.Syscalls] look up the
// generated per-architecture system call tables, which are those of Linux
// v6.12. The since tables record the kernel release that introduced each
// call: [Arch.SyscallSince] returns it and [Arch.SyscallsAt] lists the calls
// that exist on a given kernel. Calls present in the oldest recorded release
// report [SyscallBaseline], 4.19. A [SyscallTable] holds such tables as a
// value: [DefaultSyscalls] is the built-in one, and [NewSyscallTable] builds
// another for [CompileOptions.Syscalls] and [DecompileSyscalls].
package seccomp
