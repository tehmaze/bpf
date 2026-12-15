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
// [Policy.Compile] and [Policy.CompileWith] turn a policy into a classic BPF
// program that passes [ValidateFilter]. The [CompileOptions] set the byte
// order, the target kernel with the fallback for actions it lacks, and the
// handling of system calls newer than the policy. [Policy.Evaluate] and
// [Policy.EvaluateWith] are a pure-Go reference interpreter that gives the
// verdict of the compiled filter without building it. [Decompile] goes the
// other way and recovers a policy that behaves like a given program; it
// fails with [ErrNotRepresentable] for programs a policy cannot express.
//
// Two traps deserve care. The kernel ignores the upper 32 bits of an int
// argument but a filter sees them, so a deny rule on such an argument needs
// [Cond.Width] 32 or it can be bypassed with a high bit. And on i386 the
// socket and SysV IPC calls go through the socketcall and ipc multiplexers,
// where libseccomp drops conditions on argument 0 and tests the others
// against the multiplexer's own arguments; by default the compiler rejects
// such conditional rules with [ErrMultiplexedConds], and
// [CompileOptions.Multiplexed] set to [MultiplexLibseccomp] restores the
// libseccomp behaviour. [Rule.Arches] scopes a rule to some architectures.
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
// # Architectures and system calls
//
// [Arch] identifies a system call ABI: x86_64, x32, i386, aarch64, arm and
// riscv64. [Arch.Syscall], [Arch.SyscallName] and [Arch.Syscalls] look up the
// generated per-architecture system call tables, which are those of Linux
// v6.12. The since tables record the kernel release that introduced each
// call: [Arch.SyscallSince] returns it and [Arch.SyscallsAt] lists the calls
// that exist on a given kernel. Calls present in the oldest recorded release
// report [SyscallBaseline], 4.19.
package seccomp
