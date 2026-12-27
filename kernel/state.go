package kernel

import (
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/since"
)

// State is what a set knows about one feature.
type State uint8

// The states of a feature.
const (
	// Unknown means the feature was not measured, or the measurement was
	// inconclusive.
	Unknown State = iota

	// Absent means the kernel does not have the feature.
	Absent

	// Present means the kernel has the feature.
	Present
)

// String returns "unknown", "absent" or "present".
func (s State) String() string {
	switch s {
	case Unknown:
		return "unknown"
	case Absent:
		return "absent"
	case Present:
		return "present"
	}
	return fmt.Sprintf("State(%d)", uint8(s))
}

// ISA is an instruction set feature.
type ISA uint8

// The instruction set features. [Mainline] knows all of them except
// [ISABoundedLoops] and [ISACallbacks], which the since tables do not date;
// it dates [ISALargePrograms] from the limits.
const (
	// ISAJmp32 is the 32-bit jump class (BPF_JMP32).
	ISAJmp32 ISA = iota

	// ISACallLocal is the call to a subprogram (BPF_PSEUDO_CALL).
	ISACallLocal

	// ISALdImm64MapValue is the LD_IMM64 load of a map value
	// (BPF_PSEUDO_MAP_VALUE).
	ISALdImm64MapValue

	// ISACallKfunc is the call of a kernel function (BPF_PSEUDO_KFUNC_CALL).
	ISACallKfunc

	// ISAAtomicAdd32 is the 32-bit atomic add.
	ISAAtomicAdd32

	// ISAAtomicLogic is the atomic and, or and xor.
	ISAAtomicLogic

	// ISAAtomicFetch is the atomic operations with BPF_FETCH.
	ISAAtomicFetch

	// ISAAtomicXchg is the atomic exchange.
	ISAAtomicXchg

	// ISAAtomicCmpxchg is the atomic compare and exchange.
	ISAAtomicCmpxchg

	// ISAMemsx is the sign-extending load (BPF_MEMSX).
	ISAMemsx

	// ISASdiv is the signed division and modulo.
	ISASdiv

	// ISAMovsx is the sign-extending move.
	ISAMovsx

	// ISABswap is the unconditional byte swap in the 64-bit ALU class.
	ISABswap

	// ISAGotol is the long jump (JMP32 JA).
	ISAGotol

	// ISALdImm64Func is the LD_IMM64 load of a function (BPF_PSEUDO_FUNC).
	ISALdImm64Func

	// ISAMayGoto is the may_goto jump (BPF_JCOND).
	ISAMayGoto

	// ISALoadAcquire is the atomic load-acquire.
	ISALoadAcquire

	// ISAStoreRelease is the atomic store-release.
	ISAStoreRelease

	// ISAAddrSpaceCast is the address space cast (MOV with offset 1).
	ISAAddrSpaceCast

	// ISAGotox is the indirect jump through an instruction array.
	ISAGotox

	// ISABoundedLoops is the verifier's support for bounded loops.
	ISABoundedLoops

	// ISALargePrograms is the lifted program size limit: more than 4096
	// instructions for a privileged load.
	ISALargePrograms

	// ISACallbacks is the verified callback of the helpers that take one.
	ISACallbacks

	numISA
)

// isaName gives the name of each feature; isaSince the row of the since
// tables that dates it, empty for the ones without a row.
var isaName = [numISA]struct{ name, since string }{
	ISAJmp32:           {"jmp32", "jmp32"},
	ISACallLocal:       {"call_local", "call_local"},
	ISALdImm64MapValue: {"ldimm64_map_value", "ldimm64_map_value"},
	ISACallKfunc:       {"call_kfunc", "call_kfunc"},
	ISAAtomicAdd32:     {"atomic_add32", "atomic_add32"},
	ISAAtomicLogic:     {"atomic_logic", "atomic_logic"},
	ISAAtomicFetch:     {"atomic_fetch", "atomic_fetch"},
	ISAAtomicXchg:      {"atomic_xchg", "atomic_xchg"},
	ISAAtomicCmpxchg:   {"atomic_cmpxchg", "atomic_cmpxchg"},
	ISAMemsx:           {"memsx", "memsx"},
	ISASdiv:            {"sdiv", "sdiv"},
	ISAMovsx:           {"movsx", "movsx"},
	ISABswap:           {"bswap", "bswap"},
	ISAGotol:           {"gotol", "gotol"},
	ISALdImm64Func:     {"ldimm64_func", "ldimm64_func"},
	ISAMayGoto:         {"may_goto", "may_goto"},
	ISALoadAcquire:     {"load_acquire", "atomic_load_store"},
	ISAStoreRelease:    {"store_release", "atomic_load_store"},
	ISAAddrSpaceCast:   {"addr_space_cast", "addr_space_cast"},
	ISAGotox:           {"gotox", "gotox"},
	ISABoundedLoops:    {"bounded_loops", ""},
	ISALargePrograms:   {"large_programs", ""},
	ISACallbacks:       {"callbacks", ""},
}

// String returns the name of the feature, as in the since tables: "jmp32".
func (f ISA) String() string {
	if f < numISA {
		return isaName[f].name
	}
	return fmt.Sprintf("ISA(%d)", uint8(f))
}

// Feature is a kernel capability that no table of the kernel sources dates:
// a behaviour of the kernel rather than an instruction, a helper or a type.
// The release that introduced it is carried by hand, see [Set.FeatureSince];
// a capability that depends on how a kernel is configured has none.
type Feature uint8

// The kernel capabilities.
const (
	// FeatureUprobeRegsWrite is the ability of a uprobe BPF program to write
	// the user registers (struct pt_regs), which is what an Override on a
	// uprobe needs.
	FeatureUprobeRegsWrite Feature = iota

	// FeatureBPFLSM says that the BPF LSM is active: "bpf" is in the list of
	// security modules the kernel started, so the LSM hooks call the
	// programs attached to them. A kernel can have the program type
	// without it, and then the programs load and attach but never run. The
	// list depends on the configuration and on the lsm= boot parameter, so
	// a mainline set says [Unknown], and a profile says what the kernel does
	// when it starts without that parameter.
	FeatureBPFLSM

	// FeatureMainlineTracepointFields says that a tracepoint record starts
	// with the common fields of mainline and no others, so that a field has
	// the position it has on mainline. Some distribution kernels add the
	// field common_preempt_lazy_count after the common fields, which moves
	// every field of the tracepoint itself up by one.
	//
	// It is the mainline layout that is the feature, not the extra field, so
	// that [Intersect] of a kernel with the field and one without says
	// [Absent]: a position is not the same on all of them. The other way
	// round, such a mix would look like mainline.
	FeatureMainlineTracepointFields

	numFeatures
)

// featureInfo gives the name of each capability and the mainline release
// that introduced it, the zero version for one that no release decides.
var featureInfo = [numFeatures]struct {
	name  string
	since bpf.KernelVersion
}{
	// Linux 6.18, commit 7384893d970e.
	FeatureUprobeRegsWrite: {"uprobe_regs_write", bpf.KernelVersion{Major: 6, Minor: 18}},
	FeatureBPFLSM:          {name: "bpf_lsm"},
	// Every mainline release has it; 4.19 is the oldest that the tables cover.
	FeatureMainlineTracepointFields: {"mainline_tracepoint_fields", bpf.KernelVersion{Major: 4, Minor: 19}},
}

// String returns the name of the capability: "uprobe_regs_write".
func (f Feature) String() string {
	if f < numFeatures {
		return featureInfo[f].name
	}
	return fmt.Sprintf("Feature(%d)", uint8(f))
}

// BTFKind is a BTF type kind that the kernel accepts in BPF_BTF_LOAD, using
// the BTF_KIND_* numbering of include/uapi/linux/btf.h.
type BTFKind uint8

// The BTF kinds.
const (
	BTFUnknown BTFKind = iota
	BTFInt
	BTFPtr
	BTFArray
	BTFStruct
	BTFUnion
	BTFEnum
	BTFFwd
	BTFTypedef
	BTFVolatile
	BTFConst
	BTFRestrict
	BTFFunc
	BTFFuncProto
	BTFVar
	BTFDatasec
	BTFFloat
	BTFDeclTag
	BTFTypeTag
	BTFEnum64
	BTFLocParam
	BTFLocProto
	BTFLocSec
)

// String returns the kernel's name for the kind without the BTF_KIND_ prefix,
// in lower case.
func (k BTFKind) String() string {
	if e, ok := since.ByID(since.BTFKinds, int64(k)); ok {
		return e.Name
	}
	return fmt.Sprintf("BTFKind(%d)", uint8(k))
}

// Limit is a verifier or loader limit.
type Limit uint8

// The limits.
const (
	// LimitMaxInsns is the number of instructions of a program that a
	// privileged caller may load: 4096 before Linux 5.2, 1,000,000 since.
	LimitMaxInsns Limit = iota

	// LimitComplexity is the number of instructions the verifier processes
	// before it gives up (BPF_COMPLEXITY_LIMIT_INSNS).
	LimitComplexity

	// LimitTailCalls is the length of a tail call chain (MAX_TAIL_CALL_CNT).
	LimitTailCalls

	// LimitLogSize is the largest verifier log buffer, in bytes.
	LimitLogSize

	// LimitStack is the stack of one frame, in bytes (MAX_BPF_STACK). From
	// Linux 7.4 on a program that a JIT compiles may use more; package
	// ebpf/verifier applies that itself.
	LimitStack

	// LimitCallFrames is the call depth: the frames of bpf-to-bpf calls,
	// the main program included (MAX_CALL_FRAMES).
	LimitCallFrames

	// LimitSubprogs is the number of subprograms (BPF_MAX_SUBPROGS).
	LimitSubprogs

	// LimitUsedMaps is the number of maps a program uses (MAX_USED_MAPS).
	LimitUsedMaps

	// LimitMaxInsnsUnpriv is the number of instructions of a program that an
	// unprivileged caller may load (BPF_MAXINSNS).
	LimitMaxInsnsUnpriv

	numLimits
)

// limitName gives the name of each limit in the since tables (and the key
// of the JSON codec: the JSON name is limitJSON).
var limitName = [numLimits]struct{ since, json string }{
	LimitMaxInsns:       {"max_insns", "maxInsns"},
	LimitComplexity:     {"complexity", "complexity"},
	LimitTailCalls:      {"tail_calls", "tailCalls"},
	LimitLogSize:        {"log_size", "logSize"},
	LimitStack:          {"stack", "stack"},
	LimitCallFrames:     {"call_frames", "callFrames"},
	LimitSubprogs:       {"subprogs", "subprogs"},
	LimitUsedMaps:       {"used_maps", "usedMaps"},
	LimitMaxInsnsUnpriv: {"max_insns_unpriv", "maxInsnsUnpriv"},
}

// String returns the name of the limit, as in the since tables: "tail_calls".
func (l Limit) String() string {
	if l < numLimits {
		return limitName[l].since
	}
	return fmt.Sprintf("Limit(%d)", uint8(l))
}

// SeccompAction is a SECCOMP_RET_* action class: the value with the data
// bits (the low 16) cleared. The seccomp package converts its Action with
// Kind.
type SeccompAction uint32

// The seccomp action classes.
const (
	SeccompKillThread  SeccompAction = 0x00000000
	SeccompTrap        SeccompAction = 0x00030000
	SeccompErrno       SeccompAction = 0x00050000
	SeccompUserNotif   SeccompAction = 0x7fc00000
	SeccompTrace       SeccompAction = 0x7ff00000
	SeccompLog         SeccompAction = 0x7ffc0000
	SeccompAllow       SeccompAction = 0x7fff0000
	SeccompKillProcess SeccompAction = 0x80000000
)

// String returns the name of the action without the SECCOMP_RET_ prefix, in
// lower case: "kill_process".
func (a SeccompAction) String() string {
	if e, ok := since.ByID(since.SeccompActions, int64(a)); ok {
		return e.Name
	}
	return fmt.Sprintf("SeccompAction(%#x)", uint32(a))
}

// SeccompNotify is a feature of the seccomp user notification mechanism.
type SeccompNotify uint8

// The user notification features.
const (
	// NotifySizes is SECCOMP_GET_NOTIF_SIZES, which arrived with
	// SECCOMP_RET_USER_NOTIF.
	NotifySizes SeccompNotify = iota

	// NotifyAddFD is SECCOMP_IOCTL_NOTIF_ADDFD, which installs a file
	// descriptor into the target.
	NotifyAddFD

	// NotifyContinue is SECCOMP_USER_NOTIF_FLAG_CONTINUE, which lets the
	// target's call proceed.
	NotifyContinue

	numNotify
)

var notifyName = [numNotify]string{
	NotifySizes:    "sizes",
	NotifyAddFD:    "addfd",
	NotifyContinue: "continue",
}

// String returns "sizes", "addfd" or "continue".
func (n SeccompNotify) String() string {
	if n < numNotify {
		return notifyName[n]
	}
	return fmt.Sprintf("SeccompNotify(%d)", uint8(n))
}
