package ebpf

import (
	"errors"
	"fmt"
	"slices"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/since"
	"github.com/tehmaze/bpf/kernel"
)

// ErrUnsupportedByKernel is wrapped by the errors that [Validate] and [New]
// return, when [WithKernel] or [WithFeatures] is set, for an instruction,
// helper or map type that the target kernel does not have (or, with
// [WithStrictFeatures], that nobody measured). For a mainline target the
// message names the feature and the kernel that introduced it, as in "helper
// bpf_ktime_get_boot_ns requires kernel 5.8 (target 5.4)"; for another set it
// names the set, as in "helper bpf_ktime_get_boot_ns is absent from
// rhel-8.10".
var ErrUnsupportedByKernel = errors.New("ebpf: unsupported by the target kernel")

// kernelFloor is the oldest kernel the tables describe: every older target is
// treated as this one.
var kernelFloor = since.Floor

// WithKernel makes [Validate] and [New] reject what the mainline kernel v does
// not have: instruction set features and helper functions introduced after v,
// and map types ([WithMaps]) that are newer. It is [WithFeatures] of
// [kernel.Mainline](v). The errors are [*bpf.InstructionError] values
// wrapping [ErrUnsupportedByKernel]. The zero version means the latest kernel
// and restricts nothing; versions older than 4.19, the oldest the tables
// cover, are treated as 4.19.
//
// The check answers "does the program use anything missing from kernel v?",
// not "will the kernel v load it": the kernel verifier has changed between
// releases too. See the package documentation. Code that a branch on a
// constant makes unreachable is not checked, as in the kernel.
func WithKernel(v bpf.KernelVersion) Option {
	return WithFeatures(kernel.Mainline(v))
}

// WithFeatures makes [Validate] and [New] reject what the set fs marks
// [kernel.Absent]: instruction set features, helper IDs (for the program
// type given by [WithProgramType], those that type may not call), kfunc calls,
// map-value loads and, in [New], the types of the maps of [WithMaps]. What the
// set marks [kernel.Unknown] is allowed, unless [WithStrictFeatures] is set.
// A nil set means the latest kernel and restricts nothing.
//
// The errors wrap [ErrUnsupportedByKernel]; those about instructions are
// [*bpf.InstructionError] values. A later WithKernel or WithFeatures replaces
// an earlier one. Code that a branch on a constant makes unreachable is not
// checked, as in the kernel.
func WithFeatures(fs *kernel.Set) Option {
	return func(c *config) { c.features = fs }
}

// WithStrictFeatures makes [WithFeatures] also reject what the set marks
// [kernel.Unknown], with an error wrapping [ErrUnsupportedByKernel] that
// says the feature was not measured. The sets of [kernel.Mainline] do not
// date everything (the helpers per program type, for one), so strict checks
// against them are stricter than the version tables can satisfy for IDs they
// do not name.
func WithStrictFeatures() Option {
	return func(c *config) { c.strict = true }
}

// WithProgramType tells [Validate] and [New] the type of the program, which
// makes the helper check per type: a helper that the set marks Absent for
// programs of type t is rejected, though the kernel has it. Sets with no data
// per type, such as those of [kernel.Mainline], answer from the global
// helper IDs. Without the option only the global answer is used.
//
// The type also decides what a load through a kernel pointer does when no
// memory is mapped there. For the types whose BTF pointer loads the kernel
// rewrites into probe loads (tracing, LSM and struct_ops programs), such a
// load reads 0 instead of failing the run, with or without [ctx.Env.Kernel]:
// NULL, near-NULL and out-of-object addresses included. Stores and the other
// types still fail with [bpf.ErrOutOfBounds].
func WithProgramType(t progs.Type) Option {
	return func(c *config) { c.progType, c.hasProgType = t, true }
}

// feature is an instruction set feature that a kernel may lack.
type feature uint8

// The features, in the order of since.ISA.
const (
	featJmp32 feature = iota
	featCallLocal
	featLdimm64MapValue
	featCallKfunc
	featAtomicAdd32
	featAtomicLogic
	featAtomicFetch
	featAtomicXchg
	featAtomicCmpxchg
	featMemsx
	featSdiv
	featMovsx
	featBswap
	featGotol
	featLdimm64Func
	featMayGoto
	featAddrSpaceCast
	featAtomicLoadStore
	featGotox
	numFeatures
)

// featureNames gives the name of each feature in since.ISA.
var featureNames = [numFeatures]string{
	featJmp32:           "jmp32",
	featCallLocal:       "call_local",
	featLdimm64MapValue: "ldimm64_map_value",
	featCallKfunc:       "call_kfunc",
	featAtomicAdd32:     "atomic_add32",
	featAtomicLogic:     "atomic_logic",
	featAtomicFetch:     "atomic_fetch",
	featAtomicXchg:      "atomic_xchg",
	featAtomicCmpxchg:   "atomic_cmpxchg",
	featMemsx:           "memsx",
	featSdiv:            "sdiv",
	featMovsx:           "movsx",
	featBswap:           "bswap",
	featGotol:           "gotol",
	featLdimm64Func:     "ldimm64_func",
	featMayGoto:         "may_goto",
	featAddrSpaceCast:   "addr_space_cast",
	featAtomicLoadStore: "atomic_load_store",
	featGotox:           "gotox",
}

// featureISA maps each feature to the feature of package kernel. The
// atomic load and store share one feature here and are told apart by the
// opcode (see gate).
var featureISA = [numFeatures]kernel.ISA{
	featJmp32:           kernel.ISAJmp32,
	featCallLocal:       kernel.ISACallLocal,
	featLdimm64MapValue: kernel.ISALdImm64MapValue,
	featCallKfunc:       kernel.ISACallKfunc,
	featAtomicAdd32:     kernel.ISAAtomicAdd32,
	featAtomicLogic:     kernel.ISAAtomicLogic,
	featAtomicFetch:     kernel.ISAAtomicFetch,
	featAtomicXchg:      kernel.ISAAtomicXchg,
	featAtomicCmpxchg:   kernel.ISAAtomicCmpxchg,
	featMemsx:           kernel.ISAMemsx,
	featSdiv:            kernel.ISASdiv,
	featMovsx:           kernel.ISAMovsx,
	featBswap:           kernel.ISABswap,
	featGotol:           kernel.ISAGotol,
	featLdimm64Func:     kernel.ISALdImm64Func,
	featMayGoto:         kernel.ISAMayGoto,
	featAddrSpaceCast:   kernel.ISAAddrSpaceCast,
	featAtomicLoadStore: kernel.ISALoadAcquire,
	featGotox:           kernel.ISAGotox,
}

// featureTable has the introducing kernel of every feature, indexed by
// feature, from internal/since.
var featureTable = func() (t [numFeatures]struct {
	name  string
	since bpf.KernelVersion
}) {
	for f, name := range featureNames {
		row, ok := since.LookupISA(name)
		if !ok {
			panic("ebpf: internal/since has no ISA feature " + name)
		}
		t[f].name, t[f].since = name, row.Since
	}
	return t
}()

// HelperName returns the name of the kernel helper with the given ID, as in
// enum bpf_func_id without the bpf_ prefix ("map_lookup_elem"). The IDs are
// those of Linux 7.3 and earlier; later helpers are not known.
func HelperName(id int32) (string, bool) {
	h, ok := since.Helper(id)
	return h.Name, ok
}

// HelperSince returns the first kernel release that has the helper with the
// given ID. Helpers that predate the oldest kernel the tables cover report
// 4.19.
func HelperSince(id int32) (bpf.KernelVersion, bool) {
	h, ok := since.Helper(id)
	return h.Since, ok
}

// featureText describes each feature in error messages.
var featureText = [numFeatures]string{
	featJmp32:           "32-bit jump",
	featCallLocal:       "bpf-to-bpf call",
	featLdimm64MapValue: "map value load",
	featCallKfunc:       "kfunc call",
	featAtomicAdd32:     "32-bit atomic add",
	featAtomicLogic:     "atomic and, or and xor",
	featAtomicFetch:     "atomic fetch",
	featAtomicXchg:      "atomic exchange",
	featAtomicCmpxchg:   "atomic compare-and-exchange",
	featMemsx:           "sign-extending load",
	featSdiv:            "signed division or modulo",
	featMovsx:           "sign-extending move",
	featBswap:           "unconditional byte swap",
	featGotol:           "32-bit offset jump",
	featLdimm64Func:     "function address load",
	featMayGoto:         "may_goto",
	featAddrSpaceCast:   "address space cast",
	featAtomicLoadStore: "atomic load-acquire and store-release",
	featGotox:           "indirect jump",
}

// verdict says what a check against the set decides for a state: ok when the
// feature may be used, else why not.
type verdict uint8

const (
	verdictOK verdict = iota
	verdictAbsent
	verdictNotMeasured
)

func (c *config) verdict(st kernel.State) verdict {
	switch {
	case st == kernel.Absent:
		return verdictAbsent
	case st == kernel.Unknown && c.strict:
		return verdictNotMeasured
	}
	return verdictOK
}

// stackBudget returns the stack a frame of the program insns may use on the
// target, the rule that the verifier of package verifier follows too.
func (c *config) stackBudget(insns []Instruction) int {
	stack := uint64(stackSize)
	if v, st := c.features.Limit(kernel.LimitStack); st == kernel.Present && v > 0 {
		stack = v
	}
	clone := slices.ContainsFunc(insns, func(in Instruction) bool {
		return in.Op == OpCall && in.Src == CallHelper && in.Imm == since.HelperCloneRedirect
	})
	n := since.StackBudget(c.features.Kernel(), c.features.Arch(), int(stack), clone) //nolint:gosec // a few KB
	// No release has less than stackSize, or more than maxStack.
	return min(max(n, stackSize), maxStack)
}

// mainline returns the release of a mainline set, as given to [WithKernel].
func (c *config) mainline() (bpf.KernelVersion, bool) {
	return c.features.Mainline()
}

// reject builds the error for something the set lacks. what names it
// ("helper bpf_x"); introduced is the release that introduced it, when the
// tables know.
func (c *config) reject(pc int, v verdict, what string, introduced bpf.KernelVersion, known bool) error {
	return insnError(pc, ErrUnsupportedByKernel, "%s", c.rejection(v, what, introduced, known))
}

func (c *config) rejection(v verdict, what string, introduced bpf.KernelVersion, known bool) string {
	switch target, ok := c.mainline(); {
	case v == verdictAbsent && ok && known:
		return fmt.Sprintf("%s requires kernel %v (target %v)", what, introduced, target)
	case v == verdictAbsent:
		return fmt.Sprintf("%s is absent from %s", what, c.features.Name())
	}
	return fmt.Sprintf("%s was not measured on %s", what, c.features.Name())
}

func (c *config) needs(pc int, f feature, isa kernel.ISA) error {
	v := c.verdict(c.features.ISA(isa))
	if v == verdictOK {
		return nil
	}
	introduced, known := c.features.ISASince(isa)
	return c.reject(pc, v, featureText[f], introduced, known)
}

// gate returns the error for an instruction that the target kernel does not
// have. It assumes that the structural checks of checkInsn have passed.
func (c *config) gate(pc int, ins Instruction) error {
	if c.features == nil {
		return nil
	}
	code := ins.Op
	switch code.Class() {
	case ClassLD:
		if code == OpLdImm64 && ins.Src == PseudoMapValue {
			return c.needs(pc, featLdimm64MapValue, featureISA[featLdimm64MapValue])
		}
		if code == OpLdImm64 && ins.Src == PseudoFunc {
			return c.needs(pc, featLdimm64Func, featureISA[featLdimm64Func])
		}
	case ClassLDX:
		if code.Mode() == ModeMEMSX {
			return c.needs(pc, featMemsx, featureISA[featMemsx])
		}
	case ClassSTX:
		if code.Mode() == ModeATOMIC {
			f := atomicFeature(code, ins.Imm)
			isa := featureISA[f]
			if AtomicOp(ins.Imm) == AtomicStoreRel {
				isa = kernel.ISAStoreRelease
			}
			return c.needs(pc, f, isa)
		}
	case ClassALU, ClassALU64:
		switch code.ALUOp() {
		case ALUDiv, ALUMod:
			if ins.Off == 1 {
				return c.needs(pc, featSdiv, featureISA[featSdiv])
			}
		case ALUMov:
			if ins.Off == AddrSpaceCastOff && code.Class() == ClassALU64 {
				return c.needs(pc, featAddrSpaceCast, featureISA[featAddrSpaceCast])
			}
			if ins.Off != 0 {
				return c.needs(pc, featMovsx, featureISA[featMovsx])
			}
		case ALUEnd:
			if code.Class() == ClassALU64 {
				return c.needs(pc, featBswap, featureISA[featBswap])
			}
		}
	case ClassJMP32:
		if code.JumpOp() == JumpA {
			return c.needs(pc, featGotol, featureISA[featGotol])
		}
		return c.needs(pc, featJmp32, featureISA[featJmp32])
	case ClassJMP:
		switch code {
		case OpCall:
			return c.gateCall(pc, ins)
		case OpMayGoto:
			return c.needs(pc, featMayGoto, featureISA[featMayGoto])
		case OpGotox:
			return c.needs(pc, featGotox, featureISA[featGotox])
		}
	}
	return nil
}

// atomicFeature classifies a valid atomic instruction by the newest feature it
// needs.
func atomicFeature(code Opcode, imm int32) feature {
	switch op := AtomicOp(imm); {
	case op == AtomicLoadAcq || op == AtomicStoreRel:
		return featAtomicLoadStore
	case op == AtomicXchg:
		return featAtomicXchg
	case op == AtomicCmpXchg:
		return featAtomicCmpxchg
	case op&AtomicFetch != 0:
		return featAtomicFetch
	case op != AtomicAdd:
		return featAtomicLogic
	}
	return featAtomicAdd32 // 32 and 64-bit add both predate 4.19
}

func (c *config) gateCall(pc int, ins Instruction) error {
	switch ins.Src {
	case CallPseudo:
		return c.needs(pc, featCallLocal, featureISA[featCallLocal])
	case CallKfunc:
		if err := c.needs(pc, featCallKfunc, featureISA[featCallKfunc]); err != nil {
			return err
		}
		return c.gateKfunc(pc, ins.Imm)
	case CallHelper:
		return c.gateHelper(pc, ins.Imm)
	}
	return nil
}

// gateHelper checks a helper call: per program type when the type is known,
// else globally. The per-type data of a profile comes from programs that do
// not sleep, and some kernels give a helper such as bpf_copy_from_user only
// to sleepable programs, so a sleepable program that the data refuses a
// helper the kernel has gets the global answer.
func (c *config) gateHelper(pc int, id int32) error {
	st := c.features.Helper(id)
	if c.hasProgType {
		if pt := c.features.ProgramHelper(c.progType, id); pt != kernel.Absent || !c.sleepable() ||
			c.features.ProgramType(c.progType) == kernel.Absent {
			st = pt
		}
	}
	v := c.verdict(st)
	if v == verdictOK {
		return nil
	}
	what := fmt.Sprintf("helper %d", id)
	h, named := since.Helper(id)
	if named {
		what = "helper bpf_" + h.Name
	}
	if !c.hasProgType || c.features.Helper(id) == kernel.Absent {
		introduced, known := c.features.HelperSince(id)
		return c.reject(pc, v, what, introduced, known)
	}
	// The kernel has the helper, but not for this program type (or the
	// program type itself is missing).
	if v == verdictNotMeasured {
		return insnError(pc, ErrUnsupportedByKernel, "%s was not measured for %v programs on %s", what, c.progType, c.features.Name())
	}
	if target, ok := c.mainline(); ok && c.features.ProgramType(c.progType) == kernel.Absent {
		if e, found := since.ByID(since.ProgTypes, int64(c.progType)); found {
			return insnError(pc, ErrUnsupportedByKernel, "program type %v requires kernel %v (target %v)", c.progType, e.Since, target)
		}
	}
	return insnError(pc, ErrUnsupportedByKernel, "%s is not callable from %v on %s", what, c.progType, c.features.Name())
}

// bpfFSleepable is BPF_F_SLEEPABLE, the prog_flags bit of a sleepable
// program.
const bpfFSleepable = 1 << 4

// sleepable reports whether [WithLoadInfo] marks the program sleepable
// (BPF_F_SLEEPABLE).
func (c *config) sleepable() bool {
	return c.load != nil && c.load.Flags&bpfFSleepable != 0
}

// checkMaps rejects the maps whose type the set lacks. [New] calls it; maps
// are not part of [Validate]'s answer.
func (c *config) checkMaps() error {
	if c.features == nil {
		return nil
	}
	for i, m := range c.maps {
		if m == nil {
			continue
		}
		t := m.Type()
		v := c.verdict(c.features.MapType(t))
		if v == verdictOK {
			continue
		}
		var introduced bpf.KernelVersion
		e, known := since.ByID(since.MapTypes, int64(t))
		if known {
			introduced = e.Since
		}
		return fmt.Errorf("%w: map %d: %s", ErrUnsupportedByKernel, i, c.rejection(v, "map type "+t.String(), introduced, known))
	}
	return nil
}
