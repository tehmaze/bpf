package ebpf

import (
	"errors"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/since"
)

// ErrUnsupportedByKernel is wrapped by the errors that [Verify] and [New]
// return, when [WithKernel] is set, for an instruction or helper that the
// target kernel does not have. The message names the feature and the kernel
// that introduced it, as in "helper bpf_ktime_get_boot_ns requires kernel
// 5.8 (target 5.4)".
var ErrUnsupportedByKernel = errors.New("ebpf: unsupported by the target kernel")

// kernelFloor is the oldest kernel the tables describe: every older target is
// treated as this one.
var kernelFloor = since.Floor

// WithKernel makes [Verify] and [New] reject what the kernel v does not have:
// instruction set features and helper functions introduced after v. The
// errors are [*bpf.InstructionError] values wrapping
// [ErrUnsupportedByKernel]. The zero version means the latest kernel and
// restricts nothing; versions older than 4.19, the oldest the tables cover,
// are treated as 4.19.
//
// The check answers "does the program use anything missing from kernel v?",
// not "will the kernel v load it": the kernel verifier has changed between
// releases too. See the package documentation.
func WithKernel(v bpf.KernelVersion) Option {
	return func(c *config) { c.kernel = v }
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

// lacks reports whether kernel target is older than introduced.
func lacks(target, introduced bpf.KernelVersion) bool {
	if target.IsZero() {
		return false
	}
	if target.Compare(kernelFloor) < 0 {
		target = kernelFloor
	}
	return target.Compare(introduced) < 0
}

func (c *config) needs(pc int, f feature) error {
	introduced := featureTable[f].since
	if !lacks(c.kernel, introduced) {
		return nil
	}
	return insnError(pc, ErrUnsupportedByKernel, "%s requires kernel %v (target %v)", featureText[f], introduced, c.kernel)
}

// gate returns the error for an instruction that the target kernel does not
// have. It assumes that the structural checks of checkInsn have passed.
func (c *config) gate(pc int, ins Instruction) error {
	if c.kernel.IsZero() {
		return nil
	}
	code := ins.Op
	switch code.Class() {
	case ClassLD:
		if code == OpLdImm64 && ins.Src == PseudoMapValue {
			return c.needs(pc, featLdimm64MapValue)
		}
		if code == OpLdImm64 && ins.Src == PseudoFunc {
			return c.needs(pc, featLdimm64Func)
		}
	case ClassLDX:
		if code.Mode() == ModeMEMSX {
			return c.needs(pc, featMemsx)
		}
	case ClassSTX:
		if code.Mode() == ModeATOMIC {
			return c.needs(pc, atomicFeature(code, ins.Imm))
		}
	case ClassALU, ClassALU64:
		switch code.ALUOp() {
		case ALUDiv, ALUMod:
			if ins.Off == 1 {
				return c.needs(pc, featSdiv)
			}
		case ALUMov:
			if ins.Off == AddrSpaceCastOff && code.Class() == ClassALU64 {
				return c.needs(pc, featAddrSpaceCast)
			}
			if ins.Off != 0 {
				return c.needs(pc, featMovsx)
			}
		case ALUEnd:
			if code.Class() == ClassALU64 {
				return c.needs(pc, featBswap)
			}
		}
	case ClassJMP32:
		if code.JumpOp() == JumpA {
			return c.needs(pc, featGotol)
		}
		return c.needs(pc, featJmp32)
	case ClassJMP:
		switch code {
		case OpCall:
			return c.gateCall(pc, ins)
		case OpMayGoto:
			return c.needs(pc, featMayGoto)
		case OpGotox:
			return c.needs(pc, featGotox)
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
		return c.needs(pc, featCallLocal)
	case CallKfunc:
		return c.needs(pc, featCallKfunc)
	case CallHelper:
		h, ok := since.Helper(ins.Imm)
		if ok && lacks(c.kernel, h.Since) {
			return insnError(pc, ErrUnsupportedByKernel, "helper bpf_%s requires kernel %v (target %v)", h.Name, h.Since, c.kernel)
		}
	}
	return nil
}
