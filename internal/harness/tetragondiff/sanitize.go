package tetragondiff

import (
	"slices"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/object"
)

// The kernels the loader has to adapt the objects to, as libbpf documents it:
// bpf_probe_read_user and bpf_probe_read_kernel and their _str forms are from
// Linux 5.5, and a call of a weak kfunc that the kernel lacks needs the
// verifier of 6.1 to be left alone.
var (
	probeReadKernelSince = bpf.KernelVersion{Major: 5, Minor: 5}
	weakKfuncSince       = bpf.KernelVersion{Major: 6, Minor: 1}
)

// PoisonHelper is the helper number libbpf puts in a call it cannot resolve:
// a kernel that reaches the call refuses the program, and one that proves the
// call unreachable (the program checks for the function first) loads it.
const PoisonHelper = 0xbad2310

// LegacyHelpers rewrites the probe read helpers that a kernel before 5.5 lacks
// into the older helpers that do the same: bpf_probe_read_user and
// bpf_probe_read_kernel into bpf_probe_read, and the _str forms into
// bpf_probe_read_str. It returns insns itself when nothing changes and a copy
// otherwise. A newer kernel (or the zero version) gets the instructions
// unchanged.
func LegacyHelpers(kv bpf.KernelVersion, insns []ebpf.Instruction) []ebpf.Instruction {
	if kv.IsZero() || kv.AtLeast(probeReadKernelSince) {
		return insns
	}
	var out []ebpf.Instruction
	for i, ins := range insns {
		if ins.Op != ebpf.OpCall || ins.Src != ebpf.CallHelper {
			continue
		}
		var to int32
		switch ins.Imm {
		case ebpf.HelperProbeReadUser, ebpf.HelperProbeReadKernel:
			to = ebpf.HelperProbeRead
		case ebpf.HelperProbeReadUserStr, ebpf.HelperProbeReadKernelStr:
			to = ebpf.HelperProbeReadStr
		default:
			continue
		}
		if out == nil {
			out = append([]ebpf.Instruction(nil), insns...)
		}
		out[i].Imm = to
	}
	if out == nil {
		return insns
	}
	return out
}

// PoisonWeakKfunc reports whether the call of a weak kfunc that the kernel
// lacks has to be rewritten into a call of [PoisonHelper] for kernel kv: the
// kernels before 6.1 refuse a kfunc call with the id 0 even where the program
// never reaches it, and treat a helper call that is never reached as dead
// code.
func PoisonWeakKfunc(kv bpf.KernelVersion) bool {
	return !kv.IsZero() && !kv.AtLeast(weakKfuncSince)
}

// LegacyRewrite returns the function that adapts the programs of the object at
// path to kernel kv, for the option of a machine that transforms the
// instructions before it builds a program, and that the kernel loader applies
// to the same instructions: [LegacyHelpers], and for every call of a weak
// kfunc that the BTF of the target kernel lacks, a call of [PoisonHelper]
// where [PoisonWeakKfunc] says the kernel needs it. Both sides then run the
// same code.
func LegacyRewrite(path string, target *btf.Spec, kv bpf.KernelVersion) (func(prog string, insns []ebpf.Instruction) ([]ebpf.Instruction, error), error) {
	coll, err := object.LoadFile(path, object.WithTargetBTF(target), object.WithFuncs(stubs()))
	if err != nil {
		return nil, err
	}
	missing := map[int32]bool{}
	for i, e := range coll.Externs {
		if e.Kind != ebpf.ExternKfunc || !e.Weak {
			continue
		}
		if len(target.TypesByName(e.Name, btf.KindFunc)) == 0 {
			missing[int32(i)] = true //nolint:gosec // an extern index.
		}
	}
	return func(prog string, insns []ebpf.Instruction) ([]ebpf.Instruction, error) {
		out := LegacyHelpers(kv, insns)
		if !PoisonWeakKfunc(kv) || len(missing) == 0 {
			return out, nil
		}
		cloned := false
		for i, ins := range out {
			if ins.Op != ebpf.OpCall || ins.Src != ebpf.CallKfunc || !missing[ins.Imm] {
				continue
			}
			if !cloned {
				out, cloned = slices.Clone(out), true
			}
			out[i].Src, out[i].Imm, out[i].Off = ebpf.CallHelper, PoisonHelper, 0
		}
		return out, nil
	}, nil
}
