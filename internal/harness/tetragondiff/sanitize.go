package tetragondiff

import (
	"fmt"
	"slices"
	"strings"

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

	// mixedCallsSince is the release from which a program may have both
	// bpf-to-bpf calls and tail calls.
	mixedCallsSince = bpf.KernelVersion{Major: 5, Minor: 10}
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

// celDispatch is the function of the objects that calls the cel_expr_*
// functions.
const celDispatch = "cel_expr"

// DropCEL takes the CEL functions out of a program for a kernel before 5.10,
// which refuses bpf-to-bpf calls in a program that makes tail calls. As the
// agent does on such a kernel, it puts r0 = 0 in the place of a call of
// cel_expr and leaves the functions out. subs are the names of the
// subprograms in their order; a program without cel_expr and a newer kernel
// (or the zero version) keep their instructions. A program with other
// subprograms too is an error.
func DropCEL(kv bpf.KernelVersion, subs []string, insns []ebpf.Instruction) ([]ebpf.Instruction, error) {
	if kv.IsZero() || kv.AtLeast(mixedCallsSince) || !slices.Contains(subs, celDispatch) {
		return insns, nil
	}
	for _, s := range subs {
		if s != celDispatch && !strings.HasPrefix(s, stubPrefix) {
			return nil, fmt.Errorf("the subprogram %s is not one of the CEL functions", s)
		}
	}
	targets := callTargets(insns)
	if len(targets) != len(subs) {
		return nil, fmt.Errorf("%d subprograms but %d call targets", len(subs), len(targets))
	}
	dispatch := int(targets[slices.Index(subs, celDispatch)])
	var out []ebpf.Instruction
	slot := 0
	for _, ins := range insns {
		if slot == int(targets[0]) {
			return out, nil
		}
		next := slot + ins.Slots()
		switch {
		case ins.Op == ebpf.OpCall && ins.Src == ebpf.CallPseudo:
			if next+int(ins.Imm) != dispatch {
				return nil, fmt.Errorf("the call at %d is not of %s", slot, celDispatch)
			}
			ins = ebpf.Mov64Imm(ebpf.R0, 0)
		case ins.Op == ebpf.OpLdImm64 && ins.Src == ebpf.PseudoFunc:
			return nil, fmt.Errorf("the program takes the address of a function at %d", slot)
		}
		out = append(out, ins)
		slot = next
	}
	return nil, fmt.Errorf("no subprogram starts at %d", targets[0])
}

// PoisonWeakKfunc reports whether the call of a weak kfunc that the kernel
// lacks has to be rewritten into a call of [PoisonHelper] for kernel kv: the
// kernels before 6.1 refuse a kfunc call with the id 0 even where the program
// never reaches it, and treat a helper call that is never reached as dead
// code.
func PoisonWeakKfunc(kv bpf.KernelVersion) bool {
	return !kv.IsZero() && !kv.AtLeast(weakKfuncSince)
}

// LegacyRewrite returns the function that adapts the programs of the objects
// at paths to kernel kv, for the option of a machine that transforms the
// instructions before it builds a program, and that the kernel loader applies
// to the same instructions: [DropCEL], [LegacyHelpers], and for every call of a weak
// kfunc that the BTF of the target kernel lacks, a call of [PoisonHelper]
// where [PoisonWeakKfunc] says the kernel needs it. Both sides then run the
// same code. The programs are told apart by name, so the objects of one
// sensor (the core and the output object of the LSM sensor) go in one call.
func LegacyRewrite(target *btf.Spec, kv bpf.KernelVersion, paths ...string) (func(prog string, insns []ebpf.Instruction) ([]ebpf.Instruction, error), error) {
	// missing are the extern indices of the weak kfuncs the kernel lacks, by
	// program: the index is that of the object the program is in.
	missing := map[string]map[int32]bool{}
	subs := map[string][]string{}
	for _, path := range paths {
		coll, err := object.LoadFile(path, object.WithTargetBTF(target), object.WithFuncs(stubs()))
		if err != nil {
			return nil, err
		}
		gone := map[int32]bool{}
		for i, e := range coll.Externs {
			if e.Kind == ebpf.ExternKfunc && e.Weak && len(target.TypesByName(e.Name, btf.KindFunc)) == 0 {
				gone[int32(i)] = true //nolint:gosec // an extern index.
			}
		}
		for _, p := range coll.Programs {
			missing[p.Name] = gone
			subs[p.Name] = p.Subprograms
		}
	}
	return func(prog string, insns []ebpf.Instruction) ([]ebpf.Instruction, error) {
		out, err := DropCEL(kv, subs[prog], insns)
		if err != nil {
			return nil, err
		}
		out = LegacyHelpers(kv, out)
		gone := missing[prog]
		if !PoisonWeakKfunc(kv) || len(gone) == 0 {
			return out, nil
		}
		cloned := false
		for i, ins := range out {
			if ins.Op != ebpf.OpCall || ins.Src != ebpf.CallKfunc || !gone[ins.Imm] {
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
