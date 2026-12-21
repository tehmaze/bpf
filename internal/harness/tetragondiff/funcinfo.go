package tetragondiff

import (
	"fmt"
	"slices"
	"strings"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/object"
)

// stubPrefix starts the names of the functions the differential links in
// itself, whose bodies carry no func_info record in the object.
const stubPrefix = "cel_expr_"

// callTargets returns the instruction slots, ascending, that the
// bpf-to-bpf calls and function pointers of a linked program refer to: the
// start of each subprogram.
func callTargets(insns []ebpf.Instruction) []uint32 {
	seen := map[uint32]bool{}
	slot := 0
	for _, ins := range insns {
		if (ins.Op == ebpf.OpCall && ins.Src == ebpf.CallPseudo) || (ins.Op == ebpf.OpLdImm64 && ins.Src == ebpf.PseudoFunc) {
			seen[uint32(slot+1+int(ins.Imm))] = true //nolint:gosec // a slot.
		}
		slot += ins.Slots()
	}
	out := make([]uint32, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

// FuncInfoOf returns the func_info records of a linked program: the records
// that the object has, and one for each stub that was linked in. The kernel
// wants exactly one record per subprogram, in order of their instructions,
// the first at 0. The object has no record for the body of a stub it was
// given (see [object.WithFuncs]), so the stub gets a record of the FUNC the
// object declares under its name. The subprograms are placed in the order of
// [object.Program.Subprograms], which names the stubs.
func FuncInfoOf(c *object.Collection, p *object.Program) ([]btf.FuncInfo, error) {
	targets := callTargets(p.Instructions)
	if len(p.Subprograms) != len(targets) {
		return nil, fmt.Errorf("%s has %d subprograms but %d call targets", p.Name, len(p.Subprograms), len(targets))
	}
	have := map[uint32]bool{}
	out := slices.Clone(p.FuncInfo)
	for _, f := range out {
		have[f.InsnOff] = true
	}
	for i, t := range targets {
		if have[t] {
			continue
		}
		name := p.Subprograms[i]
		if !strings.HasPrefix(name, stubPrefix) {
			return nil, fmt.Errorf("%s: the subprogram %s at %d has no func_info record", p.Name, name, t)
		}
		fns := c.BTF.TypesByName(name, btf.KindFunc)
		if len(fns) == 0 {
			return nil, fmt.Errorf("%s: the BTF declares no function %s", p.Name, name)
		}
		out = append(out, btf.FuncInfo{InsnOff: t, TypeID: fns[0].ID})
	}
	slices.SortFunc(out, func(a, b btf.FuncInfo) int { return int(a.InsnOff) - int(b.InsnOff) })
	return out, CheckFuncInfo(p, out)
}

// CheckFuncInfo checks the records of a program against what the kernel
// requires of them: one for each subprogram, which is the main program and
// every target of a call, ascending, the first at offset 0, all inside the
// program.
func CheckFuncInfo(p *object.Program, fi []btf.FuncInfo) error {
	targets := callTargets(p.Instructions)
	if len(fi) != len(targets)+1 {
		return fmt.Errorf("%s: %d func_info records for %d subprograms", p.Name, len(fi), len(targets)+1)
	}
	slots := 0
	for _, ins := range p.Instructions {
		slots += ins.Slots()
	}
	if fi[0].InsnOff != 0 {
		return fmt.Errorf("%s: the first func_info record is at %d, not 0", p.Name, fi[0].InsnOff)
	}
	for i, f := range fi {
		if int(f.InsnOff) >= slots {
			return fmt.Errorf("%s: func_info record %d at %d is outside the %d slots", p.Name, i, f.InsnOff, slots)
		}
		if i > 0 && f.InsnOff <= fi[i-1].InsnOff {
			return fmt.Errorf("%s: func_info records are not ascending at %d", p.Name, i)
		}
		if i > 0 && f.InsnOff != targets[i-1] {
			return fmt.Errorf("%s: func_info record %d at %d is not a call target (%d)", p.Name, i, f.InsnOff, targets[i-1])
		}
	}
	return nil
}
