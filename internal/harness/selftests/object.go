package selftests

import (
	"errors"
	"fmt"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/internal/testelf"
)

// Option configures [Load] and [LoadFile].
type Option func(*options)

type options struct {
	object bool
	target *btf.Spec
}

// WithObject loads the functions that testelf cannot load (CO-RE
// relocations, kfunc calls, ksym references) with ebpf/object instead of
// skipping them. Without [WithTargetBTF] the CO-RE programs stay skipped.
func WithObject() Option {
	return func(o *options) { o.object = true }
}

// WithTargetBTF implies [WithObject] and resolves CO-RE relocations against
// target, the vmlinux BTF of a kernel.
func WithTargetBTF(target *btf.Spec) Option {
	return func(o *options) { o.object, o.target = true, target }
}

// objectKinds orders the ebpf/object errors for classification, as
// loadKinds does for testelf.
var objectKinds = []struct {
	err  error
	kind string
}{
	{object.ErrCORE, "core"},
	{object.ErrKfunc, "kfunc"},
	{object.ErrKsym, "ksym"},
	{object.ErrKconfig, "kconfig"},
	{object.ErrUnsupportedReloc, "unsupported-reloc"},
	{object.ErrUnsupportedMap, "unsupported-map"},
}

func objectKind(err error) string {
	for _, k := range objectKinds {
		if errors.Is(err, k.err) {
			return k.kind
		}
	}
	return "other"
}

// objectLoader reads one file with ebpf/object the first time a function
// needs it.
type objectLoader struct {
	path string
	opts *options
	coll *object.Collection
	err  error
	done bool
}

// objectProgram is a program that ebpf/object loaded, with its map loads
// renumbered to the testelf definitions.
type objectProgram struct {
	insns    []ebpf.Instruction
	used     []int
	subprogs []string
	externs  []ebpf.Extern
	funcInfo []btf.FuncInfo
}

// program loads the function name and renumbers its map loads to indices of
// defs, matched by name, so that the case keeps testelf's map definitions.
func (l *objectLoader) program(name string, defs []testelf.MapDef) (*objectProgram, error) {
	if !l.done {
		l.done = true
		var opts []object.Option
		if l.opts.target != nil {
			opts = append(opts, object.WithTargetBTF(l.opts.target))
		}
		l.coll, l.err = object.LoadFile(l.path, opts...)
	}
	if l.err != nil {
		return nil, l.err
	}
	p := l.coll.Program(name)
	if p == nil {
		return nil, fmt.Errorf("selftests: ebpf/object has no program %q", name)
	}
	if p.Err != nil {
		return nil, p.Err
	}
	byName := make(map[string]int, len(defs))
	for i, d := range defs {
		byName[d.Name] = i
	}
	insns := append([]ebpf.Instruction(nil), p.Instructions...)
	usedSet := map[int]bool{}
	for i, in := range insns {
		if in.Op != ebpf.OpLdImm64 || in.Src != ebpf.PseudoMapFD && in.Src != ebpf.PseudoMapValue {
			continue
		}
		if in.Imm < 0 || int(in.Imm) >= len(l.coll.Maps) {
			return nil, fmt.Errorf("selftests: insn %d: map index %d out of range", i, in.Imm)
		}
		ms := l.coll.Maps[in.Imm]
		j, ok := byName[ms.Name]
		if !ok {
			return nil, fmt.Errorf("selftests: map %q of ebpf/object is not a testelf map", ms.Name)
		}
		d := defs[j]
		if uint32(ms.Type) != d.Type || ms.KeySize != d.KeySize || ms.ValueSize != d.ValueSize || len(ms.JumpTable) > 0 || len(d.JumpTable) > 0 {
			return nil, fmt.Errorf("selftests: map %q differs between ebpf/object and testelf", ms.Name)
		}
		insns[i].Imm = int32(j)                                   //nolint:gosec // bounded by len(defs)
		insns[i].Imm64 = in.Imm64&^0xffffffff | uint64(uint32(j)) //nolint:gosec // as above
		usedSet[j] = true
	}
	used := make([]int, 0, len(usedSet))
	for j := range defs {
		if usedSet[j] {
			used = append(used, j)
		}
	}
	// Keep only the externs that this program refers to, renumbered in the
	// order of their first use: a VM checks every extern it is given.
	var externs []ebpf.Extern
	local := map[int32]int32{}
	for i, in := range insns {
		isRef := in.Op == ebpf.OpCall && in.Src == ebpf.CallKfunc ||
			in.Op == ebpf.OpLdImm64 && in.Src == ebpf.PseudoBTFID
		if !isRef {
			continue
		}
		if in.Imm < 0 || int(in.Imm) >= len(l.coll.Externs) {
			return nil, fmt.Errorf("selftests: insn %d: extern index %d out of range", i, in.Imm)
		}
		n, ok := local[in.Imm]
		if !ok {
			n = int32(len(externs)) //nolint:gosec // bounded by len(l.coll.Externs)
			local[in.Imm] = n
			externs = append(externs, l.coll.Externs[in.Imm].Extern)
		}
		insns[i].Imm = n
		if in.Op == ebpf.OpLdImm64 {
			insns[i].Imm64 = uint64(uint32(n))
		}
	}
	return &objectProgram{insns: insns, used: used, subprogs: p.Subprograms, externs: externs, funcInfo: p.FuncInfo}, nil
}
