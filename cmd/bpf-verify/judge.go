package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
	"github.com/tehmaze/bpf/kernel"
)

// verdict is the answer for one program on one kernel.
type verdict string

const (
	accepted   verdict = "accepted"
	refused    verdict = "refused"
	unverified verdict = "unverified"
)

// input names something the verdict needs and the command was not given.
type input string

const (
	inputKernelBTF     input = "kernel BTF"
	inputKernelSymbols input = "kernel symbols"
	inputKernelConfig  input = "kernel config"
	inputProgramType   input = "program type"
	inputAttachTarget  input = "attach target"
	inputFunctions     input = "function bodies"
)

// result is the verdict on one program for one kernel.
type result struct {
	Verdict verdict

	// Reason says why a program is refused or unverified: the message of
	// the kernel's verifier for a refusal, where there is one.
	Reason string

	// Insn is the instruction slot that a refusal is about, or -1.
	Insn int

	// Line is the source line of Insn, or nil.
	Line *line

	// Missing are the inputs an unverified program lacks.
	Missing []input
}

// line is a line of source code.
type line struct {
	File   string
	Line   int
	Column int
	Text   string
}

func refuse(format string, args ...any) result {
	return result{Verdict: refused, Reason: fmt.Sprintf(format, args...), Insn: -1}
}

func unsure(reason string, missing ...input) result {
	return result{Verdict: unverified, Reason: reason, Insn: -1, Missing: missing}
}

// refuseAt is a refusal of the instruction at slot insn of p.
func refuseAt(p *object.Program, insn int, reason string) result {
	// What the kernel lacks comes with the name of the kernel, which the
	// output gives already.
	if rest, ok := strings.CutPrefix(reason, ebpf.ErrUnsupportedByKernel.Error()+": "); ok {
		reason, _, _ = strings.Cut(rest, " (target ")
	}

	r := result{Verdict: refused, Reason: reason, Insn: insn}

	if l, ok := p.Lines.Lookup(insn); ok && insn >= 0 {
		r.Line = &line{File: l.File, Line: int(l.Line), Column: int(l.Column), Text: strings.TrimSpace(l.Source)}
	}

	return r
}

// judge returns the verdict on program p of c for the kernel t.
//
// The walk of ebpf/verifier decides, with everything the object says about the
// program. It does not look at what a kernel refuses before its verifier runs,
// such as a map type that the kernel lacks, so judge checks that as well.
func judge(c *object.Collection, p *object.Program, t *target) result {
	switch {
	case c.ByteOrder == binary.BigEndian:
		return unsure("the object is big-endian, and the known kernels are little-endian")
	case c.Program(p.Name) != p:
		return unsure("another program of the object has the same name")
	case errors.Is(p.Err, object.ErrUnknownSection):
		return unsure(fmt.Sprintf("section %q names no program type", p.Section), inputProgramType)
	}

	used := usedMaps(c, p)

	if r, ok := lacks(c, p, used, t.set); ok {
		return r
	}

	if p.Instructions == nil {
		return unlinked(p)
	}

	c = withMaps(c, used)

	rec := &recorder{checker: verifier.New(verifier.WithFeatures(t.set)), own: p.Instructions}

	_, err := c.NewVM(p.Name, append(bindings(c, p), ebpf.WithVerifier(rec))...)
	if rec.asked {
		err = rec.err
	} else if err != nil {
		// The interpreter could not take the program, which says nothing
		// about the kernel, unless the program is malformed.
		return malformed(c, p, t.set, err)
	}

	r := verdictOf(p, err)

	// Whether the kernel has a symbol, and so which value the program sees,
	// is not in the object. The walk has no answer that holds either way.
	for _, i := range p.Externs {
		if e := c.Externs[i]; e.Kind == ebpf.ExternKsym {
			missing := inputKernelSymbols
			if e.Typed {
				missing = inputKernelBTF
			}

			r = unsure("the program uses the kernel symbol "+e.Name, missing)

			break
		}
	}

	return r
}

// recorder keeps the answer of the checker for the program own.
// Collection.NewVM asks the verifier about the programs in program arrays
// too, before it asks about own; those have a verdict of their own.
type recorder struct {
	checker *verifier.Checker
	own     []ebpf.Instruction
	asked   bool
	err     error
}

// Verify implements [ebpf.Verifier]. It never refuses, so that NewVM goes on.
func (r *recorder) Verify(insns []ebpf.Instruction, in ebpf.VerifyInput) (ebpf.VerifyOutput, error) {
	if slices.Equal(insns, r.own) {
		_, r.err = r.checker.Verify(insns, in)
		r.asked = true
	}

	return ebpf.VerifyOutput{}, ebpf.ErrNotVerified
}

// bindings returns the options that let the VM of p be made whatever helpers,
// kfuncs and kernel symbols it uses. The interpreter needs them to exist, and
// only the verifier says whether the kernel has them.
func bindings(c *object.Collection, p *object.Program) []ebpf.Option {
	stub := func(*ebpf.Call) (uint64, error) { return 0, nil }
	helpers, kfuncs, ksyms := ebpf.DefaultHelpers(), ebpf.DefaultKfuncs(), map[string]uint64{}

	for i := range p.Instructions {
		in := &p.Instructions[i]
		if in.Op == ebpf.OpCall && in.Src == ebpf.CallHelper && !helpers.Has(in.Imm) {
			helpers.Register(in.Imm, stub)
		}
	}

	for _, i := range p.Externs {
		switch e := c.Externs[i]; {
		case e.Kind == ebpf.ExternKsym:
			ksyms[e.Name] = 0
		case !kfuncs.Has(e.Name):
			kfuncs.Register(e.Name, stub)
		}
	}

	return []ebpf.Option{ebpf.WithHelpers(helpers), ebpf.WithKfuncs(kfuncs), ebpf.WithKsyms(ksyms)}
}

// helperXDPBuffLen is bpf_xdp_get_buff_len, which came to Linux together with
// the load flag of XDP programs that take fragments.
const helperXDPBuffLen = 188

// lacks refuses a program whose type, load flags or maps the kernel does not
// have. The kernel then fails the load, or the creation of the map, without
// looking at the instructions.
func lacks(c *object.Collection, p *object.Program, used map[int]bool, set *kernel.Set) (result, bool) {
	if set.ProgramType(p.Type) == kernel.Absent {
		return refuse("the kernel has no program type %v", p.Type), true
	}

	if p.Type == progs.TypeCgroupSockAddr && set.AttachType(p.Type, p.AttachType) == kernel.Absent {
		// Linux 4.19 got the recvmsg hooks in a stable update.
		return unsure(fmt.Sprintf("the release came without attach type %v, and a stable update may have added it", p.AttachType)), true
	}

	if strings.HasPrefix(strings.TrimPrefix(p.Section, "?"), "xdp.frags") && set.Helper(helperXDPBuffLen) == kernel.Absent {
		return refuse("the kernel has no XDP programs with fragments (section %q)", p.Section), true
	}

	for i, m := range c.Maps {
		if !used[i] {
			continue
		}

		if r, ok := lacksMap(m, set); ok {
			return r, true
		}

		if m.Inner != nil {
			if r, ok := lacksMap(m.Inner, set); ok {
				return r, true
			}
		}
	}

	return result{}, false
}

func lacksMap(m *object.MapSpec, set *kernel.Set) (result, bool) {
	if set.MapType(m.Type) == kernel.Absent {
		return refuse("map %s: the kernel has no map type %v", m.Name, m.Type), true
	}

	// A loader leaves out the maps of global data, or some of their flags,
	// on a kernel without them. The walk refuses the instructions that load
	// their address.
	if m.Internal {
		return result{}, false
	}

	for flag := uint32(1); flag != 0; flag <<= 1 {
		if m.Flags&flag != 0 && set.MapFlag(flag) == kernel.Absent {
			return refuse("map %s: the kernel has no map flag %#x", m.Name, flag), true
		}
	}

	return result{}, false
}

// usedMaps returns the maps that must exist before p loads, as indexes into
// c.Maps: those its instructions refer to, and the maps inside them.
func usedMaps(c *object.Collection, p *object.Program) map[int]bool {
	used := map[int]bool{}
	todo := slices.Clone(p.Maps)

	for len(todo) > 0 {
		i := todo[0]
		todo = todo[1:]

		if used[i] {
			continue
		}

		used[i] = true

		for _, slot := range c.Maps[i].Slots {
			if slot.Program == "" && slot.Map >= 0 {
				todo = append(todo, slot.Map)
			}
		}
	}

	return used
}

// withMaps returns c with a small array in the place of every map that is not
// used. A map that a program does not use has no part in its verdict, also
// when the kernel or the interpreter lacks its type.
func withMaps(c *object.Collection, used map[int]bool) *object.Collection {
	view := *c
	view.Maps = slices.Clone(c.Maps)

	for i, m := range view.Maps {
		if !used[i] {
			view.Maps[i] = &object.MapSpec{Name: m.Name, Type: maps.TypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 1}
		}
	}

	return &view
}

// unlinked explains a program that the object reader could not link.
func unlinked(p *object.Program) result {
	r := unsure(plain(p.Err))

	for _, m := range []struct {
		err error
		in  input
	}{
		{object.ErrCORE, inputKernelBTF},
		{object.ErrKconfig, inputKernelConfig},
		{object.ErrUnresolvedFunc, inputFunctions},
	} {
		if errors.Is(p.Err, m.err) {
			r.Missing = append(r.Missing, m.in)
		}
	}

	return r
}

// verdictOf turns the answer of the verifier into a verdict.
func verdictOf(p *object.Program, err error) result {
	var e *verifier.Error

	switch {
	case err == nil:
		return result{Verdict: accepted, Insn: -1}
	case errors.As(err, &e) && !errors.Is(err, verifier.ErrNotImplemented):
		return refuseAt(p, e.Insn, e.Msg)
	}

	reason := err.Error()
	for _, prefix := range []error{ebpf.ErrNotVerified, verifier.ErrNotImplemented} {
		reason = strings.TrimPrefix(reason, prefix.Error()+": ")
	}

	r := unsure("no rules for: " + reason)

	switch {
	case strings.Contains(reason, "without the kernel's BTF"):
		r.Missing = []input{inputKernelBTF}
	case strings.Contains(reason, "without an attach target"):
		r.Missing = []input{inputAttachTarget}
	}

	return r
}

// malformed judges a program that ebpf.New refused with err before it asked
// the verifier. The structural rules are the kernel's too, so the verifier is
// asked about them alone, for the kernel's message.
func malformed(c *object.Collection, p *object.Program, set *kernel.Set, err error) result {
	if errors.Is(err, bpf.ErrInvalidInstruction) || errors.Is(err, bpf.ErrInvalidProgram) {
		in := &verifier.Program{Instructions: p.Instructions, Type: p.Type, AttachType: p.AttachType, AttachTo: p.AttachTo}

		for _, m := range c.Maps {
			in.Maps = append(in.Maps, verifier.MapSpec{
				Name: m.Name, Type: m.Type, KeySize: m.KeySize, ValueSize: m.ValueSize, MaxEntries: m.MaxEntries,
				Flags: m.Flags, Frozen: m.ReadOnly, JumpTable: m.JumpTable,
			})
		}

		_, verr := verifier.Verify(in, verifier.WithFeatures(set))

		var e *verifier.Error
		if errors.As(verr, &e) && e.Kind == verifier.KindStructure {
			return refuseAt(p, e.Insn, e.Msg)
		}
	}

	return unsure(plain(err))
}

// plain returns the text of err on one line.
func plain(err error) string {
	lines := strings.Split(err.Error(), "\n")
	for i := range lines {
		lines[i] = strings.TrimPrefix(lines[i], "object: ")
	}

	return strings.Join(slices.Compact(lines), "; ")
}
