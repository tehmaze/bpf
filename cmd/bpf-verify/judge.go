package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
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

	// Sizes are the stand-ins for sizes that maps of the program do not have.
	Sizes []standIn

	// Rewrites are the helpers that were replaced before the check, as a
	// loader does for the kernel.
	Rewrites []rewrite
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

// judge returns the verdict on program p of c for the kernel t, and writes the
// verifier log to log unless it is nil. It changes p as a loader does for t.
func judge(c *object.Collection, p *object.Program, t *target, log io.Writer) result {
	rewrites := rewriteProbeReads(p, t.set)
	r := check(c, p, t, log)
	r.Rewrites = rewrites

	return r
}

// check returns the verdict on program p of c as it is.
//
// The walk of ebpf/verifier decides, with everything the object says about the
// program. It does not look at what a kernel refuses before its verifier runs,
// such as a map type that the kernel lacks, so check does that as well.
func check(c *object.Collection, p *object.Program, t *target, log io.Writer) result {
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
		return unlinked(p, t)
	}

	c = withMaps(c, used)
	sizes := sizeMaps(c, used)
	r := walk(c, p, t, log)
	r.Sizes = sizes

	return r
}

// walk returns the verdict of ebpf/verifier on program p of c.
func walk(c *object.Collection, p *object.Program, t *target, log io.Writer) result {
	opts := []verifier.Option{verifier.WithFeatures(t.set)}
	if t.btf != nil {
		opts = append(opts, verifier.WithKernelBTF(t.btf))
	}

	if log != nil {
		opts = append(opts, verifier.WithLog(log))
	}

	rec := &recorder{checker: verifier.New(opts...)}

	_, err := c.NewVM(p.Name, append(bindings(c, p), ebpf.WithVerifier(rec))...)
	if rec.asked {
		err = rec.err
	} else if err != nil {
		// The interpreter could not take the program, which says nothing
		// about the kernel, unless the program is malformed.
		return malformed(c, p, opts, err)
	}

	r := verdictOf(p, err)

	for _, i := range p.Externs {
		if u, ok := unresolved(c, c.Externs[i], t); ok {
			return u
		}
	}

	return r
}

// unresolved returns the result for a program that uses the extern e of c when
// it is not known whether the kernel t has e, and so what the program sees. The
// walk has no answer then that holds either way.
func unresolved(c *object.Collection, e *object.Extern, t *target) (result, bool) {
	if e.Kind == ebpf.ExternKfunc {
		// A module may have the function, or the loader refuse the program.
		if t.btf == nil || e.Weak || t.btf.Func(e.Name) != nil {
			return result{}, false
		}

		return unsure("the kernel function "+e.Name+" is not in the kernel's BTF", inputKernelSymbols), true
	}

	missing := inputKernelSymbols

	switch {
	case t.btf == nil:
		if e.Typed {
			missing = inputKernelBTF
		}
	case t.Rules.Compare(ksymsByBTF) < 0:
	case e.Typed:
		// BTF describes the per-CPU variables only, and not of every kernel.
		if len(t.btf.TypesByName(e.Name, btf.KindVar)) == 1 || e.Weak && t.btf.Datasec(".data..percpu") != nil {
			return result{}, false
		}
	case calls(c, e.Name):
		// The address of a kernel function that the program tests before it
		// calls the function. Other symbols without a type are numbers.
		if t.btf.Func(e.Name) != nil || e.Weak && hasFuncs(t.btf) {
			return result{}, false
		}
	}

	return unsure("the program uses the kernel symbol "+e.Name, missing), true
}

// ksymsByBTF is the first release that finds a kernel symbol by its BTF.
var ksymsByBTF = bpf.KernelVersion{Major: 5, Minor: 10}

// calls reports whether a program of c calls the kernel function name.
func calls(c *object.Collection, name string) bool {
	return slices.ContainsFunc(c.Externs, func(e *object.Extern) bool {
		return e.Kind == ebpf.ExternKfunc && e.Name == name
	})
}

// hasFuncs reports whether spec describes functions at all.
func hasFuncs(spec *btf.Spec) bool {
	return slices.ContainsFunc(spec.Types, func(t btf.Type) bool { return t.Kind == btf.KindFunc })
}

// recorder keeps the answer of the checker.
type recorder struct {
	checker *verifier.Checker
	asked   bool
	err     error
}

// Verify implements [ebpf.Verifier]. It never refuses, so that NewVM goes on.
func (r *recorder) Verify(insns []ebpf.Instruction, in ebpf.VerifyInput) (ebpf.VerifyOutput, error) {
	_, r.err = r.checker.Verify(insns, in)
	r.asked = true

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
// used, and without the programs in program arrays: neither has a part in the
// verdict on a program, and the interpreter may lack what they need.
func withMaps(c *object.Collection, used map[int]bool) *object.Collection {
	view := *c
	view.Maps = slices.Clone(c.Maps)

	for i, m := range view.Maps {
		if !used[i] {
			view.Maps[i] = &object.MapSpec{Name: m.Name, Type: maps.TypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 1}
		} else if m.Type == maps.TypeProgArray {
			empty := *m
			empty.Slots = nil
			view.Maps[i] = &empty
		}
	}

	return &view
}

// unlinked explains a program that the object reader could not link.
func unlinked(p *object.Program, t *target) result {
	r := unsure(plain(p.Err))

	for _, m := range []struct {
		err error
		in  input
	}{
		{object.ErrCORE, inputKernelBTF},
		{object.ErrKconfig, inputKernelConfig},
		{object.ErrUnresolvedFunc, inputFunctions},
	} {
		if errors.Is(p.Err, m.err) && (m.in != inputKernelBTF || t.btf == nil) {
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
	case errors.Is(err, verifier.ErrNeedKernelBTF):
		r.Missing = []input{inputKernelBTF}
	case errors.Is(err, verifier.ErrNeedAttachTarget):
		r.Missing = []input{inputAttachTarget}
	}

	return r
}

// malformed judges a program that ebpf.New refused with err before it asked
// the verifier. The structural rules are the kernel's too, so the verifier is
// asked about them alone, for the kernel's message.
func malformed(c *object.Collection, p *object.Program, opts []verifier.Option, err error) result {
	if errors.Is(err, bpf.ErrInvalidInstruction) || errors.Is(err, bpf.ErrInvalidProgram) {
		in := &verifier.Program{Instructions: p.Instructions, Type: p.Type, AttachType: p.AttachType, AttachTo: p.AttachTo}

		for _, m := range c.Maps {
			in.Maps = append(in.Maps, verifier.MapSpec{
				Name: m.Name, Type: m.Type, KeySize: m.KeySize, ValueSize: m.ValueSize, MaxEntries: m.MaxEntries,
				Flags: m.Flags, Frozen: m.ReadOnly, JumpTable: m.JumpTable,
			})
		}

		_, verr := verifier.Verify(in, opts...)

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
