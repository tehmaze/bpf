package verifier

import (
	"errors"
	"fmt"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Checker is the [ebpf.Verifier] of this package, for [ebpf.WithVerifier]:
// it runs [Verify] on the programs that [ebpf.New] creates.
//
// Without [ebpf.WithLoadInfo], ebpf.New does not say how a program is
// loaded. The Checker then takes every subprogram as a static function,
// where Verify with [Program.BTF] and [Program.FuncInfo] checks a global one
// on its own, and it assumes no load flags. With it, the Checker uses the
// attach type, flags, license, BTF and func_info it gives. The Checker
// leaves a program unverified when the verdict depends on an attach type it
// was not told, or when a map has a field in its values that [MapSpec]
// cannot describe.
type Checker struct {
	// GPL says the programs are under a GPL-compatible license, which
	// gives them the GPL-only helpers.
	GPL bool

	// Options are passed to every Verify, after those that come from the
	// options of ebpf.New, so they take precedence.
	Options []Option
}

var _ ebpf.Verifier = (*Checker)(nil)

// New returns a [Checker] for GPL-compatible programs with options opts.
// The interpreter itself does not restrict the GPL-only helpers, so neither
// does New; use a Checker with GPL unset to judge other programs.
func New(opts ...Option) *Checker {
	return &Checker{GPL: true, Options: opts}
}

// Verify runs [Verify] on the program described by insns and in. The program
// type, the feature set, the maps and the externs come from in, and so do,
// when in.Load is set, the attach type and point, the flags, the BTF and the
// func_info; the program is then GPL-compatible only if GPL is set and the
// license is one the kernel counts as GPL-compatible. An error that wraps
// [ErrNotImplemented] also wraps [ebpf.ErrNotVerified], so that ebpf.New
// creates the VM and leaves the reason in [ebpf.VM.Unverified]. The output
// carries [Result.CtxSize].
func (c *Checker) Verify(insns []ebpf.Instruction, in ebpf.VerifyInput) (ebpf.VerifyOutput, error) {
	p := &Program{Instructions: insns, Type: in.ProgramType, GPL: c.GPL, Maps: make([]MapSpec, len(in.Maps)),
		Externs: in.Externs}
	if l := in.Load; l != nil {
		p.AttachType, p.AttachTo, p.Flags = l.AttachType, l.AttachTo, l.Flags
		p.BTF, p.FuncInfo = l.BTF, l.FuncInfo
		p.GPL = c.GPL && gplCompatible(l.License)
	}
	for i, m := range in.Maps {
		p.Maps[i] = mapSpecOf(m)
	}
	opts := append([]Option{WithFeatures(in.Features)}, c.Options...)
	res, err := Verify(p, opts...)
	if errors.Is(err, ErrNotImplemented) {
		return ebpf.VerifyOutput{}, fmt.Errorf("%w: %w", ebpf.ErrNotVerified, err)
	}
	if err != nil {
		return ebpf.VerifyOutput{}, err
	}
	for i := range insns {
		if loadedMap(p, &insns[i]) == nil {
			continue
		}
		if field := unseenField(in.Maps[insns[i].Imm]); field != "" {
			// Verify could not tell an access to the field, which the
			// kernel may refuse, from one to plain data.
			return ebpf.VerifyOutput{}, fmt.Errorf("%w: %w", ebpf.ErrNotVerified,
				notImpl("map %d has a %s in its value", insns[i].Imm, field))
		}
	}
	if in.Load == nil {
		if err := unknownHook(p, opts); err != nil {
			return ebpf.VerifyOutput{}, fmt.Errorf("%w: %w", ebpf.ErrNotVerified, err)
		}
	}
	return ebpf.VerifyOutput{CtxSize: res.CtxSize}, nil
}

// unknownHook returns an error for a program that Verify accepted without
// load information, so without an attach type, and that some hook of its type refuses. Verify takes attach
// type 0 as the kernel does when a loader sends it, which for cgroup_sock
// means the sock_create hook. That hook gives access to three fields that the
// post_bind hooks do not have, so a program whose hook is not known must do
// without them. For the other types 0 is as strict as any hook, or not
// judged.
func unknownHook(p *Program, opts []Option) error {
	if p.Type != progs.TypeCgroupSock {
		return nil
	}
	at := *p
	at.AttachType = progs.AttachCgroupInet4PostBind
	if _, err := Verify(&at, opts...); err != nil {
		return notImpl("a %v program that not every hook takes, without its attach type: %v", p.Type, err)
	}
	return nil
}

// gplCompatible reports whether the kernel counts license as
// GPL-compatible: one of the MODULE_LICENSE strings that the kernel's
// license rules documentation lists as GPL-compatible, matched exactly.
func gplCompatible(license string) bool {
	switch license {
	case "GPL", "GPL v2", "GPL and additional rights", "Dual BSD/GPL", "Dual MIT/GPL", "Dual MPL/GPL":
		return true
	}
	return false
}

// mapSpecOf describes the map m for Verify.
func mapSpecOf(m maps.Map) MapSpec {
	s := MapSpec{Type: m.Type(), KeySize: m.KeySize(), ValueSize: m.ValueSize(), MaxEntries: m.MaxEntries()}
	if f, ok := m.(interface{ Flags() uint32 }); ok {
		s.Flags = f.Flags()
	}
	if t, ok := m.(interface{ Template() maps.Spec }); ok {
		inner := t.Template()
		s.Inner = &MapSpec{Type: inner.Type, KeySize: inner.KeySize, ValueSize: inner.ValueSize,
			MaxEntries: inner.MaxEntries, Flags: inner.Flags,
			HasSpinLock: inner.HasSpinLock, SpinLockOff: inner.SpinLockOff, Kptrs: kptrOffsets(inner.Kptrs)}
	}
	if l, ok := m.(interface{ SpinLock() (uint32, bool) }); ok {
		s.SpinLockOff, s.HasSpinLock = l.SpinLock()
	}
	if k, ok := m.(interface{ Kptrs() []maps.KptrField }); ok {
		s.Kptrs = kptrOffsets(k.Kptrs())
	}
	if j, ok := m.(interface{ Slots() []uint32 }); ok && m.Type() == maps.TypeInsnArray {
		// The VM copies the table when it is created, so an update of the
		// map after that does not reach the program.
		s.JumpTable, s.Frozen = j.Slots(), true
	}
	if f, ok := m.(interface{ Frozen() bool }); ok && m.Type() == maps.TypeArray && f.Frozen() {
		s.Value, s.Frozen = m.Lookup(make([]byte, m.KeySize())), true
	}
	return s
}

// kptrOffsets returns the offsets of the kptr fields.
func kptrOffsets(fields []maps.KptrField) []uint32 {
	var out []uint32
	for _, f := range fields {
		out = append(out, f.Offset)
	}
	return out
}

// kptrJudged reports whether the walk judges the accesses to a value with
// kptr fields in a map of type t: the types whose kptrs the oracle and the
// interpreter know, the array and the hash maps. Fields in the values of any
// other type are not described to the walk.
func kptrJudged(t maps.Type) bool {
	switch t {
	case maps.TypeArray, maps.TypeHash, maps.TypeLRUHash:
		return true
	}
	return false
}

// unseenField names a field in the values of m, or of its inner maps, that
// the kernel treats specially and [MapSpec] cannot describe, and is empty
// when there is none.
func unseenField(m maps.Map) string {
	var timer, kptr bool
	if t, ok := m.(maps.TimerMap); ok {
		_, timer = t.Timer()
	}
	if k, ok := m.(interface{ Kptrs() []maps.KptrField }); ok {
		kptr = len(k.Kptrs()) > 0 && !kptrJudged(m.Type())
	}
	if t, ok := m.(interface{ Template() maps.Spec }); ok {
		inner := t.Template()
		timer = timer || inner.HasTimer
		kptr = kptr || len(inner.Kptrs) > 0 && !kptrJudged(inner.Type)
	}
	switch {
	case timer:
		return "timer"
	case kptr:
		return "kptr"
	}
	return ""
}
