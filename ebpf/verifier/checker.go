package verifier

import (
	"errors"
	"fmt"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// Checker is the [ebpf.Verifier] of this package, for [ebpf.WithVerifier]:
// it runs [Verify] on the programs that [ebpf.New] creates.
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
// type, the feature set, the maps and the externs come from in. An error that wraps
// [ErrNotImplemented] also wraps [ebpf.ErrNotVerified], so that ebpf.New
// creates the VM and leaves the reason in [ebpf.VM.Unverified]. The output
// carries [Result.CtxSize].
func (c *Checker) Verify(insns []ebpf.Instruction, in ebpf.VerifyInput) (ebpf.VerifyOutput, error) {
	p := &Program{Instructions: insns, Type: in.ProgramType, GPL: c.GPL, Maps: make([]MapSpec, len(in.Maps)),
		Externs: in.Externs}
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
	return ebpf.VerifyOutput{CtxSize: res.CtxSize}, nil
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
			MaxEntries: inner.MaxEntries, Flags: inner.Flags}
	}
	if j, ok := m.(interface{ Slots() []uint32 }); ok && m.Type() == maps.TypeInsnArray {
		// The VM copies the table when it is created, so an update of the
		// map after that does not reach the program.
		s.JumpTable, s.Frozen = j.Slots(), true
	}
	return s
}
