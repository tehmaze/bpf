package ebpf

import (
	"errors"
	"fmt"
	"sync"

	"github.com/tehmaze/bpf"
)

// ExternKind says what an [Extern] names.
type ExternKind uint8

// Extern kinds.
const (
	// ExternKfunc is a kernel function called with CALL, source [CallKfunc].
	ExternKfunc ExternKind = iota + 1

	// ExternKsym is a kernel symbol whose address is loaded with LD_IMM64,
	// source [PseudoBTFID].
	ExternKsym
)

// String returns "kfunc" or "ksym".
func (k ExternKind) String() string {
	switch k {
	case ExternKfunc:
		return "kfunc"
	case ExternKsym:
		return "ksym"
	}
	return fmt.Sprintf("ExternKind(%d)", uint8(k))
}

// Extern is a reference from a program to something the kernel provides:
// a kernel function or a kernel symbol, which the loader binds by name. The
// instruction that uses it carries the index of the Extern in the list given
// to [WithExterns] as its immediate.
type Extern struct {
	// Name is the symbol name, such as "bpf_strnstr" or "pcpu_hot".
	Name string

	// Kind says whether Name is a kfunc or a ksym.
	Kind ExternKind

	// Weak marks a reference that may stay unresolved (__weak in the C
	// source). The program is expected to test for it before use.
	Weak bool

	// Typed is set for a ksym that has a BTF type: the kernel then treats
	// the loaded value as a pointer to a kernel object. It is false for an
	// untyped ksym, whose value is a plain address. The interpreter does
	// not use it; the verifier does.
	Typed bool
}

// ErrUnknownKfunc reports a kfunc that is not in the [KfuncSet] of the VM.
// For a strong reference [New] and [Validate] fail with it; for a weak one a
// run that reaches the call fails with it. It wraps [bpf.ErrUnknownHelper].
var ErrUnknownKfunc = fmt.Errorf("unknown kfunc: %w", bpf.ErrUnknownHelper)

// ErrUnresolvedKsym reports a strong ksym reference that [WithKsyms] does
// not define. A weak reference that stays unresolved loads 0 instead. A run
// also fails with it when bpf_kallsyms_lookup_name has no table to search.
var ErrUnresolvedKsym = errors.New("unresolved ksym")

// WithExterns gives the externs that the immediates of kfunc calls (CALL with
// source [CallKfunc]) and ksym loads (LD_IMM64 with source [PseudoBTFID])
// index. Without this option such instructions are rejected. See
// [WithKfuncs] and [WithKsyms] for what they resolve to.
func WithExterns(ex []Extern) Option {
	return func(c *config) { c.externs = append([]Extern(nil), ex...) }
}

// WithKsyms sets the value that an LD_IMM64 of a ksym loads, by symbol name:
// an address in the modelled kernel memory ([ctx.Env.Kernel]), or for a
// per-CPU variable the offset that bpf_per_cpu_ptr adds to a CPU's area
// base. bpf_kallsyms_lookup_name searches the same table. The table is read
// when the VM is created.
func WithKsyms(table map[string]uint64) Option {
	return func(c *config) {
		c.ksyms = make(map[string]uint64, len(table))
		for k, v := range table {
			c.ksyms[k] = v
		}
	}
}

// WithKfuncs sets the kfuncs that calls through [WithExterns] resolve to.
// The default is [DefaultKfuncs]. The set is read when the VM is created.
func WithKfuncs(s *KfuncSet) Option {
	return func(c *config) { c.kfuncs = s }
}

// KfuncSet is a table of kfunc implementations by name. A kfunc is called
// like a helper: arguments in r1 to r5, the result in r0. The zero value is
// not usable; create one with [NewKfuncSet] or [DefaultKfuncs]. A set is read
// when a VM is created and must not be modified concurrently.
type KfuncSet struct {
	fns map[string]HelperFunc
}

// NewKfuncSet returns an empty kfunc set.
func NewKfuncSet() *KfuncSet {
	return &KfuncSet{fns: make(map[string]HelperFunc)}
}

// Register installs fn as the kfunc called name, replacing any previous one;
// a nil fn removes it.
func (s *KfuncSet) Register(name string, fn HelperFunc) {
	if fn == nil {
		delete(s.fns, name)
		return
	}
	s.fns[name] = fn
}

// Has reports whether a kfunc called name is registered.
func (s *KfuncSet) Has(name string) bool {
	_, ok := s.fns[name]
	return ok
}

// Lookup returns the kfunc called name, so that a caller can wrap it and
// register the wrapper. It reports false when name is not registered.
func (s *KfuncSet) Lookup(name string) (HelperFunc, bool) {
	fn, ok := s.fns[name]
	return fn, ok
}

var defaultKfuncSet = sync.OnceValue(func() *KfuncSet { return DefaultKfuncs() })

// extern returns the extern that the immediate of the instruction at pc
// indexes, checking its kind.
func (c *config) extern(pc int, imm int32, kind ExternKind) (*Extern, error) {
	if len(c.externs) == 0 {
		return nil, insnError(pc, bpf.ErrInvalidInstruction, "%s reference without externs (see WithExterns)", kind)
	}
	if imm < 0 || int(imm) >= len(c.externs) {
		return nil, insnError(pc, bpf.ErrInvalidProgram, "extern index %d out of range (%d externs)", imm, len(c.externs))
	}
	ex := &c.externs[imm]
	if ex.Kind != kind {
		return nil, insnError(pc, bpf.ErrInvalidProgram, "extern %q is a %v, used as a %v", ex.Name, ex.Kind, kind)
	}
	return ex, nil
}

// kfunc resolves the kfunc call at pc: the function, or for a weak kfunc
// that the set lacks one that fails the run.
func (c *config) kfunc(pc int, imm int32) (HelperFunc, error) {
	ex, err := c.extern(pc, imm, ExternKfunc)
	if err != nil {
		return nil, err
	}
	if fn, ok := c.kfuncs.fns[ex.Name]; ok {
		return fn, nil
	}
	if !ex.Weak {
		return nil, insnError(pc, ErrUnknownKfunc, "%s", ex.Name)
	}
	name := ex.Name
	return func(*Call) (uint64, error) {
		return 0, fmt.Errorf("%w: weak kfunc %s is not available", ErrUnknownKfunc, name)
	}, nil
}

// ksym resolves the ksym load at pc to its value.
func (c *config) ksym(pc int, imm int32) (uint64, error) {
	ex, err := c.extern(pc, imm, ExternKsym)
	if err != nil {
		return 0, err
	}
	if v, ok := c.ksyms[ex.Name]; ok {
		return v, nil
	}
	if !ex.Weak {
		return 0, insnError(pc, ErrUnresolvedKsym, "%s", ex.Name)
	}
	return 0, nil
}
