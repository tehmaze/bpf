package btf

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// COREKind is the kind of a CO-RE relocation, as recorded in .BTF.ext.
type COREKind uint32

// The CO-RE relocation kinds, with the values of the BPF ELF ABI.
const (
	COREFieldByteOffset COREKind = iota
	COREFieldByteSize
	COREFieldExists
	COREFieldSigned
	COREFieldLShiftU64
	COREFieldRShiftU64
	CORETypeIDLocal
	CORETypeIDTarget
	CORETypeExists
	CORETypeSize
	COREEnumvalExists
	COREEnumvalValue
	CORETypeMatches
)

var coreKindNames = [...]string{
	"byte_off", "byte_sz", "field_exists", "signed", "lshift_u64",
	"rshift_u64", "local_type_id", "target_type_id", "type_exists",
	"type_size", "enumval_exists", "enumval_value", "type_matches",
}

// String returns the kind's name as libbpf's debug output spells it, such
// as "byte_off".
func (k COREKind) String() string {
	if int(k) < len(coreKindNames) {
		return coreKindNames[k]
	}
	return "unknown"
}

// IsField reports whether k relocates a struct or union member.
func (k COREKind) IsField() bool { return k <= COREFieldRShiftU64 }

// isEnumval reports whether k relocates an enumerator.
func (k COREKind) isEnumval() bool { return k == COREEnumvalExists || k == COREEnumvalValue }

// existence reports whether k yields 0 instead of a poisoned instruction when
// nothing in the target matches.
func (k COREKind) existence() bool {
	switch k {
	case COREFieldExists, CORETypeExists, COREEnumvalExists, CORETypeMatches:
		return true
	}
	return false
}

// Errors of [CORERelocate]; test with [errors.Is].
var (
	// ErrCOREUnresolved is wrapped by the error that [COREFixup.Err]
	// returns for a relocation that no target type satisfies. The
	// instruction is then poisoned, as a loader does, and the program fails
	// only if it reaches it.
	ErrCOREUnresolved = errors.New("btf: CO-RE relocation has no match in the target")

	// ErrCOREAmbiguous is returned when several target types satisfy a
	// relocation with different results, so that no one answer is right.
	ErrCOREAmbiguous = errors.New("btf: CO-RE relocation is ambiguous in the target")

	// ErrCOREInvalid is returned for a relocation that is malformed against
	// the local BTF: an access string that does not walk the local type, an
	// unknown kind, or a value that its kind cannot express.
	ErrCOREInvalid = errors.New("btf: invalid CO-RE relocation")
)

// COREFixup is the outcome of one CO-RE relocation: the value the compiler
// assumed (from the local BTF) and the value for the target.
type COREFixup struct {
	// Kind is the relocation's kind.
	Kind COREKind

	// Local is the value under the object's own BTF, which the instruction
	// carries as compiled (except for a bitfield, see Bitfield).
	Local uint64

	// Target is the value under the target BTF, to be written into the
	// instruction. For an existence kind that found nothing it is 0.
	Target uint64

	// TargetID is the matching target type, or 0 when nothing matched or
	// the kind needs no match ([CORETypeIDLocal]).
	TargetID uint32

	// Poison is set when no target type satisfies a relocation that has no
	// meaningful value without one; Target is then 0 and the instruction
	// must be replaced by a call that fails at run time, as libbpf does for
	// an unresolved relocation. Reason says what did not match.
	Poison bool

	// Reason explains a poison, in terms of the local type and access, for
	// error messages.
	Reason string

	// LocalSize and TargetSize are the sizes in bytes of the accessed field
	// under the local and the target BTF, set for field relocations. A
	// loader that rewrites the offset of a load or store must also rewrite
	// its width when they differ, and may do so only if ResizeSafe.
	LocalSize, TargetSize uint32

	// ResizeSafe tells that a load or store of the field can change its
	// width from LocalSize to TargetSize and still read the same value: both
	// types are pointers (BPF pointers are 64 bits, a 32-bit kernel pointer
	// zero-extends) or both are unsigned integers. It is only meaningful for
	// a field relocation whose sizes differ.
	ResizeSafe bool

	// Bitfield is set when the field is a bitfield. Its offset, size and
	// shifts are the compiler's choice and differ from the ones computed
	// here, so a loader must not require Local to equal the instruction's
	// current value.
	Bitfield bool
}

// Err returns nil for a fixup that can be applied, and an error wrapping
// [ErrCOREUnresolved] with the Reason for a poisoned one.
func (f COREFixup) Err() error {
	if !f.Poison {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrCOREUnresolved, f.Reason)
}

// CORERelocate computes the fixup for relo, whose TypeID and Access refer to
// local, against target. It does not modify any instruction; the object
// loader applies the fixup.
//
// The semantics are those that the BPF ELF documentation and clang's
// __builtin_preserve_* documentation describe. Candidate target types are the
// ones with the same essential name as the local type, which is the name
// without a "___flavour" suffix, and a compatible kind (equal, or ENUM and
// ENUM64 for each other). A field is looked up by walking the access string
// and matching members by name, also inside anonymous structs and unions of
// the target, and checking that each local member type is compatible with the
// target's: same kind after stripping typedefs and qualifiers, pointers by
// pointee, arrays by element, function prototypes by parameters.
//
// When several candidates match they must agree on the value, otherwise the
// error wraps [ErrCOREAmbiguous]. When none matches, the existence kinds
// ([COREFieldExists], [CORETypeExists], [COREEnumvalExists],
// [CORETypeMatches]) yield 0 and every other kind yields a poisoned fixup
// without error. [CORETypeIDLocal] needs no target, which may be nil.
//
// Types without a name are matched against the other types without a name
// of the same kind class, which is only practical for anonymous enums,
// structs and unions; other anonymous types have no candidates.
func CORERelocate(relo CORERelo, local, target *Spec) (COREFixup, error) {
	if local == nil {
		return COREFixup{}, fmt.Errorf("%w: no local BTF", ErrCOREInvalid)
	}
	if int(relo.Kind) >= len(coreKindNames) {
		return COREFixup{}, fmt.Errorf("%w: unknown kind %d", ErrCOREInvalid, uint32(relo.Kind))
	}
	idxs, err := parseAccess(relo.Access)
	if err != nil {
		return COREFixup{}, fmt.Errorf("%w: %w", ErrCOREInvalid, err)
	}
	if local.Type(relo.TypeID) == nil || relo.TypeID == 0 {
		return COREFixup{}, fmt.Errorf("%w: local type %d does not exist", ErrCOREInvalid, relo.TypeID)
	}
	var fx COREFixup
	switch {
	case relo.Kind.IsField():
		fx, err = relocateField(relo, idxs, local, target)
	case relo.Kind.isEnumval():
		fx, err = relocateEnumval(relo, idxs, local, target)
	default:
		fx, err = relocateType(relo, idxs, local, target)
	}
	if err != nil {
		return COREFixup{}, fmt.Errorf("%s %s of type %d: %w", relo.Kind, relo.Access, relo.TypeID, err)
	}
	fx.Kind = relo.Kind
	return fx, nil
}

// parseAccess splits an access string such as "0:1:2".
func parseAccess(s string) ([]uint32, error) {
	if s == "" {
		return nil, errors.New("empty access string")
	}
	parts := strings.Split(s, ":")
	out := make([]uint32, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("access string %q: %w", s, err)
		}
		out[i] = uint32(n)
	}
	return out, nil
}

// essentialName strips a "___flavour" suffix: everything from the last "___"
// that is followed by at least one character.
func essentialName(name string) string {
	for i := len(name) - 4; i > 0; i-- {
		if name[i:i+3] == "___" {
			return name[:i]
		}
	}
	return name
}

// kindCompat reports whether types of kinds a and b can be candidates for each
// other.
func kindCompat(a, b Kind) bool {
	return a == b || (isEnum(a) && isEnum(b))
}

func isEnum(k Kind) bool { return k == KindEnum || k == KindEnum64 }

// candidates returns the types whose essential name is that of name and whose
// kind is compatible with kind. Anonymous types are only indexed for
// struct, union and enum kinds.
func (b *Spec) candidates(name string, kind Kind) []*Type {
	b.essentialOnce.Do(func() {
		b.essential = make(map[string][]uint32, len(b.Types)/2)
		for i := 1; i < len(b.Types); i++ {
			t := &b.Types[i]
			if t.Name == "" {
				switch t.Kind {
				case KindStruct, KindUnion, KindEnum, KindEnum64:
				default:
					continue
				}
			}
			e := essentialName(t.Name)
			b.essential[e] = append(b.essential[e], uint32(i))
		}
	})
	var out []*Type
	for _, id := range b.essential[essentialName(name)] {
		if t := &b.Types[id]; kindCompat(kind, t.Kind) {
			out = append(out, t)
		}
	}
	return out
}

// result is the outcome of matching one candidate.
type result struct {
	value  uint64
	id     uint32
	size   uint32
	resize bool

	// dup reports whether the type with the given ID is a duplicate of the
	// candidate, for relocations whose value is a type ID.
	dup func(id uint32) bool
}

// agree accumulates the results of the candidates of one relocation.
type agree struct {
	n   int
	res result
	err error
}

// add records the result of one matching candidate. Candidates that disagree
// make the relocation ambiguous, except duplicates of one type: a kernel's
// BTF can hold the same struct twice when the tool that wrote it did not
// deduplicate it, and a relocation that asks for the type's ID then takes the
// lowest.
func (a *agree) add(r result, what string) {
	a.n++
	if a.n == 1 {
		a.res = r
		return
	}
	if a.res.value != r.value || a.res.size != r.size {
		if r.dup != nil && r.dup(a.res.id) {
			return
		}
		if a.err == nil {
			a.err = fmt.Errorf("%w: %s resolves to %d (type %d) and to %d (type %d)", ErrCOREAmbiguous, what, a.res.value, a.res.id, r.value, r.id)
		}
	}
}

func (a *agree) fixup(local uint64, localSize uint32, localBitf bool, k COREKind, reason string) (COREFixup, error) {
	if a.err != nil {
		return COREFixup{}, a.err
	}
	fx := COREFixup{Local: local, LocalSize: localSize, Bitfield: localBitf}
	if a.n == 0 {
		if !k.existence() {
			fx.Poison = true
			fx.Reason = reason
		}
		return fx, nil
	}
	fx.Target, fx.TargetID, fx.TargetSize, fx.ResizeSafe = a.res.value, a.res.id, a.res.size, a.res.resize
	return fx, nil
}
