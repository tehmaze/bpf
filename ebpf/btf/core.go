package btf

import "errors"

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

// ErrCOREUnresolved is wrapped by the errors of relocations that no target
// type satisfies. The instruction is then poisoned, as a loader does, and
// the program fails only if it reaches it.
var ErrCOREUnresolved = errors.New("btf: CO-RE relocation has no match in the target")

// COREFixup is the outcome of one CO-RE relocation: the value the compiler
// assumed (from the local BTF) and the value for the target.
type COREFixup struct {
	// Kind is the relocation's kind.
	Kind COREKind

	// Local is the value under the object's own BTF, which the instruction
	// carries as compiled.
	Local uint64

	// Target is the value under the target BTF, to be written into the
	// instruction.
	Target uint64

	// TargetID is the matching target type, or 0 when nothing matched.
	TargetID uint32

	// Poison is set when no target type satisfies the relocation; Target is
	// then meaningless and the instruction must be replaced by a call that
	// fails at run time, as libbpf does for an unresolved relocation.
	Poison bool

	// Signed, for a field relocation, tells a loader whether a narrowed
	// load must be sign-extended; it is only meaningful when the target
	// field's size differs from the local one.
	Signed bool
}

// CORERelocate computes the fixup for relo, whose TypeID and Access refer to
// local, against target. It does not modify any instruction; the object
// loader applies the fixup.
func CORERelocate(relo CORERelo, local, target *Spec) (COREFixup, error) {
	panic("btf: CORERelocate not implemented")
}
