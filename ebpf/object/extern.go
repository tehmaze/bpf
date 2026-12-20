package object

// ExternKind tells what an [Extern] names.
type ExternKind uint8

// The kinds of extern.
const (
	// ExternKfunc is a kernel function called from a program (a __ksym
	// function declaration). A call to it is a CALL instruction with source
	// [ebpf.CallKfunc].
	ExternKfunc ExternKind = iota + 1

	// ExternKsym is a kernel variable (a __ksym variable declaration). A
	// reference to it is an LD_IMM64 instruction with source
	// [ebpf.PseudoBTFID] when the variable has a BTF type, and with source 0
	// for an untyped ksym, whose address is the value.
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
	return "unknown"
}

// Extern is a named reference from the object to the kernel: a kfunc or a
// ksym. The object reader does not resolve it; the VM binds it by name.
type Extern struct {
	// Name is the symbol name, such as "bpf_rcu_read_lock" or
	// "bpf_prog_active".
	Name string

	// Kind is [ExternKfunc] or [ExternKsym].
	Kind ExternKind

	// Type is the BTF type in [Collection.BTF] that the object declares for
	// the symbol: the FUNC of a kfunc, or the type of a typed ksym's VAR.
	// It is 0 for an untyped ksym or an object without BTF.
	Type uint32

	// Weak is set for a weak declaration (__weak). An unresolved weak
	// kfunc or ksym is 0; an unresolved strong one is an error when the
	// program is bound.
	Weak bool

	// Sites are the instructions that refer to the symbol. In
	// [Program.Instructions] each site carries the index of the Extern in
	// [Collection.Externs] in Imm (for an LD_IMM64, in the first slot, with
	// the second slot 0), so that a VM can bind it by name: a kfunc call keeps
	// source [ebpf.CallKfunc], a typed ksym load source [ebpf.PseudoBTFID],
	// and an untyped ksym load source 0, where only Sites tell it from a
	// constant.
	Sites []ExternSite
}

// ExternSite is one instruction that refers to an [Extern].
type ExternSite struct {
	// Program is the name of the program in [Collection.Programs].
	Program string

	// Insn is the instruction slot in that program's Instructions, counted
	// as in [Program.FuncInfo]: an LD_IMM64 takes two slots, and Insn is its
	// first.
	Insn int
}
