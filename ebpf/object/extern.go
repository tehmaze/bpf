package object

import "github.com/tehmaze/bpf/ebpf"

// Extern is a named reference from the object to the kernel: a kfunc or a
// ksym. The object reader does not resolve it; [Collection.NewVM] hands
// the list to the VM, which binds it by name.
type Extern struct {
	// Extern is the part the VM binds: the symbol name (such as
	// "bpf_rcu_read_lock" or "bpf_prog_active"), whether it is a kfunc
	// ([ebpf.ExternKfunc], a __ksym function declaration, called with a CALL
	// of source [ebpf.CallKfunc]) or a ksym ([ebpf.ExternKsym], a __ksym
	// variable declaration, loaded with an LD_IMM64 of source
	// [ebpf.PseudoBTFID]), and whether the declaration is weak (__weak). An
	// unresolved weak kfunc or ksym is 0; an unresolved strong one makes
	// [ebpf.New] fail. Typed is set when Type is not 0.
	ebpf.Extern

	// Type is the BTF type in [Collection.BTF] that the object declares for
	// the symbol: the FUNC of a kfunc, or the type of a typed ksym's VAR.
	// It is 0 for an untyped ksym or an object without BTF.
	Type uint32

	// Sites are the instructions that refer to the symbol. In
	// [Program.Instructions] each site carries the index of the Extern in
	// [Collection.Externs] in Imm (for an LD_IMM64, in the first slot, with
	// the second slot 0), so that a VM can bind it by name: a kfunc call keeps
	// source [ebpf.CallKfunc] and a ksym load, typed or untyped, has source
	// [ebpf.PseudoBTFID].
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
