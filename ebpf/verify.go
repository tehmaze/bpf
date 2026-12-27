package ebpf

// MaxInstructions is the longest program accepted by [Validate], in 8-byte
// slots (an LD_IMM64 counts as two). It is the kernel's
// BPF_COMPLEXITY_LIMIT_INSNS.
const MaxInstructions = 1_000_000

// Validate checks that a program is structurally sound. It is run by [New], and
// is available separately to validate a program without building a VM. The
// options that matter are [WithMaps], [WithHelpers], [WithKernel] and
// [WithFeatures] with [WithProgramType] and [WithStrictFeatures]; the others
// are ignored.
//
// The checks, modelled on the structural part of Linux kernel/bpf/verifier.c
// (check_cfg, check_ld_imm, check_helper_call, resolve_pseudo_ldimm64):
//
//   - the program is not empty and has at most [MaxInstructions] slots;
//   - every opcode is known and its reserved fields are zero, except the
//     offset of an exit, which the kernel ignores;
//   - registers are at most r10 and nothing writes r10;
//   - jump and bpf-to-bpf call targets lie inside the program and not on the
//     second slot of an LD_IMM64;
//   - the last instruction is EXIT or an unconditional jump;
//   - helper IDs are registered in the helper set;
//   - with [WithExterns], kfunc calls and ksym loads name an extern of the
//     right kind, a strong kfunc is in the [KfuncSet] ([ErrUnknownKfunc]) and
//     a strong ksym is defined ([ErrUnresolvedKsym]);
//   - LD_IMM64 pseudo map loads name a configured map, and a map-value load
//     names an array map and an offset below its value size, or a jump table
//     and the offset of one of its entries;
//   - a function address (LD_IMM64 with source [PseudoFunc]) points at the
//     start of a subprogram: after an exit or unconditional jump, not at the
//     first instruction;
//   - gotox jumps through a register that holds a jump table entry, and every
//     entry is an instruction of the program;
//   - with [WithKernel] or [WithFeatures], nothing is used that the target
//     kernel lacks (see [ErrUnsupportedByKernel]); [New] also checks the
//     types of the maps.
//
// Validate does no type, range or reachability tracking: memory safety is
// enforced by bounds checks at run time, and the instruction limit bounds
// loops. Unlike the kernel it accepts loops and back edges, and it does not
// restrict tail calls: the kernel's rule against combining tail calls and
// bpf-to-bpf calls (lifted for x86-64 in Linux 5.10) is not applied, because
// the interpreter handles the combination by discarding the caller's frames.
// The helper argument types are checked at run time instead.
//
// Failures are [*bpf.InstructionError] values carrying the raw slot index of
// the offending instruction and wrapping [bpf.ErrInvalidInstruction],
// [bpf.ErrInvalidProgram], [bpf.ErrUnknownHelper] or [ErrUnsupportedByKernel].
//
// One extension to the kernel's instruction set is accepted: CALL with the
// source bit set (CALLX, as in ubpf) calls the helper whose ID is in the dst
// register; an unregistered ID fails the run with [bpf.ErrUnknownHelper].
func Validate(insns []Instruction, opts ...Option) error {
	cfg := newConfig(opts)
	_, _, err := compile(insns, &cfg)
	return err
}
