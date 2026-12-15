// Package ebpf implements Linux extended BPF (eBPF) in pure Go.
//
// It decodes and encodes instructions, disassembles them, verifies programs,
// assembles them from labels, and runs them in user space. The binary
// encoding is that of RFC 9669 plus the Linux extensions in
// include/uapi/linux/bpf.h; the textual form matches the LLVM BPF assembler
// syntax as printed by llvm-objdump.
//
// It does not load ELF objects, talk to the kernel, or compile anything.
// Callers supply decoded [Instruction] values, for example from [Decode], and
// run them with [New] and [VM.Run].
//
// # Codec
//
// [Decode] and [Encode] convert between raw bytecode and [Instruction]
// values in either byte order. Decoding is deliberately permissive: unknown
// opcodes and reserved field values are preserved, so Decode followed by
// Encode reproduces the input exactly. [Instruction.String] renders the LLVM
// syntax. Jump and call offsets are kept in raw 8-byte slot units, where an
// LD_IMM64 counts as two slots.
//
// # Building programs
//
// Every instruction form has a named opcode constant ([OpAdd64Imm],
// [OpJeq32Reg], [OpLdxW], ...) and a builder that returns an [Instruction]
// with exactly the fields the form uses, such as [Add64Imm], [JeqReg] and
// [LdxW]. Both are generated from one table and checked against the
// encodings of llvm-mc.
//
// # Assembling programs with labels
//
// Jump offsets counted by hand break whenever an instruction is added. An
// [Assembler] takes instructions from the builders plus symbolic labels, and
// computes the offsets:
//
//	var a ebpf.Assembler
//	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0))
//	a.Label("loop")
//	a.Jump(ebpf.JgeImm(ebpf.R0, 10, 0), "done") // offset is filled in
//	a.Emit(ebpf.Add64Imm(ebpf.R0, 1))
//	a.Jump(ebpf.JA(0), "loop")
//	a.Label("done")
//	a.Emit(ebpf.Exit())
//	prog, err := a.Assemble()
//
// [Assembler.Label] binds a name to the next instruction, [Assembler.Jump]
// takes any conditional jump, JA or gotol, and [Assembler.Call] emits a
// bpf-to-bpf call. Offsets are computed in raw slots (an LD_IMM64 counts as
// two) and can never land inside one. Assemble reports every problem at once
// as [AsmError] values wrapping [ErrUndefinedLabel], [ErrDuplicateLabel],
// [ErrJumpRange], [ErrUnusedLabel] (with [WithStrictLabels]) or
// [ErrNotJump].
//
// A conditional jump reaches 32767 slots forward and 32768 back. With
// [WithLongJumps], Assemble rewrites a jump that does not fit: JA becomes
// gotol, and "if c goto T" becomes "if !c goto +1; gotol T". JSET has no
// inverse, so it becomes "if a&b goto +1; ja +1; gotol T". Promotion lengthens
// the program, so the process repeats until no jump changes; a jump is only
// ever promoted, so it ends after at most one round per jump. gotol needs
// cpu v4 (Linux 6.6); LLVM's assembler does not relax and aborts on an
// out-of-range branch. The output is checked against llvm-mc for the programs
// in testdata/asm.
//
// # Running
//
// [New] runs [Verify] and compiles the program into a [VM]. Two calling
// conventions exist:
//
//   - [VM.Run] follows uBPF: r1 points to mem, r2 holds its length, and the
//     result is r0 at the outermost EXIT. mem is read-write, and is also
//     the packet read by the legacy LD_ABS and LD_IND instructions.
//   - [VM.RunContext] passes a read-write ctx in r1 and a separate read-only
//     packet for LD_ABS and LD_IND.
//
// The interpreter models a little-endian guest regardless of the host.
// A run executes at most [DefaultInstructionLimit] instructions unless
// [WithInstructionLimit] says otherwise, and then fails with
// [bpf.ErrInstructionLimit]. Errors are [bpf.InstructionError] values with
// the raw slot index of the failing instruction and wrap sentinels of
// package bpf such as [bpf.ErrOutOfBounds], tested with [errors.Is].
//
// # Memory model
//
// A pointer is a 64-bit value, region<<32 | offset. Region 1 is the context,
// region 2 the packet, each call frame has its own 512-byte stack region, and
// each map value that a run looks up becomes a region of its own. Region 0
// is never valid, so a NULL pointer faults. Every load, store and atomic
// checks region, bounds and writability, and a violation fails the run with
// [bpf.ErrOutOfBounds]. Pointer arithmetic is plain 64-bit arithmetic: an
// offset that leaves its region is caught when it is dereferenced.
//
// # Arithmetic
//
// Arithmetic follows the kernel. Unsigned division by zero yields 0 and
// modulo by zero leaves the destination unchanged. Signed division of the
// minimum value by -1 wraps instead of trapping. Shift counts are masked to
// the operand width (6 bits for 64-bit, 5 bits for 32-bit operations).
//
// # Helpers, maps and tail calls
//
// Programs call helpers by number. [DefaultHelpers] provides the ones that
// make sense in user space: map lookup, update and delete, ktime, trace
// printk, prandom, processor id, pid/tgid and tail calls. Custom helpers are
// registered on a [HelperSet] and passed with [WithHelpers]; a [HelperFunc]
// reads guest memory through the [Call] it receives, which bounds-checks
// every access.
//
// Maps come from package [github.com/tehmaze/bpf/ebpf/maps] and are given to
// a program with [WithMaps]. LD_IMM64 with source [PseudoMapFD] loads a handle
// to the map whose index in that list is the immediate. A lookup maps the
// value into the guest, so stores and atomics through the returned pointer
// update the map in place; at most 256 distinct values can be mapped in one
// run ([ErrRegionLimit]). bpf_tail_call follows the kernel: it replaces the
// running program with a [VM] held in a program array
// ([github.com/tehmaze/bpf/ebpf/maps.ProgArray]), up to [MaxTailCalls] times
// per run, sharing the instruction budget and the first stack frame.
//
// # What Verify does and does not do
//
// [Verify] is structural, modelled on check_cfg, check_ld_imm and
// check_helper_call in kernel/bpf/verifier.c. It rejects empty or over-long
// programs, unknown opcodes, nonzero reserved fields, writes to r10, jumps
// and calls outside the program or into the second slot of an LD_IMM64, a
// missing final EXIT or jump, unregistered helper IDs, and pseudo map loads
// that name no configured map. It does no type, range or reachability
// tracking, and it accepts loops. The run-time checks described above and the
// instruction limit provide safety: a program that Verify accepts can still
// fail at run time, but it cannot read or write outside the regions it was
// given. A program that the kernel verifier would reject may run here.
//
// # Kernel versions
//
// [WithKernel] makes [Verify] and [New] reject instructions and helpers that
// a given kernel release does not have, so a program can be checked against
// the oldest kernel it must run on: the jump, atomic and sign-extension
// additions, bpf-to-bpf and kfunc calls, map-value loads and every helper ID
// are dated from the Linux sources (testdata/kernel). Errors wrap
// [ErrUnsupportedByKernel]. The oldest kernel covered is 4.19, and the zero
// [bpf.KernelVersion] means the latest kernel, with no restriction.
//
// WithKernel tells you whether the program uses anything missing from a given
// release. It cannot tell you whether the program loads there, because the
// kernel verifier also changed between releases (limits, pointer tracking,
// which helpers a program type may call) and none of that is modelled.
// [HelperName] and [HelperSince] expose the helper table.
//
// Classic BPF needs no such option: every ancillary load that package
// [github.com/tehmaze/bpf/cbpf] supports (SKF_AD_PROTOCOL to
// SKF_AD_VLAN_TPID) already exists in Linux 4.19.
//
// # Concurrency
//
// A [VM] is immutable after [New] and safe for concurrent use; per-run state
// is pooled. A [HelperSet] is read when a VM is created, so later
// registrations do not affect existing VMs, and it must not be modified
// concurrently. Maps are safe for concurrent use, but programs that write
// through a looked-up pointer are not synchronised with each other except
// through the atomic instructions.
package ebpf
