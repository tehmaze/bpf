// Package ebpf implements Linux extended BPF (eBPF) in pure Go.
//
// It decodes and encodes instructions, disassembles them, validates programs,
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
// [New] runs [Validate] and compiles the program into a [VM]. Two calling
// conventions exist:
//
//   - [VM.Run] follows uBPF: r1 points to mem, r2 holds its length, and the
//     result is r0 at the outermost EXIT. mem is read-write, and is also
//     the packet read by the legacy LD_ABS and LD_IND instructions.
//   - [VM.RunRaw] passes a read-write ctx in r1 and a separate read-only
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
// region 2 the packet, each call frame has a stack region of its own, and
// each map value that a run looks up becomes a region of its own. A frame has
// 512 bytes of stack, or 2048 where Linux 7.4 allows that much, see [VM].
// Region 0 is never valid, so a NULL pointer faults. Every load, store and
// atomic checks region, bounds and writability, and a violation fails the run
// with [bpf.ErrOutOfBounds]. Pointer arithmetic is plain 64-bit arithmetic: an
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
// run ([ErrRegionLimit]). A map with [github.com/tehmaze/bpf/ebpf/maps.FlagRdonlyProg],
// such as the one of .rodata, gives read-only values and fails the run at a
// helper that changes it; one with [github.com/tehmaze/bpf/ebpf/maps.FlagWronlyProg]
// gives values that cannot be loaded from. The kernel refuses such a program when it
// loads. bpf_tail_call follows the kernel: it replaces the
// running program with a [VM] held in a program array
// ([github.com/tehmaze/bpf/ebpf/maps.ProgArray]), up to [MaxTailCalls] times
// per run, sharing the instruction budget and the first stack frame.
//
// # Callbacks
//
// LD_IMM64 with source [PseudoFunc] loads the address of a subprogram, the
// argument that bpf_loop, bpf_for_each_map_elem, bpf_timer_set_callback and
// bpf_find_vma take. A helper calls it through [Call.Callback], which runs
// the subprogram like a bpf-to-bpf call in a frame of its own. The
// interpreter implements bpf_loop (helper 181) and bpf_for_each_map_elem
// (164) in [DefaultHelpers] after the kernel: flags must be 0, the callback
// returns 0 to continue and non-zero to stop, and nr_loops is at most 1<<23.
// bpf_find_vma (180) runs its callback once with the mapping of
// [ctx.Task.VMAs] that holds the address. The address is a value of the
// region that is never mapped, so a program cannot read or write through it.
//
// # Timers
//
// The bpf_timer helpers (169 to 172, Linux 5.15) arm a callback that runs
// later. Nothing runs by itself here: [WithTimers] gives a VM a [Timers]
// table, and the host moves time forward with [Timers.Advance], which runs
// the callbacks of the timers that are due, earliest first, each as a run of
// its own. A VM without the table refuses a program that calls the helpers
// ([ErrNoTimers]). The map values that hold a timer are created with a
// struct bpf_timer at a known offset, see [github.com/tehmaze/bpf/ebpf/maps.Spec].
//
// # Syscall programs
//
// The context of a syscall program is a buffer that the caller supplies, so
// run one with [VM.RunRaw]. With [WithVerifier] a buffer shorter than the
// furthest context access on any path is refused before the run with
// [bpf.ErrShortBuffer], as BPF_PROG_TEST_RUN refuses it with EINVAL.
// Only the program that the run starts with is checked. When it tail-calls a
// program that reads further, a load past the buffer fails the run with
// [bpf.ErrOutOfBounds]; Linux 7.0 to 7.3 read past the buffer there.
// bpf_kallsyms_lookup_name (179) searches the table of [WithKsyms].
//
// Three helpers of these programs are left out, and a program that calls one
// is refused with [bpf.ErrUnknownHelper]. bpf_sys_bpf (166) and bpf_sys_close
// (168) work on file descriptors and load programs, BTF and links, and
// bpf_btf_find_by_name_kind (167) searches the BTF of the running kernel and
// its modules. The interpreter has none of these, so any answer would be made
// up. A host that has one can register the helper on a [HelperSet].
//
// # Bounded loops and jump tables
//
// may_goto (BPF_JCOND) jumps to its target when the hidden counter of the
// frame is exhausted and otherwise decrements it. As in the kernel, which
// keeps the counter in an extra stack slot that the subprogram's prologue
// sets, every frame starts with BPF_MAX_LOOPS (8M) passes, a called function
// and a tail-called program included. The kernel's timed variant, which the
// JITs use and which refills the counter until a quarter second has passed,
// is not modelled.
//
// gotox jumps to the instruction a register names, which must come from a
// jump table: a map of type [github.com/tehmaze/bpf/ebpf/maps.TypeInsnArray]
// ([github.com/tehmaze/bpf/ebpf/maps.InsnArray]) given with
// [WithMaps]. A map value load of such a map gives a read-only pointer to its
// entries, 8 bytes each, and a 64-bit load of an entry gives the value that
// gotox takes. [Validate] checks that the register holds an entry, with a small
// flow analysis that follows the load, additions to the pointer and register
// copies and nothing else (a spilled entry is rejected where the kernel's
// verifier would accept it), and that every entry is an instruction of the
// program.
//
// # Other instructions
//
// Load-acquire and store-release (BPF_ATOMIC with BPF_LOAD_ACQ and
// BPF_STORE_REL, of 8 to 64 bits) are plain loads and stores of that width,
// the load zero-extended; a run is single-threaded, and map values are
// accessed under the lock of the other atomics. addr_space_cast is "wD = wS"
// in both directions, which is what the kernel does for an arena at address 0;
// there are no arena maps, so nothing can be dereferenced through the result.
//
// The legacy packet loads also read relative to a header. An offset from
// SKF_LL_OFF (-0x200000) up to SKF_NET_OFF (-0x100000) is relative to the
// start of the packet. An offset from SKF_NET_OFF up to -1 is relative to the
// network header, whose index [WithNetworkOffset] gives; without it the load
// fails like that of a packet with no network header and ends the program with
// 0. Package [github.com/tehmaze/bpf/cbpf] does the same with its Metadata.
//
// # What Validate does and does not do
//
// [Validate] is structural, modelled on check_cfg, check_ld_imm and
// check_helper_call in kernel/bpf/verifier.c. It rejects empty or over-long
// programs, unknown opcodes, nonzero reserved fields, writes to r10, jumps
// and calls outside the program or into the second slot of an LD_IMM64, a
// missing final EXIT or jump, unregistered helper IDs, pseudo map loads
// that name no configured map, function addresses that are not the start of
// a subprogram, and gotox through a register that holds no jump table entry.
// It does no type, range or reachability
// tracking, and it accepts loops. The run-time checks described above and the
// instruction limit provide safety: a program that Validate accepts can still
// fail at run time, but it cannot read or write outside the regions it was
// given. A program that the kernel verifier would reject may run here.
//
// [WithVerifier] adds that tracking to [New]: after the structural checks it
// runs a verifier such as the one in package
// [github.com/tehmaze/bpf/ebpf/verifier], and New fails when that verifier
// rejects the program. A program it cannot judge, such as one of a program
// type whose rules it lacks, still loads, and [VM.Unverified] returns the
// reason, an error wrapping [ErrNotVerified].
//
// # Kernel versions
//
// [WithKernel] makes [Validate] and [New] reject instructions and helpers that
// a given kernel release does not have, so a program can be checked against
// the oldest kernel it must run on: the jump, atomic and sign-extension
// additions, bpf-to-bpf and kfunc calls, function addresses, map-value loads,
// may_goto, address space casts, load-acquire and store-release, gotox and
// every helper ID are dated from the Linux sources (testdata/kernel), up to 7.4. Errors wrap
// [ErrUnsupportedByKernel]. The oldest kernel covered is 4.19, and the zero
// [bpf.KernelVersion] means the latest kernel, with no restriction.
//
// [WithFeatures] takes any [kernel.Set] instead of a release: a probe of a
// running kernel, or the profile of a distribution kernel that backports the
// BPF subsystem. [WithKernel](v) is WithFeatures of [kernel.Mainline](v).
// A set marks each feature present, absent or unknown. Absent is rejected,
// and unknown is allowed unless [WithStrictFeatures] is set. [WithProgramType]
// makes the helper check per program type, for the sets that have that data,
// and [New] also rejects the maps of [WithMaps] whose type the set lacks.
// For a mainline set the errors name the release that introduced the feature;
// for another set they say that the feature is absent from the set.
//
// These options tell you whether the program uses anything missing from a
// given kernel. They cannot tell you whether the program loads there, because
// the kernel verifier also changed between releases (limits, pointer
// tracking, and for a mainline set which helpers a program type may call) and
// none of that is modelled here. The verifier of [WithVerifier] models it. [HelperName] and [HelperSince] expose the helper
// table.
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
