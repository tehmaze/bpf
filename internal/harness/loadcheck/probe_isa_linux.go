//go:build linux

package loadcheck

import (
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/features"
)

// isaCheck is one instruction set feature, as a program that uses it and a
// control that is the same program without it. The control tells apart "the
// kernel lacks the feature" from "the program is wrong for this kernel": a
// rejection only counts when the control loads.
type isaCheck struct {
	name    string
	feature features.ISA

	// legacy marks the checks of the Phase 8c oracle, the ones that the
	// library's verifier predicts a release for.
	legacy bool

	prog    []ebpf.Instruction
	control []ebpf.Instruction
	maps    []MapSpec

	// btf and funcInfo are given to the program, not to the control: the
	// verifier wants the functions of a program that takes the address of
	// one in the BTF.
	btf      []byte
	funcInfo []FuncInfo

	// present is a regular expression that, matching the verifier log of a
	// rejection, proves that the kernel knows the feature but refuses this
	// use of it (for instance a kfunc call with a BTF id that does not
	// exist).
	present string

	// blocked matches rejections that say nothing about the feature.
	blocked string

	// mapGated marks a feature whose program needs a map type that arrived
	// with the feature, so that a kernel that cannot create the map lacks the
	// feature.
	mapGated bool
}

// probeRet0 is the smallest valid program: it returns 0.
func probeRet0() []ebpf.Instruction {
	return []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}
}

// isaChecks returns the instruction set checks, in the order of
// [features.ISA].
func isaChecks() []isaCheck {
	r0, r1, r2, r3, r4, r10 := ebpf.R0, ebpf.R1, ebpf.R2, ebpf.R3, ebpf.R4, ebpf.R10
	// A stack slot, initialised, and a source register for the atomics.
	atomicProg := func(op ebpf.Instruction) []ebpf.Instruction {
		return []ebpf.Instruction{
			ebpf.StDW(r10, -8, 0), ebpf.Mov64Imm(r0, 0), ebpf.Mov64Imm(r2, 1), op, ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
		}
	}
	atomic := func(name string, f features.ISA, op ebpf.Instruction, plain ebpf.Instruction) isaCheck {
		return isaCheck{name: name, feature: f, legacy: true, prog: atomicProg(op), control: atomicProg(plain)}
	}
	stxw, stxdw := ebpf.StxW(r10, r2, -8), ebpf.StxDW(r10, r2, -8)
	const jit = `without JIT|JIT.*(disabled|required)|not allowed for|not supported`
	// An arena needs the address it will have in user space (4 GiB aligned).
	arena := []MapSpec{{Type: maps.TypeArena, MaxEntries: 1, Flags: 0x400, MapExtra: 1 << 32}} // BPF_F_MMAPABLE
	// A jump table of two entries: the original offsets of the two returns
	// of the program below (the entry is a struct bpf_insn_array_value).
	table := func(a, b uint32) []MapSpec {
		entry := func(off uint32) []byte {
			v := make([]byte, maps.InsnArraySize)
			v[0], v[1], v[2], v[3] = byte(off), byte(off>>8), byte(off>>16), byte(off>>24)
			return v
		}
		return []MapSpec{{Type: maps.TypeInsnArray, KeySize: 4, ValueSize: maps.InsnArraySize, MaxEntries: 2, Elems: [][]byte{entry(a), entry(b)}, Freeze: true}}
	}
	// Programs with a callback have two functions, the second at the slot
	// the program says.
	funcs := func(callbackSlot uint32) ([]byte, []FuncInfo) {
		blob, ids := btfFuncs("main", "callback")
		return blob, []FuncInfo{{InsnOff: 0, TypeID: ids[0]}, {InsnOff: callbackSlot, TypeID: ids[1]}}
	}
	ldFuncBTF, ldFuncInfo := funcs(4)
	loopBTF, loopInfo := funcs(8)
	return []isaCheck{
		{
			name: "jmp32", feature: features.ISAJmp32, legacy: true,
			prog:    []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Jeq32Imm(r0, 0, 0), ebpf.Exit()},
			control: []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.JeqImm(r0, 0, 0), ebpf.Exit()},
		},
		{
			name: "call_local", feature: features.ISACallLocal, legacy: true,
			prog:    []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.CallRel(1), ebpf.Exit(), ebpf.Mov64Imm(r0, 0), ebpf.Exit()},
			control: probeRet0(),
			blocked: jit,
		},
		{
			name: "ldimm64_map_value", feature: features.ISALdImm64MapValue, legacy: true,
			prog:    []ebpf.Instruction{ebpf.LdMapValue(r1, 0, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit()},
			control: []ebpf.Instruction{ebpf.LdMapFD(r1, 0), ebpf.Mov64Imm(r0, 0), ebpf.Exit()},
			maps:    []MapSpec{{Type: maps.TypeArray, KeySize: 4, ValueSize: 8, MaxEntries: 1}},
		},
		{
			name: "call_kfunc", feature: features.ISACallKfunc, legacy: true,
			prog: []ebpf.Instruction{
				ebpf.Mov64Imm(r0, 0), {Op: ebpf.OpCall, Src: ebpf.CallKfunc, Imm: 1}, ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			},
			control: probeRet0(),
			// The BTF id is made up: a kernel with kfuncs complains about
			// BTF or the function, one without them about the helper.
			present: `(?i)btf|kernel function|kfunc|kernel func`,
		},
		atomic("atomic_add32", features.ISAAtomicAdd32, ebpf.AtomicAdd32(r10, r2, -8), stxw),
		atomic("atomic_logic", features.ISAAtomicLogic, ebpf.AtomicOr64(r10, r2, -8), stxdw),
		atomic("atomic_fetch", features.ISAAtomicFetch, ebpf.AtomicFetchAdd64(r10, r2, -8), stxdw),
		atomic("atomic_xchg", features.ISAAtomicXchg, ebpf.AtomicXchg64(r10, r2, -8), stxdw),
		atomic("atomic_cmpxchg", features.ISAAtomicCmpxchg, ebpf.AtomicCmpXchg64(r10, r2, -8), stxdw),
		{
			name: "memsx", feature: features.ISAMemsx, legacy: true,
			prog: []ebpf.Instruction{
				ebpf.StDW(r10, -8, 0), ebpf.LdxsB(r2, r10, -8), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			},
			control: []ebpf.Instruction{
				ebpf.StDW(r10, -8, 0), ebpf.LdxB(r2, r10, -8), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			},
		},
		{
			name: "sdiv", feature: features.ISASdiv, legacy: true,
			prog:    []ebpf.Instruction{ebpf.Mov64Imm(r0, 6), ebpf.SDiv64Imm(r0, 2), ebpf.Exit()},
			control: []ebpf.Instruction{ebpf.Mov64Imm(r0, 6), ebpf.Div64Imm(r0, 2), ebpf.Exit()},
		},
		{
			name: "movsx", feature: features.ISAMovsx, legacy: true,
			prog:    []ebpf.Instruction{ebpf.Mov64Imm(r2, 5), ebpf.MovSX64(r0, r2, 8), ebpf.Exit()},
			control: []ebpf.Instruction{ebpf.Mov64Imm(r2, 5), ebpf.Mov64Reg(r0, r2), ebpf.Exit()},
		},
		{
			name: "bswap", feature: features.ISABswap, legacy: true,
			prog:    []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Bswap(r0, 64), ebpf.Exit()},
			control: []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.Be(r0, 64), ebpf.Exit()},
		},
		{
			name: "gotol", feature: features.ISAGotol, legacy: true,
			// A "gotol +0" would verify as a no-op even where the jump
			// is not understood; this program only verifies if the
			// jump skips a read of the uninitialised r9. The jeq is
			// never taken, which keeps the skipped instruction
			// reachable for the CFG check.
			prog: []ebpf.Instruction{
				ebpf.Mov64Imm(r0, 0), ebpf.JeqImm(r0, 1, 1), ebpf.Gotol(1), ebpf.Mov64Reg(r0, ebpf.R9), ebpf.Exit(),
			},
			control: []ebpf.Instruction{
				ebpf.Mov64Imm(r0, 0), ebpf.JeqImm(r0, 1, 1), ebpf.JA(1), ebpf.Mov64Reg(r0, ebpf.R9), ebpf.Exit(),
			},
		},
		{
			// The address of a function in a register: the function is the
			// two instructions after the exit, which only the load makes
			// reachable. The offset counts from the second slot of the load.
			name: "ldimm64_func", feature: features.ISALdImm64Func,
			prog: []ebpf.Instruction{
				ebpf.LdFunc(r1, 3), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
				ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			},
			control: probeRet0(),
			btf:     ldFuncBTF, funcInfo: ldFuncInfo,
			blocked: jit,
		},
		{
			name: "may_goto", feature: features.ISAMayGoto,
			prog:    []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.MayGoto(1), ebpf.Mov64Imm(r0, 0), ebpf.Exit()},
			control: []ebpf.Instruction{ebpf.Mov64Imm(r0, 0), ebpf.JA(0), ebpf.Mov64Imm(r0, 0), ebpf.Exit()},
			blocked: jit,
		},
		{
			name: "load_acquire", feature: features.ISALoadAcquire,
			prog: []ebpf.Instruction{
				ebpf.StDW(r10, -8, 0), ebpf.AtomicLoadAcq64(r0, r10, -8), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			},
			control: []ebpf.Instruction{
				ebpf.StDW(r10, -8, 0), ebpf.LdxDW(r0, r10, -8), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			},
		},
		{
			name: "store_release", feature: features.ISAStoreRelease,
			prog:    atomicProg(ebpf.AtomicStoreRel64(r10, r2, -8)),
			control: atomicProg(stxdw),
		},
		{
			// The cast is only valid in a program that uses an arena.
			name: "addr_space_cast", feature: features.ISAAddrSpaceCast, mapGated: true,
			prog: []ebpf.Instruction{
				ebpf.LdMapFD(r1, 0), ebpf.Mov64Imm(r2, 1), ebpf.AddrSpaceCast(r3, r2, 0, 1), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			},
			control: []ebpf.Instruction{
				ebpf.LdMapFD(r1, 0), ebpf.Mov64Imm(r2, 1), ebpf.Mov64Reg(r3, r2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			},
			maps: arena,
		},
		{
			// The jump table is two returns: gotox takes the second entry,
			// the control just loads it.
			name: "gotox", feature: features.ISAGotox, mapGated: true,
			prog: []ebpf.Instruction{
				ebpf.LdMapValue(r0, 0, 8), ebpf.LdxDW(r0, r0, 0), ebpf.Gotox(r0),
				ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Imm(r0, 1), ebpf.Exit(),
			},
			control: []ebpf.Instruction{
				ebpf.LdMapValue(r0, 0, 8), ebpf.LdxDW(r0, r0, 0), ebpf.JA(0),
				ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Imm(r0, 1), ebpf.Exit(),
			},
			maps: table(4, 6),
		},
		{
			// A loop that counts down: kernels before 5.3 refuse back
			// edges.
			name: "bounded_loops", feature: features.ISABoundedLoops,
			prog:    []ebpf.Instruction{ebpf.Mov64Imm(r0, 3), ebpf.Sub64Imm(r0, 1), ebpf.JsgtImm(r0, 0, -2), ebpf.Exit()},
			control: []ebpf.Instruction{ebpf.Mov64Imm(r0, 3), ebpf.Sub64Imm(r0, 1), ebpf.JsgtImm(r0, 0, 0), ebpf.Exit()},
		},
		{
			// bpf_loop(1, callback, 0, 0): the callback is verified as a
			// function of its own. The control has no call, so a kernel
			// without bpf_loop or callbacks is Absent.
			name: "callbacks", feature: features.ISACallbacks,
			prog: []ebpf.Instruction{
				ebpf.Mov64Imm(r1, 1), ebpf.LdFunc(r2, 6), ebpf.Mov64Imm(r3, 0), ebpf.Mov64Imm(r4, 0),
				ebpf.CallImm(bpfLoopID), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
				ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			},
			control: probeRet0(),
			btf:     loopBTF, funcInfo: loopInfo,
		},
	}
}

// bpfLoopID is the helper ID of bpf_loop.
const bpfLoopID = 181

// isaProgType is the program type the instruction set checks load as.
const isaProgType = progs.TypeSocketFilter

// btfFuncs returns a blob with an integer, the prototype "int f(void)" and a
// function of that prototype per name, with the ids of the functions: what a
// program with subprograms needs where the verifier wants func_info.
func btfFuncs(names ...string) ([]byte, []uint32) {
	b := btfBase()
	proto := b.add("", features.BTFFuncProto, false, 0, 1)
	ids := make([]uint32, len(names))
	for i, n := range names {
		ids[i] = b.add(n, features.BTFFunc, false, 0, proto)
	}
	return b.bytes(), ids
}
