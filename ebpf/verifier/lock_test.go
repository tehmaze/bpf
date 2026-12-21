package verifier

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// lockMap is the index of the hash map whose 16-byte values hold a spin lock
// at offset 4, after testMaps; lockArray is an array of one such value and
// lockReadOnly one the program cannot write.
const (
	lockMap      = 6
	lockArray    = 7
	lockReadOnly = 8
)

// lookupLock looks up key k of the lock map into dst, returning when it is
// absent.
func lookupLock(a *ebpf.Assembler, dst ebpf.Register, k int32) {
	a.Emit(ebpf.StW(r10, -4, k), ebpf.LdMapFD(r1, lockMap), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4),
		ebpf.CallImm(hMapLookup), ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Reg(dst, r0))
}

// lockCall calls the lock helper h on the lock of the value in r.
func lockCall(r ebpf.Register, h int32) []ebpf.Instruction {
	return []ebpf.Instruction{ebpf.Mov64Reg(r1, r), ebpf.Add64Imm(r1, 4), ebpf.CallImm(h)}
}

// locked looks up key 0 into R6 and runs body.
func locked(body ...[]ebpf.Instruction) func(a *ebpf.Assembler) {
	return func(a *ebpf.Assembler) {
		lookupLock(a, r6, 0)
		for _, b := range body {
			a.Emit(b...)
		}
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}
}

var (
	lock   = lockCall(r6, helperSpinLock)
	unlock = lockCall(r6, helperSpinUnlock)
	store  = []ebpf.Instruction{ebpf.StW(r6, 8, 1)}
)

// lockCases are the walk cases of bpf_spin_lock, run on a sched_cls program.
var lockCases = []walkCase{
	{name: "lock and unlock", prog: locked(lock, store, unlock)},
	{name: "missing unlock", prog: locked(lock, store), want: "bpf_spin_unlock is missing", insn: 15, kind: KindHelper},
	{name: "double lock", prog: locked(lock, lock), want: "function calls are not allowed while holding a lock", insn: 15, kind: KindHelper},
	{name: "unlock without lock", prog: locked(unlock), want: "bpf_spin_unlock without taking a lock", insn: 12, kind: KindHelper},
	{name: "unlock of another value", prog: func(a *ebpf.Assembler) {
		lookupLock(a, r6, 0)
		lookupLock(a, r7, 1)
		a.Emit(lock...)
		a.Emit(lockCall(r7, helperSpinUnlock)...)
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "bpf_spin_unlock of different lock", insn: 25, kind: KindHelper},
	{name: "unlock through a copy", prog: locked(lock, []ebpf.Instruction{ebpf.Mov64Reg(r7, r6)}, lockCall(r7, helperSpinUnlock))},
	{name: "helper call under the lock", prog: locked(lock, []ebpf.Instruction{ebpf.CallImm(hKtime)}, unlock),
		want: "function calls are not allowed while holding a lock", insn: 13, kind: KindHelper},
	{name: "legacy load under the lock", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r6, r1))
		lookupLock(a, r7, 0)
		a.Emit(lockCall(r7, helperSpinLock)...)
		a.Emit(ebpf.LdAbsB(0))
		a.Emit(lockCall(r7, helperSpinUnlock)...)
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "cannot be used inside bpf_spin_lock-ed region", insn: 14, kind: KindOther},
	{name: "load of the lock", prog: locked([]ebpf.Instruction{ebpf.LdxW(r0, r6, 4)}),
		want: "bpf_spin_lock cannot be accessed directly by load/store", insn: 10, kind: KindMemAccess},
	{name: "store across the lock", prog: locked([]ebpf.Instruction{ebpf.StDW(r6, 0, 0)}),
		want: "bpf_spin_lock cannot be accessed directly by load/store", insn: 10, kind: KindMemAccess},
	{name: "store next to the lock", prog: locked([]ebpf.Instruction{ebpf.StW(r6, 0, 0), ebpf.StDW(r6, 8, 0)})},
	{name: "variable offset that may hit the lock", prog: locked([]ebpf.Instruction{
		ebpf.LdxB(r1, r6, 8), ebpf.And64Imm(r1, 8), ebpf.Add64Reg(r1, r6), ebpf.StW(r1, 0, 0)}),
		want: "bpf_spin_lock cannot be accessed directly by load/store", insn: 13, kind: KindMemAccess},
	{name: "lock at the wrong offset", prog: locked([]ebpf.Instruction{ebpf.Mov64Reg(r1, r6), ebpf.CallImm(helperSpinLock)}),
		want: "off 0 doesn't point to 'struct bpf_spin_lock' that is at 4", insn: 11, kind: KindHelper},
	{name: "lock at a variable offset", prog: locked([]ebpf.Instruction{ebpf.LdxB(r2, r6, 8), ebpf.And64Imm(r2, 4),
		ebpf.Mov64Reg(r1, r6), ebpf.Add64Reg(r1, r2), ebpf.CallImm(helperSpinLock)}),
		want: "R1 doesn't have constant offset", insn: 14, kind: KindHelper},
	{name: "map without a lock", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, 0), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4),
			ebpf.CallImm(hMapLookup), ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit(),
			ebpf.Mov64Reg(r1, r0), ebpf.CallImm(helperSpinLock), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "map 'arr' has no valid bpf_spin_lock", insn: 10, kind: KindHelper},
	{name: "lock on the stack", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Reg(r1, r10), ebpf.Add64Imm(r1, -8), ebpf.CallImm(helperSpinLock), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "R1 type=fp expected=map_value", insn: 2, kind: KindHelper},
	{name: "call under the lock", prog: func(a *ebpf.Assembler) {
		lookupLock(a, r6, 0)
		a.Emit(lock...)
		a.Call("sub")
		a.Emit(unlock...)
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Label("sub")
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "not implemented"},
	// Only the path that jumps holds the lock where the two meet, so the
	// other one, which unlocks there too, must not be pruned against it.
	{name: "paths that differ in the lock", prog: func(a *ebpf.Assembler) {
		lookupLock(a, r6, 0)
		a.Emit(ebpf.LdxB(r2, r6, 8))
		a.Jump(ebpf.JeqImm(r2, 0, 0), "join")
		a.Emit(lock...)
		a.Label("join")
		a.Emit(unlock...)
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "bpf_spin_unlock without taking a lock", insn: 17, kind: KindHelper},
	// The value pointer of a direct load has no ID and the one of a lookup
	// has one: a lock through the first does not stand for a lock through
	// the second, though both sit in the same value.
	{name: "direct and looked-up lock", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdMapValue(r6, lockArray, 0), ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, lockArray),
			ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4), ebpf.CallImm(hMapLookup), ebpf.JneImm(r0, 0, 2),
			ebpf.Mov64Imm(r0, 0), ebpf.Exit(), ebpf.Mov64Reg(r7, r0), ebpf.LdxB(r2, r6, 8))
		a.Jump(ebpf.JeqImm(r2, 0, 0), "lookup")
		a.Emit(lock...)
		a.Jump(ebpf.JA(0), "join")
		a.Label("lookup")
		a.Emit(lockCall(r7, helperSpinLock)...)
		a.Label("join")
		a.Emit(unlock...)
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "bpf_spin_unlock of different lock", insn: 23, kind: KindHelper},
	// The paths meet with R6 the first value on one and the second on the
	// other, while the lock is the first one's: the second path's unlock
	// through R6 releases another lock.
	{name: "value pointers that swap", prog: func(a *ebpf.Assembler) {
		lookupLock(a, r6, 0)
		lookupLock(a, r7, 1)
		a.Emit(ebpf.LdxB(r9, r6, 8))
		a.Emit(lockCall(r6, helperSpinLock)...)
		a.Jump(ebpf.JeqImm(r9, 0, 0), "swap")
		a.Jump(ebpf.JA(0), "join")
		a.Label("swap")
		a.Emit(ebpf.Mov64Reg(r6, r7))
		a.Label("join")
		a.Emit(unlock...)
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "bpf_spin_unlock of different lock", insn: 29, kind: KindHelper},
	{name: "read-only map", prog: func(a *ebpf.Assembler) {
		a.Emit(ebpf.StW(r10, -4, 0), ebpf.LdMapFD(r1, lockReadOnly), ebpf.Mov64Reg(r2, r10), ebpf.Add64Imm(r2, -4),
			ebpf.CallImm(hMapLookup), ebpf.JneImm(r0, 0, 2), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
		a.Emit(lockCall(r0, helperSpinLock)...)
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	}, want: "not implemented"},
	// Linux 7.3 lets an iterator run under the lock; when that started
	// is not known.
	{name: "kfunc call under the lock", prog: locked(lockCall(r6, helperSpinLock),
		[]ebpf.Instruction{ebpf.Mov64Imm(r1, 0), ebpf.Mov64Imm(r2, 0), ebpf.Mov64Imm(r3, 0), kcall(kStrnstr)},
		lockCall(r6, helperSpinUnlock)), want: "not implemented"},
	{name: "tracing program", typ: progs.TypeKprobe, prog: locked(lock, unlock),
		want: "tracing progs cannot use bpf_spin_lock yet", insn: 1, kind: KindOther},
}

func TestSpinLock(t *testing.T) {
	ms := append(testMaps(),
		MapSpec{Name: "locks", Type: maps.TypeHash, KeySize: 4, ValueSize: 16, MaxEntries: 2, HasSpinLock: true, SpinLockOff: 4},
		MapSpec{Name: "lock", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1, HasSpinLock: true, SpinLockOff: 4},
		MapSpec{Name: "rolock", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1, HasSpinLock: true, SpinLockOff: 4,
			Flags: mapFlagRdonlyProg})
	for _, c := range lockCases {
		t.Run(c.name, func(t *testing.T) {
			typ := c.typ
			if typ == progs.TypeUnspec {
				typ = progs.TypeSchedCLS
			}
			checkWalk(t, c, &Program{Instructions: build(t, c.prog), Type: typ, Maps: ms, GPL: true, Externs: testExterns})
		})
	}
}
