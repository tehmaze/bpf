package seccomp

import (
	"errors"
	"fmt"
	"slices"
)

// ErrMultiplexedConds is wrapped by the errors for a conditional rule that
// names a call i386 multiplexes through socketcall or ipc, when
// [CompileOptions.Multiplexed] is [MultiplexReject] (the default). The
// message names the rule and the call.
var ErrMultiplexedConds = errors.New("seccomp: conditions on a multiplexed system call")

// i386 multiplexed calls. On x86 (i386), libseccomp (src/syscalls.c,
// abi_rule_add) turns a rule for one of these names into up to two rules:
// one for the multiplexer (socketcall or ipc) that matches args[0] against
// the sub-call number, and, when the kernel has a direct system call of that
// name, one for that. Mirrored here by [ruleTargets].
const (
	i386Socketcall = 102
	i386IPC        = 117

	// ipcCallMask selects the sub-call number in the first argument of
	// ipc; the kernel reads the version from the bits above it.
	ipcCallMask = 0xffff
)

var i386Mux = map[string]struct {
	nr   uint32 // multiplexer system call
	call uint64 // sub-call number in args[0]
}{
	"socket": {i386Socketcall, 1}, "bind": {i386Socketcall, 2}, "connect": {i386Socketcall, 3},
	"listen": {i386Socketcall, 4}, "accept": {i386Socketcall, 5}, "getsockname": {i386Socketcall, 6},
	"getpeername": {i386Socketcall, 7}, "socketpair": {i386Socketcall, 8}, "send": {i386Socketcall, 9},
	"recv": {i386Socketcall, 10}, "sendto": {i386Socketcall, 11}, "recvfrom": {i386Socketcall, 12},
	"shutdown": {i386Socketcall, 13}, "setsockopt": {i386Socketcall, 14}, "getsockopt": {i386Socketcall, 15},
	"sendmsg": {i386Socketcall, 16}, "recvmsg": {i386Socketcall, 17}, "accept4": {i386Socketcall, 18},
	"recvmmsg": {i386Socketcall, 19}, "sendmmsg": {i386Socketcall, 20},
	"semop": {i386IPC, 1}, "semget": {i386IPC, 2}, "semctl": {i386IPC, 3}, "semtimedop": {i386IPC, 4},
	"msgsnd": {i386IPC, 11}, "msgrcv": {i386IPC, 12}, "msgget": {i386IPC, 13}, "msgctl": {i386IPC, 14},
	"shmat": {i386IPC, 21}, "shmdt": {i386IPC, 22}, "shmget": {i386IPC, 23}, "shmctl": {i386IPC, 24},
}

// target is a rule resolved to a system call number on one architecture.
type target struct {
	nr    uint32
	conds []Cond
}

// ruleTargets resolves r on a: nothing when the name is unknown there, one
// target normally, and for the multiplexed i386 calls the multiplexer rule
// (the user's conditions on argument 0 are replaced by the sub-call test,
// as libseccomp does) plus the direct call when the kernel has one. Names are
// looked up in tbl (nil: the built-in table).
func ruleTargets(a Arch, r Rule, tbl *SyscallTable) []target {
	return ruleTargetsMux(a, r, tbl, MultiplexReject)
}

// ruleTargetsMux is [ruleTargets] for the multiplexed-call mode mux. In
// [MultiplexReject] the sub-call test on ipc looks at the low 16 bits of
// the first argument only, as the kernel does (it takes the version from
// the high bits); [MultiplexLibseccomp] compares the whole argument.
func ruleTargetsMux(a Arch, r Rule, tbl *SyscallTable, mux MultiplexMode) []target {
	if len(r.Arches) > 0 && !slices.Contains(r.Arches, a) {
		return nil
	}
	var out []target
	if a == ArchI386 {
		if m, ok := i386Mux[r.Syscall]; ok {
			conds := make([]Cond, 0, len(r.Conds)+1)
			if m.nr == i386IPC && mux == MultiplexReject {
				conds = append(conds, Cond{Arg: 0, Op: OpMaskedEqual, Value: ipcCallMask, ValueTwo: m.call})
			} else {
				conds = append(conds, Cond{Arg: 0, Op: OpEqual, Value: m.call})
			}
			for _, cd := range r.Conds {
				if cd.Arg != 0 {
					conds = append(conds, cd)
				}
			}
			out = append(out, target{m.nr, conds})
		}
	}
	if nr, ok := tbl.Number(a, r.Syscall); ok {
		out = append(out, target{uint32(nr), r.Conds})
	}
	narrow := is32bit(a)
	for i := range out {
		out[i].conds = normConds(out[i].conds, narrow)
	}
	return out
}

// checkMultiplexed enforces [MultiplexReject]: it fails with
// [ErrMultiplexedConds] for the first conditional rule that is active on
// i386 and names a multiplexed call.
func (p *Policy) checkMultiplexed(opts CompileOptions) error {
	if opts.Multiplexed != MultiplexReject || !slices.Contains(p.Arches, ArchI386) {
		return nil
	}
	for i, r := range p.Rules {
		m, ok := i386Mux[r.Syscall]
		if !ok || len(r.Conds) == 0 || (len(r.Arches) > 0 && !slices.Contains(r.Arches, ArchI386)) {
			continue
		}
		mux := "socketcall"
		if m.nr == i386IPC {
			mux = "ipc"
		}
		return fmt.Errorf("%w: %s has conditions and i386 routes %s through %s; limit the rule to other architectures with Rule.Arches or set CompileOptions.Multiplexed to MultiplexLibseccomp",
			ErrMultiplexedConds, p.ruleLabel(i), r.Syscall, mux)
	}
	return nil
}

// ErrUnknownSyscall is wrapped by [UnresolvedSyscallError].
var ErrUnknownSyscall = errors.New("seccomp: unknown system call")

// UnresolvedSyscallError reports a rule whose system call name has no entry
// in the syscall table of an architecture the rule applies to. It is
// returned with [UnresolvedError] and wraps [ErrUnknownSyscall].
type UnresolvedSyscallError struct {
	// Rule is the index of the rule in [Policy.Rules].
	Rule int

	// Syscall is the name that does not resolve.
	Syscall string

	// Arch is the architecture it does not resolve on.
	Arch Arch
}

func (e *UnresolvedSyscallError) Error() string {
	return fmt.Sprintf("seccomp: rule %d: system call %q is not in the %v table", e.Rule, e.Syscall, e.Arch)
}

func (e *UnresolvedSyscallError) Unwrap() error { return ErrUnknownSyscall }

// checkResolved enforces [UnresolvedError]: it fails with an
// [*UnresolvedSyscallError] for the first rule, and for it the first
// architecture of the policy, where the rule applies and its name has no
// entry in opts.Syscalls. On [ArchI386] a name that i386 multiplexes counts
// as resolved.
func (p *Policy) checkResolved(opts CompileOptions) error {
	if opts.UnresolvedSyscalls != UnresolvedError {
		return nil
	}
	for i, r := range p.Rules {
		if p.fromGroup(i) {
			// A group names what an architecture has, not what it must have.
			continue
		}
		for _, a := range p.Arches {
			if !applies(r, a) {
				continue
			}
			if _, ok := opts.Syscalls.Number(a, r.Syscall); ok {
				continue
			}
			if _, ok := i386Mux[r.Syscall]; ok && a == ArchI386 {
				continue
			}
			return &UnresolvedSyscallError{Rule: p.origIndex(i), Syscall: r.Syscall, Arch: a}
		}
	}
	return nil
}

// normConds puts conditions in the form libseccomp gives them, so that
// compiling and evaluating agree with it:
//   - On a 32-bit ABI (see [is32bit]) only the low 32 bits of the argument
//     are compared with the low 32 bits of the rule's values: libseccomp's
//     _db_rule_gen_32 (src/db.c) stores them in 32-bit fields, "implicitly
//     strips off the upper 32 bit". The result is that a 64-bit value with
//     high bits set is truncated rather than rejected or never matching.
//   - A condition of [Cond.Width] 32 gets the same treatment on every ABI,
//     and 64 becomes 0, so that equal conditions have equal keys.
//   - For OpMaskedEqual the datum is reduced to the bits under the mask
//     (_db_node_mask_fixup), so (arg & mask) == datum holds when
//     (arg & mask) == (datum & mask).
func normConds(conds []Cond, narrow bool) []Cond {
	if len(conds) == 0 {
		return conds
	}
	out := make([]Cond, len(conds))
	for i, c := range conds {
		w32 := c.Width == 32
		if narrow || w32 {
			c.Value = uint64(uint32(c.Value))
			c.ValueTwo = uint64(uint32(c.ValueTwo))
		}
		c.Width = 0
		if w32 && !narrow {
			c.Width = 32
		}
		if c.Op == OpMaskedEqual {
			c.ValueTwo &= c.Value
		} else {
			c.ValueTwo = 0
		}
		out[i] = c
	}
	return out
}

// is32bit reports whether libseccomp treats the ABI as 32-bit
// (ARCH_SIZE_32 in src/arch-*.c): i386, arm and x32, whose rules compare
// only the low word of each argument.
func is32bit(a Arch) bool { return a == ArchI386 || a == ArchARM || a == ArchX32 }

// condHolds reports whether the argument value arg satisfies cd.
func condHolds(cd Cond, arg uint64) bool {
	switch cd.Op {
	case OpNotEqual:
		return arg != cd.Value
	case OpLessThan:
		return arg < cd.Value
	case OpLessEqual:
		return arg <= cd.Value
	case OpEqual:
		return arg == cd.Value
	case OpGreaterEqual:
		return arg >= cd.Value
	case OpGreaterThan:
		return arg > cd.Value
	case OpMaskedEqual:
		return arg&cd.Value == cd.ValueTwo&cd.Value
	}
	return false
}

// Evaluate is a pure-Go reference interpreter of the policy: it returns the
// action the filter produced by [Policy.Compile] gives to the call d made
// under the ABI arch. d.Arch is ignored; arch says which ABI the call uses.
//
// The semantics are:
//   - arch must be in p.Arches, else the result is BadArchAction. x86_64 and
//     x32 are told apart by the number, as the compiled filter does: a number
//     >= [X32SyscallBit] (as unsigned) is an x32 call, whatever arch says
//     between those two, and it needs ArchX32 in p.Arches (or ArchX86_64
//     for the others). Exception, as in libseccomp: with x86_64 but not x32
//     in p.Arches, number -1 (which tracers use to skip a call) counts as an
//     x86_64 call.
//   - On the 32-bit ABIs ([ArchI386], [ArchARM], [ArchX32]) conditions look
//     only at the low 32 bits of the arguments and of their values, as
//     libseccomp's do. In OpMaskedEqual the datum is reduced to the bits
//     under the mask first (also on 64-bit ABIs).
//   - A condition of [Cond.Width] 32 does the same on any ABI.
//   - A rule with [Rule.Arches] applies on those architectures only.
//   - The rules whose syscall name resolves to d.NR on that architecture and
//     whose conditions all hold are collected, and the most restrictive
//     action wins, ordered KillProcess, KillThread, Trap, Errno, Notify,
//     Trace, Log, Allow. Within one class the numerically smaller action
//     (the smaller errno or trace message) wins. The winning rule beats
//     DefaultAction even when DefaultAction is more restrictive.
//   - With no matching rule the result is DefaultAction.
//   - On [ArchI386], rules for socket and SysV IPC calls also match the
//     socketcall and ipc multiplexers, as libseccomp does, with its
//     handling of conditional rules (see [MultiplexLibseccomp]).
//
// Evaluate has no error result, so it cannot apply [MultiplexReject]: for a
// conditional rule on a multiplexed call it gives the libseccomp verdict
// that the default mode refuses to compile. Use [Policy.EvaluateWith] to get
// [ErrMultiplexedConds].
func (p *Policy) Evaluate(arch Arch, d *Data) Action {
	// A group that does not exist matches no call; Validate reports it.
	q, _ := p.expandGroups(false)
	return q.evaluate(arch, d, evalEnv{})
}

// evalEnv is the part of [CompileOptions] the reference interpreter needs.
type evalEnv struct {
	tbl        *SyscallTable // nil: the built-in table
	mux        MultiplexMode
	notInTable bool   // UnknownSyscallsNotInTable
	unknown    Action // its action
}

// resolveArch tells the x86_64 and x32 ABIs apart by the syscall number, as
// the compiled filter does; other architectures are returned unchanged.
func (p *Policy) resolveArch(arch Arch, nr int32) Arch {
	if arch == ArchX86_64 || arch == ArchX32 {
		return resolveX86(nr, slices.Contains(p.Arches, ArchX86_64), slices.Contains(p.Arches, ArchX32))
	}
	return arch
}

// resolveX86 tells the x86_64 and x32 ABIs apart by the number, for a policy
// that has the native and the x32 ABI as given.
func resolveX86(nr int32, has64, hasX32 bool) Arch {
	switch {
	case uint32(nr) < X32SyscallBit:
		return ArchX86_64
	case nr == -1 && has64 && !hasX32:
		// libseccomp lets -1, which tracers use to skip a call, through
		// to the native section of an x86_64-only filter.
		return ArchX86_64
	}
	return ArchX32
}

func (p *Policy) evaluate(arch Arch, d *Data, env evalEnv) Action {
	arch = p.resolveArch(arch, d.NR)
	found := false
	for _, a := range p.Arches {
		if a == arch {
			found = true
		}
	}
	if !found {
		return p.BadArchAction
	}
	best, have, named := Action(0), false, false
	narrow := is32bit(arch)
	for _, r := range p.Rules {
	targets:
		for _, t := range ruleTargetsMux(arch, r, env.tbl, env.mux) {
			if t.nr != uint32(d.NR) {
				continue
			}
			named = true
			for _, cd := range t.conds {
				arg := d.Args[cd.Arg%6]
				if narrow || cd.Width == 32 {
					arg = uint64(uint32(arg))
				}
				if cd.Arg > 5 || !condHolds(cd, arg) {
					continue targets
				}
			}
			if !have || moreRestrictive(r.Action, best) < 0 {
				best, have = r.Action, true
			}
		}
	}
	if !have {
		// With x86_64 but not x32 in the policy, -1 is left to the default
		// as in libseccomp, see resolveArch.
		if env.notInTable && !named && (arch != ArchX86_64 || uint32(d.NR) != 0xffffffff) {
			if _, ok := env.tbl.Name(arch, d.NR); !ok {
				return env.unknown
			}
		}
		return p.DefaultAction
	}
	return best
}
