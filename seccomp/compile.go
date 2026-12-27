package seccomp

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/cbpf"
)

// islandMax is the number of nr intervals up to which a binary-search
// subtree gets its own local copies of the RET instructions it jumps to, so
// that the tree's 8-bit jump offsets reach them without trampolines.
const islandMax = 24

// CompileOptions tunes [Policy.CompileWith].
type CompileOptions struct {
	// ByteOrder is the byte order of the machine the filter will run on. It
	// decides which 32-bit word of seccomp_data holds the low half of a
	// 64-bit argument: seccomp loads are native-endian u32s, so on a
	// little-endian machine the low word of args[i] is at offset 16+8i and
	// the high word at 20+8i, on a big-endian machine the reverse. nil means
	// [binary.NativeEndian]. It must be little or big endian.
	ByteOrder binary.ByteOrder

	// Kernel is the Linux release the filter is for. The zero value means
	// the latest kernel: no restrictions. A target restricts the actions the
	// policy may use, see [ActionSince], and decides what to do with the
	// ones the kernel lacks with ActionFallback.
	//
	// Syscalls are not filtered by Kernel: a seccomp filter sees the raw
	// syscall number before the kernel looks it up, so a rule for a syscall
	// the target kernel does not have yet still matches that number, and
	// keeping it is harmless and exact (a later kernel that has the call
	// gets the intended rule). Kernel only matters for them to
	// UnknownSyscallsErrno, which ignores such names when it sizes the
	// table. With a custom Syscalls table the per-syscall since data
	// ([Arch.SyscallSince]) does not apply: Kernel gates actions only, and
	// every entry of the table counts as existing.
	Kernel bpf.KernelVersion

	// Features is the kernel the filter is for, described by what it has
	// (see [Features]). It gates what Kernel gates: the actions the policy
	// may use, with ActionFallback for the absent ones, and the system calls
	// that count as existing for UnknownSyscallsErrno. With a custom
	// Syscalls table it gates actions only. It excludes Kernel: setting both
	// is an error. nil means no feature set.
	Features Features

	// StrictFeatures makes [FeatureUnknown] of Features count as
	// [FeatureAbsent]. Without it an unknown counts as present.
	StrictFeatures bool

	// ActionFallback says what to do with an action that Kernel or Features
	// lacks. The default, [FallbackError], returns an error.
	ActionFallback ActionFallback

	// UnknownSyscalls, when [UnknownSyscallsErrno], makes calls with a
	// number above the highest one the policy mentions (per architecture)
	// fail with UnknownSyscallErrno instead of getting DefaultAction. This
	// lets libc probe for syscalls the profile predates, such as clone3, and
	// fall back (to clone) as it does on a kernel without them. It mirrors
	// runc; see newUnknownStub for the exact rules. It has no effect when
	// DefaultAction is allow, log or trace.
	//
	// [UnknownSyscallsNotInTable] instead fails every number without an
	// entry in the syscall table of its architecture, for any DefaultAction.
	// A number a rule resolves to counts as an entry. Numbers of the x86_64
	// and x32 ABIs are told apart by X32SyscallBit and each is judged by
	// the table of its own ABI; with only one of them in the policy, the
	// numbers of the other keep getting BadArchAction, and with x86_64 only,
	// -1 gets what it gets without this mode, as in libseccomp.
	UnknownSyscalls UnknownSyscallMode

	// UnknownSyscallErrno is the errno of UnknownSyscallsErrno and
	// UnknownSyscallsNotInTable. 0 means ENOSYS (38).
	UnknownSyscallErrno uint16

	// Syscalls is the table that resolves the rules' system call names to
	// numbers, and that [UnknownSyscallsNotInTable] checks numbers against.
	// nil means the built-in table, [DefaultSyscalls].
	Syscalls *SyscallTable

	// UnresolvedSyscalls says what to do with a rule whose system call name
	// is not in Syscalls on an architecture the rule applies to. The
	// default, [UnresolvedSkip], leaves the rule out there;
	// [UnresolvedError] fails with an [*UnresolvedSyscallError].
	UnresolvedSyscalls UnresolvedMode

	// Multiplexed says what to do with a conditional rule for a call that
	// the kernel multiplexes on i386: the socket calls (through socketcall)
	// and the SysV IPC calls (through ipc). The default,
	// [MultiplexReject], makes compiling and evaluating fail with
	// [ErrMultiplexedConds] when such a rule is active on [ArchI386].
	// [MultiplexLibseccomp] keeps libseccomp's behaviour instead; read the
	// risk on [MultiplexLibseccomp] first.
	Multiplexed MultiplexMode

	// Layout picks the shape of the syscall number search; see [Layout].
	Layout Layout

	// NoOptimize skips the optimizer and returns the program exactly as the
	// compiler lays it out, with its duplicated RETs and redundant loads. The
	// verdicts are the same either way; use it to debug the compiler or the
	// optimizer.
	NoOptimize bool
}

// Layout selects [CompileOptions.Layout], the shape of the code that finds
// the behaviour of a syscall number.
type Layout uint8

const (
	// LayoutTree, the default, is a binary search over the boundaries of
	// the number intervals: O(log n) comparisons for every call. When the
	// program would exceed the kernel's limit of 4096 instructions,
	// [Policy.CompileWith] falls back to LayoutCompact instead of failing.
	LayoutTree Layout = iota

	// LayoutCompact tests each interval in turn, in ascending order, as
	// libseccomp does without its binary tree: one comparison for a single
	// syscall, two for a range. The program is smaller, since the tree
	// spends two comparisons on a syscall that stands alone, but a call
	// pays for the tests of every interval before its own.
	LayoutCompact
)

// MultiplexMode selects [CompileOptions.Multiplexed].
type MultiplexMode uint8

const (
	// MultiplexReject, the default, makes [Policy.CompileWith],
	// [Policy.Compile] and [Policy.EvaluateWith] fail with
	// [ErrMultiplexedConds] for a rule that has conditions and names a call
	// that i386 multiplexes through socketcall or ipc, when the rule applies
	// to [ArchI386] (see [Rule.Arches]). Rules without conditions are
	// accepted: they match the multiplexer and its sub-call number, and the
	// direct call where the kernel has one. On ipc the sub-call number is
	// the low 16 bits of the first argument, as the kernel reads it, so a
	// call that sets version bits above them is matched too.
	MultiplexReject MultiplexMode = iota

	// MultiplexLibseccomp reproduces libseccomp: on [ArchI386] the
	// conditions on argument 0 of such a rule are dropped, and the others
	// are tested against the arguments of socketcall or ipc itself, whose
	// argument 1 is a pointer. The compiled filter then does not enforce
	// what the rule says. An allow rule limited to AF_UNIX allows every
	// family; a deny rule for AF_PACKET denies every socket call; a
	// condition on the socket type never holds. Use it to check a filter
	// against libseccomp, or for a policy you know it cannot hurt, such as
	// one parsed from a profile that already behaves like this.
	//
	// The rule on ipc compares the whole first argument, as libseccomp does,
	// but the kernel takes the sub-call from its low 16 bits and the
	// version from the rest. A call such as ipc(0x10017, ...) therefore
	// reaches shmget without matching a rule on shmget, whether or not the
	// rule has conditions: version bits in args[0] bypass ipc rules in this
	// mode.
	MultiplexLibseccomp
)

// Compile compiles p to a classic BPF seccomp filter for the byte order of
// the machine this program runs on; see [Policy.CompileWith].
func (p *Policy) Compile() ([]cbpf.RawInstruction, error) {
	return p.CompileWith(CompileOptions{})
}

// CompileWith compiles p to a classic BPF seccomp filter.
//
// The program first dispatches on seccomp_data.arch: every architecture in
// [Policy.Arches] has its own section, anything else gets BadArchAction.
// [ArchX86_64] and [ArchX32] share AUDIT_ARCH_X86_64 and are told apart by
// [X32SyscallBit], as libseccomp does: with x86_64 only, a number >=
// X32SyscallBit (as unsigned) gets BadArchAction, with x32 only, a number
// below it does, and with both, that comparison picks the section.
//
// Within a section, the rules' syscall names are resolved to numbers in
// [CompileOptions.Syscalls] (names unknown on the architecture are skipped,
// or fail with [UnresolvedError]) and the number space is cut into
// intervals of equal behaviour: neighbouring numbers whose rules are
// identical form one interval, and the gaps between them fall to
// DefaultAction (or, with [CompileOptions.UnknownSyscalls], to the
// unknown-syscall errno above the highest known number). A binary search of
// unsigned "nr >= start" comparisons over the interval boundaries finds the
// behaviour of a call in O(log n) instructions. With [LayoutCompact] the
// intervals are tested one after another instead.
//
// The behaviour of one syscall is its rules sorted from most to least
// restrictive (see [Policy.Evaluate]); each rule's conditions are tested in
// turn and the first rule that holds returns its action, falling through to
// DefaultAction. A 64-bit argument is compared as two 32-bit words, high
// word first; a width-32 condition compares only the low word.
//
// Unless [CompileOptions.NoOptimize] is set, an optimizer then rewrites the
// program without changing its verdict on any input. It drops loads of a
// word the accumulator already holds and comparisons whose outcome is
// known, shares identical blocks and RETs across syscalls and
// architectures, and replaces a part of the search by equality tests where
// that is shorter and no call runs more comparisons. The optimized program
// is used when it is no longer than the original.
//
// The program is checked with [ValidateFilter] and may be at most 4096
// instructions. A binary search over that limit is compiled again with
// [LayoutCompact]; if that is still too long, the error wraps
// [bpf.ErrInvalidProgram].
//
// A condition with [Cond.Width] 32 tests only the low word of the argument.
// A rule with [Rule.Arches] gets no entry in the sections of the other
// architectures. Conditional rules for the socket and SysV IPC calls on
// [ArchI386] are rejected unless [CompileOptions.Multiplexed] says
// otherwise.
func (p *Policy) CompileWith(opts CompileOptions) ([]cbpf.RawInstruction, error) {
	prog, _, _, err := p.compileWith(opts)
	return prog, err
}

// compileWith is [Policy.CompileWith] that also returns the policy as
// compiled, with its actions adapted to the target (see forTarget), and the
// layout of the program.
func (p *Policy) compileWith(opts CompileOptions) ([]cbpf.RawInstruction, *Policy, Layout, error) {
	if err := p.Validate(); err != nil {
		return nil, nil, 0, err
	}
	if err := opts.validateKernelOptions(); err != nil {
		return nil, nil, 0, err
	}
	p, err := p.expandGroups(true)
	if err != nil {
		return nil, nil, 0, err
	}
	if err := p.checkMultiplexed(opts); err != nil {
		return nil, nil, 0, err
	}
	if err := p.checkResolved(opts); err != nil {
		return nil, nil, 0, err
	}
	p, err = p.forTarget(opts)
	if err != nil {
		return nil, nil, 0, err
	}
	order := opts.ByteOrder
	if order == nil {
		order = binary.NativeEndian
	}
	var lo, hi uint32 // offsets of the low and high word of args[0]
	switch order.Uint32([]byte{1, 2, 3, 4}) {
	case 0x04030201:
		lo, hi = 16, 20
	case 0x01020304:
		lo, hi = 20, 16
	default:
		return nil, nil, 0, fmt.Errorf("seccomp: unsupported byte order %v", order)
	}
	if opts.Layout > LayoutCompact {
		return nil, nil, 0, fmt.Errorf("seccomp: unknown layout %d", opts.Layout)
	}
	layout := opts.Layout
	for {
		c := &compiler{
			p: p, lo: lo, hi: hi,
			rets:    map[uint32]label{},
			chains:  map[string]*behavior{},
			stub:    newUnknownStub(p, opts),
			tbl:     opts.Syscalls,
			mux:     opts.Multiplexed,
			holes:   opts.UnknownSyscalls == UnknownSyscallsNotInTable,
			unknown: opts.unknownAction(),
			compact: layout == LayoutCompact,
			noOpt:   opts.NoOptimize,
		}
		prog, err := c.compile()
		if errors.Is(err, errTooLong) && layout == LayoutTree {
			layout = LayoutCompact
			continue
		}
		return prog, p, layout, err
	}
}

// errTooLong marks a program over the kernel's length limit, which makes
// CompileWith retry with the compact layout.
var errTooLong = errors.New("seccomp: program too long")

// Validate checks p for errors that would make it uncompilable or
// ambiguous: no architecture, an unknown or duplicate architecture, an
// unknown action, an empty syscall name, a rule architecture that is not in
// the policy, an argument index above 5, an unknown comparison operator or a
// width other than 0, 32 and 64, and a group name ("@...") that is not a
// group (see [ErrUnknownGroup]). It is called by [Policy.Compile].
func (p *Policy) Validate() error {
	if len(p.Arches) == 0 {
		return fmt.Errorf("seccomp: policy has no architectures")
	}
	known := Arches()
	seen := map[Arch]bool{}
	for _, a := range p.Arches {
		if !slices.Contains(known, a) {
			return fmt.Errorf("seccomp: unknown architecture %v", a)
		}
		if seen[a] {
			return fmt.Errorf("seccomp: duplicate architecture %v", a)
		}
		seen[a] = true
	}
	if err := validAction(p.DefaultAction); err != nil {
		return fmt.Errorf("seccomp: default action: %w", err)
	}
	if err := validAction(p.BadArchAction); err != nil {
		return fmt.Errorf("seccomp: bad-architecture action: %w", err)
	}
	for i, r := range p.Rules {
		if r.Syscall == "" {
			return fmt.Errorf("seccomp: rule %d has no syscall name", i)
		}
		if strings.HasPrefix(r.Syscall, "@") {
			if _, err := ExpandGroup(r.Syscall); err != nil {
				return fmt.Errorf("seccomp: rule %d: %w", i, err)
			}
			if len(r.Conds) > 0 && isFamily(r.Syscall) {
				return fmt.Errorf("seccomp: rule %d (%s): a call family takes no conditions, because the forms of a call do not share an argument layout; name the call and its forms yourself", i, r.Syscall)
			}
		}
		if err := validAction(r.Action); err != nil {
			return fmt.Errorf("seccomp: rule %d (%s): %w", i, r.Syscall, err)
		}
		for _, a := range r.Arches {
			if !slices.Contains(p.Arches, a) {
				return fmt.Errorf("seccomp: rule %d (%s): architecture %v is not in the policy", i, r.Syscall, a)
			}
		}
		for j, cd := range r.Conds {
			if cd.Width != 0 && cd.Width != 32 && cd.Width != 64 {
				return fmt.Errorf("seccomp: rule %d (%s) condition %d: width %d is not 0, 32 or 64", i, r.Syscall, j, cd.Width)
			}
			if cd.Arg > 5 {
				return fmt.Errorf("seccomp: rule %d (%s) condition %d: argument index %d out of range 0..5", i, r.Syscall, j, cd.Arg)
			}
			if cd.Op < OpNotEqual || cd.Op > OpMaskedEqual {
				return fmt.Errorf("seccomp: rule %d (%s) condition %d: unknown operator %d", i, r.Syscall, j, cd.Op)
			}
		}
	}
	return nil
}

// validAction accepts the action classes of the Act* constants; only
// errno and trace carry data.
func validAction(a Action) error {
	switch a.Kind() {
	case ActErrnoBase, ActTraceBase:
		return nil
	case ActKillProcess, ActKillThread, ActTrap, ActNotify, ActLog, ActAllow:
		if a.Data() != 0 {
			return fmt.Errorf("action %#x carries data, which only errno and trace use", uint32(a))
		}
		return nil
	}
	return fmt.Errorf("unknown action %#x", uint32(a))
}

// actionRank orders action classes from most (0) to least restrictive.
func actionRank(a Action) int {
	switch a.Kind() {
	case ActKillProcess:
		return 0
	case ActKillThread:
		return 1
	case ActTrap:
		return 2
	case ActErrnoBase:
		return 3
	case ActNotify:
		return 4
	case ActTraceBase:
		return 5
	case ActLog:
		return 6
	}
	return 7 // allow
}

// moreRestrictive orders actions as the policy precedence does: by class
// (kill process first, allow last), and within a class by the smaller full
// value (so ERRNO(1) beats ERRNO(13)) to make the choice deterministic.
func moreRestrictive(a, b Action) int {
	return cmp.Or(cmp.Compare(actionRank(a), actionRank(b)), cmp.Compare(uint32(a), uint32(b)))
}

// condKey is a canonical text form of a condition list.
func condKey(cs []Cond) string {
	var sb strings.Builder
	for _, c := range cs {
		fmt.Fprintf(&sb, "%d:%d:%x:%x;", c.Arg, c.Op, c.Value, c.ValueTwo)
		if c.Width == 32 {
			sb.WriteString("w32;")
		}
	}
	return sb.String()
}

// normRule is a rule with its syscall resolved.
type normRule struct {
	action Action
	conds  []Cond
}

// behavior is what the filter does for a syscall number: either a plain
// return of one action, or a chain of conditional rules.
type behavior struct {
	key    string
	rules  []normRule
	isRet  bool
	action Action
	narrow bool  // chain of a 32-bit ABI: conditions test the low word only
	lbl    label // entry of a chain
}

type interval struct {
	start uint32
	beh   *behavior
}

type compiler struct {
	p      *Policy
	lo, hi uint32
	a      assembler

	rets   map[uint32]label // global RET blocks by value
	retSeq []uint32
	chains map[string]*behavior
	chainQ []*behavior // chains in creation order

	defBeh *behavior
	stub   *unknownStub // nil unless CompileOptions.UnknownSyscalls applies
	stubB  *behavior

	tbl     *SyscallTable // nil: the built-in table
	mux     MultiplexMode
	holes   bool   // UnknownSyscallsNotInTable
	unknown Action // its action
	holeB   *behavior

	compact bool // CompileOptions.Layout is LayoutCompact
	noOpt   bool // CompileOptions.NoOptimize
}

func (c *compiler) argOff(arg uint8, high bool) uint32 {
	base := c.lo
	if high {
		base = c.hi
	}
	return base + 8*uint32(arg)
}

// retLabel returns the global RET block for v, creating it on first use.
func (c *compiler) retLabel(v uint32) label {
	if l, ok := c.rets[v]; ok {
		return l
	}
	l := c.a.newLabel()
	c.rets[v] = l
	c.retSeq = append(c.retSeq, v)
	return l
}

// behaviorFor normalises the rules that apply to one syscall number into a
// behavior, or returns the default behavior when they amount to nothing.
func (c *compiler) behaviorFor(rules []normRule, narrow bool) *behavior {
	slices.SortStableFunc(rules, func(x, y normRule) int {
		return cmp.Or(moreRestrictive(x.action, y.action), strings.Compare(condKey(x.conds), condKey(y.conds)))
	})
	// Drop duplicates, everything behind an unconditional rule (it is less
	// restrictive and can never win) and trailing rules that do what the
	// default does anyway.
	var out []normRule
	for _, r := range rules {
		if n := len(out); n > 0 && out[n-1].action == r.action && condKey(out[n-1].conds) == condKey(r.conds) {
			continue
		}
		out = append(out, r)
		if len(r.conds) == 0 {
			break
		}
	}
	for n := len(out); n > 0 && out[n-1].action == c.p.DefaultAction; n = len(out) {
		out = out[:n-1]
	}
	if len(out) == 0 {
		return c.defBeh
	}
	var sb strings.Builder
	if narrow {
		sb.WriteString("n:")
	}
	for _, r := range out {
		fmt.Fprintf(&sb, "%x[%s]", uint32(r.action), condKey(r.conds))
	}
	key := sb.String()
	if b, ok := c.chains[key]; ok {
		return b
	}
	b := &behavior{key: key, rules: out, narrow: narrow}
	if len(out) == 1 && len(out[0].conds) == 0 {
		b.isRet, b.action = true, out[0].action
	} else {
		b.lbl = c.a.newLabel()
		c.chainQ = append(c.chainQ, b)
	}
	c.chains[key] = b
	return b
}

// intervals builds the sorted partition of the number space for arch a.
func (c *compiler) intervals(a Arch) []interval {
	byNR := map[uint32][]normRule{}
	for _, r := range c.p.Rules {
		for _, t := range ruleTargetsMux(a, r, c.tbl, c.mux) {
			byNR[t.nr] = append(byNR[t.nr], normRule{r.Action, t.conds})
		}
	}
	nrs := make([]uint32, 0, len(byNR))
	for nr := range byNR {
		nrs = append(nrs, nr)
	}
	slices.Sort(nrs)

	ivs := []interval{{0, c.defBeh}}
	push := func(start uint32, b *behavior) {
		last := &ivs[len(ivs)-1]
		if last.beh == b {
			return
		}
		if last.start == start {
			last.beh = b
			// The overwrite may make it equal to its predecessor.
			if n := len(ivs); n > 1 && ivs[n-2].beh == b {
				ivs = ivs[:n-1]
			}
			return
		}
		ivs = append(ivs, interval{start, b})
	}
	next := uint64(0) // first number not yet covered
	for _, nr := range nrs {
		if uint64(nr) > next {
			push(uint32(next), c.defBeh)
		}
		push(nr, c.behaviorFor(byNR[nr], is32bit(a)))
		next = uint64(nr) + 1
	}
	if next <= 0xffffffff {
		push(uint32(next), c.defBeh)
	}
	if c.holes {
		ivs = c.applyHoles(a, ivs, nrs)
	}
	return c.applyStub(a, ivs)
}

// applyHoles gives the numbers that [UnknownSyscallsNotInTable] fails to the
// unknown-syscall action: those with no entry in the table of a and that no
// rule resolved to (nrs, ascending). On x86_64 without x32 in the policy
// number -1 is left alone, as in [Policy.resolveArch].
func (c *compiler) applyHoles(a Arch, ivs []interval, nrs []uint32) []interval {
	known := slices.Clone(nrs)
	for _, nr := range c.tbl.numbers(a) {
		known = append(known, uint32(nr))
	}
	slices.Sort(known)
	known = slices.Compact(known)
	exempt := a == ArchX86_64 && !slices.Contains(c.p.Arches, ArchX32)
	b := c.defBeh
	if c.unknown != c.p.DefaultAction {
		if c.holeB == nil {
			c.holeB = &behavior{key: "unknown", isRet: true, action: c.unknown}
		}
		b = c.holeB
	}
	next := uint64(0) // first number of the current hole
	hole := func(lo, hi uint64) {
		if exempt {
			hi = min(hi, 0xfffffffe)
		}
		if lo <= hi {
			ivs = overrideRange(ivs, lo, hi, b)
		}
	}
	for _, nr := range known {
		if uint64(nr) > next {
			hole(next, uint64(nr)-1)
		}
		next = uint64(nr) + 1
	}
	if next <= 0xffffffff {
		hole(next, 0xffffffff)
	}
	return ivs
}

// stubRanges returns the number ranges of the tree of arch a that the
// unknown-syscall stub answers, as runc's stub does: it tests bit 30 of the
// number (X32SyscallBit) with a bit-set test, so on x86_64 the numbers
// without the bit (even those at or above 1<<31) belong to the x86_64 limit
// and the ones with it to the x32 limit.
func (c *compiler) stubRanges(a Arch) [][2]uint32 {
	if c.stub == nil {
		return nil
	}
	var out [][2]uint32
	last, ok := c.stub.last[a]
	switch a {
	case ArchX86_64:
		if ok {
			out = append(out, [2]uint32{last + 1, X32SyscallBit - 1})
		}
	case ArchX32:
		if ok {
			out = append(out, [2]uint32{last + 1, 0x7fffffff}, [2]uint32{0xc0000000, 0xffffffff})
		}
		// Numbers 1<<31 to 0xbfffffff lack the x32 bit: they are x86_64
		// calls to the stub, and reach the x32 tree of the compiler.
		if _, native := c.stub.last[ArchX86_64]; native {
			out = append(out, [2]uint32{0x80000000, 0xbfffffff})
		}
	default:
		if ok && last != 0xffffffff {
			out = append(out, [2]uint32{last + 1, 0xffffffff})
		}
	}
	return out
}

// applyStub overrides the numbers the stub answers with its action.
func (c *compiler) applyStub(a Arch, ivs []interval) []interval {
	for _, r := range c.stubRanges(a) {
		if c.stubB == nil {
			c.stubB = &behavior{key: "unknown", isRet: true, action: c.stub.action}
		}
		if r[0] <= r[1] {
			ivs = overrideRange(ivs, uint64(r[0]), uint64(r[1]), c.stubB)
		}
	}
	return ivs
}

// overrideRange sets the behavior of the numbers lo to hi to b.
func overrideRange(ivs []interval, lo, hi uint64, b *behavior) []interval {
	var out []interval
	add := func(start uint64, b *behavior) {
		if n := len(out); n > 0 && out[n-1].beh == b {
			return
		}
		out = append(out, interval{uint32(start), b})
	}
	for i, iv := range ivs {
		start := uint64(iv.start)
		end := uint64(0xffffffff)
		if i+1 < len(ivs) {
			end = uint64(ivs[i+1].start) - 1
		}
		if end < lo || start > hi {
			add(start, iv.beh)
			continue
		}
		if start < lo {
			add(start, iv.beh)
		}
		add(max(start, lo), b)
		if end > hi {
			add(hi+1, iv.beh)
		}
	}
	return out
}

// target returns the label a tree leaf with behavior b jumps to; isl holds
// the local RET copies of the enclosing island, nil outside any island.
func (c *compiler) target(b *behavior, isl map[uint32]label) label {
	if !b.isRet {
		return b.lbl
	}
	v := uint32(b.action)
	if isl == nil {
		return c.retLabel(v)
	}
	l, ok := isl[v]
	if !ok {
		l = c.a.newLabel()
		isl[v] = l
	}
	return l
}

// emitTree emits the binary search over ivs, bound at self. A and nr are
// loaded in A on entry.
func (c *compiler) emitTree(ivs []interval, self label) {
	if c.compact {
		c.emitCompact(ivs, self)
		return
	}
	if len(ivs) == 1 {
		c.a.bind(self)
		b := ivs[0].beh
		if b.isRet {
			c.a.ret(uint32(b.action))
		} else {
			c.a.ja(b.lbl)
		}
		return
	}
	if len(ivs) > islandMax {
		m := len(ivs) / 2
		l, r := c.a.newLabel(), c.a.newLabel()
		c.a.bind(self)
		c.a.jmp(opJGE, ivs[m].start, r, l)
		c.emitTree(ivs[:m], l)
		c.emitTree(ivs[m:], r)
		return
	}
	isl := map[uint32]label{}
	var order []uint32
	c.emitNodes(ivs, self, isl, &order)
	for _, v := range order {
		c.a.bind(isl[v])
		c.a.ret(v)
	}
}

// emitCompact emits the intervals of ivs as a sequence of tests, bound at
// self: each interval whose behavior is not the most common one gets a
// comparison (two for a range with both ends inside the number space), and
// a number that matches none gets the most common behavior. A is nr on
// entry.
func (c *compiler) emitCompact(ivs []interval, self label) {
	count := map[*behavior]int{}
	bg := ivs[0].beh
	for _, iv := range ivs {
		count[iv.beh]++
		if n := count[iv.beh]; n > count[bg] || n == count[bg] && iv.beh == c.defBeh {
			bg = iv.beh
		}
	}
	c.a.bind(self)
	for i, iv := range ivs {
		if iv.beh == bg {
			continue
		}
		start, end := iv.start, uint32(0xffffffff)
		if i+1 < len(ivs) {
			end = ivs[i+1].start - 1
		}
		t := c.target(iv.beh, nil)
		switch {
		case start == end:
			c.a.jmp(opJEQ, start, t, fall)
		case end == 0xffffffff:
			c.a.jmp(opJGE, start, t, fall)
		case start == 0:
			c.a.jmp(opJGT, end, fall, t)
		default:
			next := c.a.newLabel()
			c.a.jmp(opJGE, start, fall, next)
			c.a.jmp(opJGT, end, next, t)
			c.a.bind(next)
		}
	}
	if bg.isRet {
		c.a.ret(uint32(bg.action))
	} else {
		c.a.ja(bg.lbl)
	}
}

func (c *compiler) emitNodes(ivs []interval, self label, isl map[uint32]label, order *[]uint32) {
	child := func(sub []interval) label {
		if len(sub) > 1 {
			return c.a.newLabel()
		}
		b := sub[0].beh
		if b.isRet {
			if _, ok := isl[uint32(b.action)]; !ok {
				*order = append(*order, uint32(b.action))
			}
		}
		return c.target(b, isl)
	}
	m := len(ivs) / 2
	l, r := child(ivs[:m]), child(ivs[m:])
	c.a.bind(self)
	c.a.jmp(opJGE, ivs[m].start, r, l)
	if m > 1 {
		c.emitNodes(ivs[:m], l, isl, order)
	}
	if len(ivs)-m > 1 {
		c.emitNodes(ivs[m:], r, isl, order)
	}
}

// emitChain emits the rules of a chain behavior.
func (c *compiler) emitChain(b *behavior) {
	c.a.bind(b.lbl)
	uncond := false
	for _, r := range b.rules {
		next := c.a.newLabel()
		for _, cd := range r.conds {
			c.emitCond(cd, next, b.narrow)
		}
		c.a.ret(uint32(r.action))
		c.a.bind(next)
		uncond = len(r.conds) == 0
	}
	if !uncond {
		c.a.ret(uint32(c.p.DefaultAction))
	}
}

// emitCond emits the test of cd: it falls through when cd holds and jumps to
// fail otherwise. Words are compared unsigned, high word first.
func (c *compiler) emitCond(cd Cond, fail label, narrow bool) {
	a := &c.a
	hiOff, loOff := c.argOff(cd.Arg, true), c.argOff(cd.Arg, false)
	vh, vl := uint32(cd.Value>>32), uint32(cd.Value)
	if narrow || cd.Width == 32 {
		c.emitCondNarrow(cd, fail)
		return
	}
	switch cd.Op {
	case OpEqual:
		a.ldAbs(hiOff)
		a.jmp(opJEQ, vh, fall, fail)
		a.ldAbs(loOff)
		a.jmp(opJEQ, vl, fall, fail)
	case OpNotEqual:
		ok := a.newLabel()
		a.ldAbs(hiOff)
		a.jmp(opJEQ, vh, fall, ok)
		a.ldAbs(loOff)
		a.jmp(opJEQ, vl, fail, ok)
		a.bind(ok)
	case OpGreaterThan, OpGreaterEqual:
		ok := a.newLabel()
		last := uint16(opJGT)
		if cd.Op == OpGreaterEqual {
			last = opJGE
		}
		a.ldAbs(hiOff)
		a.jmp(opJGT, vh, ok, fall)
		a.jmp(opJEQ, vh, fall, fail)
		a.ldAbs(loOff)
		a.jmp(last, vl, fall, fail)
		a.bind(ok)
	case OpLessThan, OpLessEqual:
		// arg < v is not (arg >= v); arg <= v is not (arg > v).
		ok := a.newLabel()
		last := uint16(opJGE)
		if cd.Op == OpLessEqual {
			last = opJGT
		}
		a.ldAbs(hiOff)
		a.jmp(opJGT, vh, fail, fall)
		a.jmp(opJEQ, vh, fall, ok)
		a.ldAbs(loOff)
		a.jmp(last, vl, fail, fall)
		a.bind(ok)
	case OpMaskedEqual:
		mh, ml := uint32(cd.Value>>32), uint32(cd.Value)
		dh, dl := uint32(cd.ValueTwo>>32), uint32(cd.ValueTwo)
		c.emitMasked(hiOff, mh, dh, fail)
		c.emitMasked(loOff, ml, dl, fail)
	}
}

// emitCondNarrow is emitCond for the 32-bit ABIs: only the low word counts.
func (c *compiler) emitCondNarrow(cd Cond, fail label) {
	a := &c.a
	off := c.argOff(cd.Arg, false)
	v := uint32(cd.Value)
	if cd.Op == OpMaskedEqual {
		c.emitMasked(off, v, uint32(cd.ValueTwo), fail)
		return
	}
	a.ldAbs(off)
	switch cd.Op {
	case OpEqual:
		a.jmp(opJEQ, v, fall, fail)
	case OpNotEqual:
		a.jmp(opJEQ, v, fail, fall)
	case OpGreaterThan:
		a.jmp(opJGT, v, fall, fail)
	case OpGreaterEqual:
		a.jmp(opJGE, v, fall, fail)
	case OpLessThan:
		a.jmp(opJGE, v, fail, fall)
	case OpLessEqual:
		a.jmp(opJGT, v, fail, fall)
	}
}

// emitMasked tests word & mask == want & mask. A zero mask always holds, as
// in libseccomp, which skips such tests.
func (c *compiler) emitMasked(off, mask, want uint32, fail label) {
	if mask == 0 {
		return
	}
	want &= mask
	c.a.ldAbs(off)
	if mask != 0xffffffff {
		c.a.and(mask)
	}
	c.a.jmp(opJEQ, want, fall, fail)
}

func (c *compiler) compile() ([]cbpf.RawInstruction, error) {
	p := c.p
	c.defBeh = &behavior{key: "default", isRet: true, action: p.DefaultAction}
	bad := c.retLabel(uint32(p.BadArchAction))

	// Group architectures by audit value: x86_64 and x32 share one.
	type section struct {
		audit uint32
		arch  [2]*Arch // x86_64 / x32 variants (index 0: native, 1: x32)
		lbl   label
	}
	var secs []*section
	for _, a := range p.Arches {
		a := a
		var s *section
		for _, e := range secs {
			if e.audit == a.AuditArch() {
				s = e
			}
		}
		if s == nil {
			s = &section{audit: a.AuditArch(), lbl: c.a.newLabel()}
			secs = append(secs, s)
		}
		if a == ArchX32 {
			s.arch[1] = &a
		} else {
			s.arch[0] = &a
		}
	}

	c.a.ldAbs(4)
	for i, s := range secs {
		f := bad
		if i+1 < len(secs) {
			f = fall
		}
		c.a.jmp(opJEQ, s.audit, s.lbl, f)
	}

	for _, s := range secs {
		c.a.bind(s.lbl)
		c.a.ldAbs(0)
		native, x32 := s.arch[0], s.arch[1]
		switch {
		case native != nil && x32 != nil:
			ln, lx := c.a.newLabel(), c.a.newLabel()
			c.a.jmp(opJGE, X32SyscallBit, lx, ln)
			c.emitTree(c.intervals(*native), ln)
			c.emitTree(c.intervals(*x32), lx)
		case native != nil && s.audit == uint32(ArchX86_64):
			// x32 numbers are bad, except -1, which tracers use to skip a
			// call: libseccomp lets it through to the native section.
			ln := c.a.newLabel()
			c.a.jmp(opJGE, X32SyscallBit, fall, ln)
			if _, ok := c.stub.native(); ok {
				// The stub's bit-30 test sends 1<<31 to 0xbfffffff to the
				// x86_64 limit, whatever the filter makes of them.
				m1 := c.a.newLabel()
				c.a.jmp(opJGE, 0xc0000000, m1, fall)
				c.a.jmp(opJGE, 0x80000000, c.retLabel(uint32(c.stub.action)), m1)
				c.a.bind(m1)
			}
			c.a.jmp(opJEQ, 0xffffffff, ln, bad)
			c.emitTree(c.intervals(*native), ln)
		case native != nil:
			ln := c.a.newLabel()
			c.emitTree(c.intervals(*native), ln)
		default:
			lx := c.a.newLabel()
			c.a.jmp(opJGE, X32SyscallBit, lx, bad)
			c.emitTree(c.intervals(*x32), lx)
		}
	}
	// The chain queue grows only while trees are built, which is done.
	for _, b := range c.chainQ {
		c.emitChain(b)
	}
	for _, v := range c.retSeq {
		c.a.bind(c.rets[v])
		c.a.ret(v)
	}

	prog, err := c.a.assemble()
	if !c.noOpt {
		// The optimized program replaces the recorded one when it is no
		// longer, or when only it fits.
		opt, ok, optErr := c.a.optimize()
		switch {
		case !ok:
		case optErr == nil && (err != nil || len(opt) <= len(prog)):
			prog, err = opt, nil
		case optErr != nil && !errors.Is(optErr, bpf.ErrInvalidProgram):
			return nil, optErr
		}
	}
	if errors.Is(err, bpf.ErrInvalidProgram) {
		// The only invalid program the assembler can make of the
		// compiler's code is one over the length limit.
		return nil, fmt.Errorf("%w: %w: seccomp policy compiles to more than %d instructions, the limit is %d", bpf.ErrInvalidProgram, errTooLong, cbpf.MaxInstructions, cbpf.MaxInstructions)
	}
	if err != nil {
		return nil, err
	}
	if err := ValidateFilter(prog); err != nil {
		return nil, fmt.Errorf("seccomp: compiled program is invalid: %w", err)
	}
	return prog, nil
}

// String formats an action for messages: its class name and data.
func (a Action) String() string {
	var name string
	switch a.Kind() {
	case ActKillProcess:
		name = "KILL_PROCESS"
	case ActKillThread:
		name = "KILL_THREAD"
	case ActTrap:
		name = "TRAP"
	case ActErrnoBase:
		name = "ERRNO"
	case ActNotify:
		name = "NOTIFY"
	case ActTraceBase:
		name = "TRACE"
	case ActLog:
		name = "LOG"
	case ActAllow:
		name = "ALLOW"
	default:
		return "Action(" + strconv.FormatUint(uint64(a), 16) + ")"
	}
	if d := a.Data(); d != 0 || name == "ERRNO" || name == "TRACE" {
		return fmt.Sprintf("%s(%d)", name, d)
	}
	return name
}
