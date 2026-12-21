package seccomp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"unsafe"

	"github.com/tehmaze/bpf/cbpf"
)

// ErrNotRepresentable is wrapped by the errors [Decompile] returns for
// programs that behave in a way a [Policy] cannot express: arbitrary ALU on
// arguments, ordering comparisons on masked values, tests on the instruction
// pointer, behaviour that differs between architectures for the same syscall
// name, and so on. The errors are [*DecompileError] values, which name the
// program counter where there is one, and the reason.
var ErrNotRepresentable = errors.New("seccomp: program is not representable as a policy")

// DecompileError is the error for a program that [Decompile] or [Equivalent]
// cannot model. It wraps [ErrNotRepresentable].
type DecompileError struct {
	// PC is the index of the instruction that cannot be modelled, or -1
	// when the reason is not tied to one instruction.
	PC int

	// Reason says what cannot be modelled.
	Reason string
}

func (e *DecompileError) Error() string {
	if e.PC < 0 {
		return fmt.Sprintf("%v: %s", ErrNotRepresentable, e.Reason)
	}
	return fmt.Sprintf("%v: pc %d: %s", ErrNotRepresentable, e.PC, e.Reason)
}

func (e *DecompileError) Unwrap() error { return ErrNotRepresentable }

// ErrDecompileBudget is wrapped by the error [Decompile] returns when the
// symbolic execution exceeds its step, path or memory limit (see
// [DecompileBudget], [DecompilePaths] and [DecompileMemory]).
var ErrDecompileBudget = errors.New("seccomp: decompile budget exceeded")

// DecompileOption configures [Decompile].
type DecompileOption func(*decompileConfig)

type decompileConfig struct {
	order    binary.ByteOrder
	budget   int
	maxPaths int
	maxBytes int
	lossy    bool
	used     int // steps already used, which [equivalent] counts on
	tbl      *SyscallTable
}

// DecompileByteOrder sets the byte order the program was built for, which
// decides which 32-bit half of a 64-bit argument comes first in
// seccomp_data. The default is little endian.
func DecompileByteOrder(order binary.ByteOrder) DecompileOption {
	return func(c *decompileConfig) { c.order = order }
}

// DecompileBudget bounds the symbolic execution to n executed instructions
// summed over all paths. Decompile and [Equivalent] fail with
// [ErrDecompileBudget] beyond that. The limit covers the whole of
// [Decompile], including the equivalence check of its result: that check
// may use the steps the decompilation left.
//
// The default is 1<<22. The costliest comparison among the filters in the
// test data (Docker's default profile, libseccomp's and containers-common's
// programs for amd64 and arm64, the go-seccomp-bpf programs, the systemd
// filters; an [Equivalent] of a filter with itself costs the most) takes
// 15,890 steps. The cost of that comparison grows with the square of the
// number of rules: a list of 2000 numbered rules (4096 instructions, the
// most the kernel takes) compared with itself costs about 2 million steps,
// 30 ms. The default leaves room for that, twice over.
//
// A caller that runs many checks at once on a small host can lower the
// budget. DecompileBudget(1 << 18) is 16 times the costliest comparison in
// the test data, and bounds the allocation of one [Decompile] to about 1 GiB
// (4 KB per step) and of one [Equivalent] to a few MiB.
func DecompileBudget(n int) DecompileOption {
	return func(c *decompileConfig) { c.budget = n }
}

// DecompilePaths bounds the number of paths to a return, summed over the
// program (for [Equivalent], the paths of the first program plus the pairs
// each makes with a path of the second). Decompile and Equivalent fail with
// [ErrDecompileBudget] beyond that. In [Decompile] the limit applies to the
// decompilation and, separately, to the equivalence check of its result.
//
// The default is 1<<14, about 16 times the 868 paths of the costliest filter
// in the test data (see [DecompileBudget] for the set).
func DecompilePaths(n int) DecompileOption {
	return func(c *decompileConfig) { c.maxPaths = n }
}

// DecompileMemory bounds the symbolic state the engine holds, in bytes: the
// paths it keeps, the exclusions on the path it follows and the saved state
// of each fork it has yet to explore. The count is the engine's own: it
// leaves out the allocator's rounding and the structures that build the
// result. Decompile and Equivalent fail with [ErrDecompileBudget] beyond
// that.
//
// The live heap is larger than the count. Measured at limits of 1 MiB and
// 16 MiB on filters that split at every test (alone and behind 1000 numbered
// rules), Docker's default profile, libseccomp's largest program and the
// largest systemd program, a Decompile that reached the limit held up to 2.5
// times the limit on the heap, plus about 1 MB for the rest of the process;
// [Equivalent] held under 2 MB, since its memory is the paths of the programs
// and not a result. The total allocated grows with the steps, not with the
// limit. [Equivalent] allocates under 20 bytes per step, also on filters that
// split at every test. [Decompile] allocates 0.4 to 3.7 KB per step, most of
// it the paths it records and the rest garbage; [DecompilePaths] bounds the
// paths. To size a host, take 2.5 times this limit as the resident figure
// and the [DecompileBudget] times 4 KB as the most the collector reclaims
// over a [Decompile]. In [Decompile] the limit
// applies to the decompilation and, separately, to the equivalence check of
// its result; it bounds what is held at once, not the work done.
//
// The default is 16 MiB. The costliest filter in the test data (see
// [DecompileBudget] for the set) holds 191 KB. Each path keeps the numbers
// excluded on it, so the total grows with the square of the number of rules;
// the default leaves room for a rule list of 4096 instructions.
func DecompileMemory(bytes int) DecompileOption {
	return func(c *decompileConfig) { c.maxBytes = bytes }
}

// DecompileSyscalls sets the table that names the system call numbers of the
// program and that resolves the names [Decompile] needs to look up. The
// default is the built-in table, [DefaultSyscalls].
func DecompileSyscalls(t *SyscallTable) DecompileOption {
	return func(c *decompileConfig) { c.tbl = t }
}

// DecompileLossy makes [Decompile] approximate instead of failing in two
// situations: a system call number without a name on its architecture becomes
// a rule named "__nr_<n>" (which no architecture resolves, so [Policy.Compile]
// drops it), and a syscall name whose behaviour differs between architectures
// keeps the behaviour of the first architecture that restricts it. Everything
// else still fails with [ErrNotRepresentable].
func DecompileLossy() DecompileOption {
	return func(c *decompileConfig) { c.lossy = true }
}

// Classic BPF opcode fields.
const (
	bClsMask = 0x07
	bLD      = 0x00
	bLDX     = 0x01
	bST      = 0x02
	bSTX     = 0x03
	bALU     = 0x04
	bJMP     = 0x05
	bRET     = 0x06
	bMISC    = 0x07

	bModeMask = 0xe0
	bIMM      = 0x00
	bABS      = 0x20
	bMEM      = 0x60
	bLEN      = 0x80

	bSrcX = 0x08
	bOpEq = 0xf0

	bADD = 0x00
	bSUB = 0x10
	bMUL = 0x20
	bDIV = 0x30
	bOR  = 0x40
	bAND = 0x50
	bLSH = 0x60
	bRSH = 0x70
	bNEG = 0x80
	bMOD = 0x90
	bXOR = 0xa0

	bJA   = 0x00
	bJEQ  = 0x10
	bJGT  = 0x20
	bJGE  = 0x30
	bJSET = 0x40
)

// Default limits; see [DecompileBudget], [DecompilePaths], [DecompileMemory].
const (
	defaultSteps = 1 << 22
	defaultPaths = 1 << 14
	defaultBytes = 1 << 24
)

const (
	nWords = 16 // words of struct seccomp_data
	max32  = 0xffffffff
)

// dval is an abstract 32-bit register value.
type dval struct {
	kind uint8 // dConst, dWord or dBad
	c    uint32
	w    uint8  // word index of seccomp_data (dWord)
	m    uint32 // value is word & m (dWord)
	why  string // dBad: what made it unknown
}

const (
	dConst uint8 = iota
	dWord
	dBad
)

type notNode struct {
	m, v uint32
	next *notNode
}

// wcons is the set of values one 32-bit input word may still take on the
// current path: an unsigned range, known bits and excluded masked values.
type wcons struct {
	lo, hi uint32
	km, kv uint32 // word & km == kv
	nots   *notNode
}

func newWC() wcons { return wcons{hi: max32} }

func (w *wcons) free() bool {
	return w.lo == 0 && w.hi == max32 && w.km == 0 && w.nots == nil
}

// nextMatch returns the smallest v >= lo with v&km == kv.
func nextMatch(lo, km, kv uint32) (uint32, bool) {
	if lo&km == kv {
		return lo, true
	}
	for i := 0; i < 32; i++ {
		bit := uint64(1) << i
		prefix := uint32(^(bit<<1 - 1))
		if lo&uint32(bit) != 0 || lo&prefix&km != kv&prefix {
			continue
		}
		if km&uint32(bit) != 0 && kv&uint32(bit) == 0 {
			continue
		}
		return lo&prefix | uint32(bit) | kv&uint32(bit-1), true
	}
	return 0, false
}

// prevMatch returns the largest v <= hi with v&km == kv.
func prevMatch(hi, km, kv uint32) (uint32, bool) {
	if hi&km == kv {
		return hi, true
	}
	for i := 0; i < 32; i++ {
		bit := uint64(1) << i
		prefix := uint32(^(bit<<1 - 1))
		if hi&uint32(bit) == 0 || hi&prefix&km != kv&prefix {
			continue
		}
		if km&uint32(bit) != 0 && kv&uint32(bit) != 0 {
			continue
		}
		low := uint32(bit - 1)
		return hi&prefix | (^km|kv)&low, true
	}
	return 0, false
}

// normalize tightens the range against the known bits and exclusions and
// reports whether any value is left.
func (w *wcons) normalize() bool {
	for {
		changed := false
		if w.lo > w.hi {
			return false
		}
		if w.km != 0 {
			nl, ok := nextMatch(w.lo, w.km, w.kv)
			if !ok || nl > w.hi {
				return false
			}
			nh, ok := prevMatch(w.hi, w.km, w.kv)
			if !ok || nh < nl {
				return false
			}
			if nl != w.lo || nh != w.hi {
				w.lo, w.hi, changed = nl, nh, true
			}
		}
		for n := w.nots; n != nil; n = n.next {
			if n.m&w.km == n.m && w.kv&n.m == n.v {
				return false
			}
			if w.lo == w.hi && w.lo&n.m == n.v {
				return false
			}
			if n.m == max32 {
				switch n.v {
				case w.lo:
					if w.lo == max32 {
						return false
					}
					w.lo++
					changed = true
				case w.hi:
					if w.hi == 0 {
						return false
					}
					w.hi--
					changed = true
				}
			}
		}
		if !changed {
			return true
		}
	}
}

// decides reports whether the constraints settle the test (word&m op c) and,
// if so, its outcome. It answers only where applyCond would accept the test,
// so it never makes the engine model more programs.
func (w *wcons) decides(m uint32, op uint16, c uint32) (taken, ok bool) {
	full := m == max32
	switch {
	case w.lo == w.hi && (full || op == bJEQ || op == bJSET):
		v := w.lo & m
		switch op {
		case bJEQ:
			return v == c, true
		case bJSET:
			return v&c != 0, true
		case bJGT:
			return v > c, true
		case bJGE:
			return v >= c, true
		}
	case w.km&m == m && (op == bJEQ || op == bJSET):
		v := w.kv & m
		if op == bJEQ {
			return v == c, true
		}
		return v&c != 0, true
	case op == bJEQ && (w.kv^c)&w.km&m != 0:
		return false, true
	case op == bJEQ && full && (c < w.lo || c > w.hi):
		return false, true
	case op == bJGT && full && w.lo > c:
		return true, true
	case op == bJGT && full && w.hi <= c:
		return false, true
	case op == bJGE && full && w.lo >= c:
		return true, true
	case op == bJGE && full && w.hi < c:
		return false, true
	}
	return false, false
}

// requireEq constrains word&m == c.
func (w *wcons) requireEq(m, c uint32) bool {
	if c&^m != 0 || (w.kv^c)&w.km&m != 0 {
		return false
	}
	w.kv = w.kv&^m | c
	w.km |= m
	return w.normalize()
}

// coversMask reports whether the exclusions with the mask m between them rule
// out every value the masked bits can take, which leaves no value at all.
func (w *wcons) coversMask(m uint32) bool {
	var seen [256]uint32 // values of m, packed into the low bits
	n := 0
	for x := w.nots; x != nil; x = x.next {
		if x.m != m {
			continue
		}
		k := pext8(x.v, m)
		if seen[k>>5]&(1<<(k&31)) == 0 {
			seen[k>>5] |= 1 << (k & 31)
			n++
		}
	}
	return n == 1<<bits.OnesCount32(m)
}

// pext8 packs the bits of v selected by m into the low bits of the result.
func pext8(v, m uint32) uint32 {
	var r uint32
	for i := 0; m != 0; i++ {
		low := m & -m
		if v&low != 0 {
			r |= 1 << i
		}
		m &^= low
	}
	return r
}

// requireNe constrains word&m != c.
func (w *wcons) requireNe(m, c uint32) bool {
	if c&^m != 0 {
		return true
	}
	if m&w.km == m && w.kv&m == c {
		return false
	}
	if bits.OnesCount32(m) == 1 {
		// One bit differs from c: it takes the other value. Known bits
		// meet the exclusions of other bits at once.
		return w.requireEq(m, m^c)
	}
	w.nots = &notNode{m: m, v: c, next: w.nots}
	if m != max32 && bits.OnesCount32(m) <= 8 && w.coversMask(m) {
		return false
	}
	if m == max32 && (c == w.lo || c == w.hi) || w.lo == w.hi && w.lo&m == c {
		return w.normalize()
	}
	return true
}

func (w *wcons) requireRange(lo, hi uint32) bool {
	w.lo = max(w.lo, lo)
	w.hi = min(w.hi, hi)
	return w.normalize()
}

type dstate struct {
	pc    int
	a, x  dval
	mem   [16]dval
	words [nWords]wcons
}

// leaf is one fully constrained path through the program.
type leaf struct {
	act  uint32
	arch rng
	nr   rng
	w    [nWords]wcons
}

// rng is a range with excluded points, the form arch and nr constraints take.
type rng struct {
	lo, hi uint32
	nots   []uint32 // sorted
}

func (r *rng) has(v uint32) bool {
	if v < r.lo || v > r.hi {
		return false
	}
	_, found := slices.BinarySearch(r.nots, v)
	return !found
}

type explorer struct {
	prog   []cbpf.RawInstruction
	cfg    decompileConfig
	c      *counters
	leaves []leaf
	points [2]map[uint32]struct{} // constants compared against nr and arch

	// product is set by [Equivalent]: tests on the instruction pointer and
	// bit tests on nr and arch are modelled like any other word.
	product bool

	// onLeaf, when set, receives every path that reaches a RET instead of
	// the path being recorded in leaves.
	onLeaf func(act uint32, st *dstate) error

	// leafState is the copy of the state onLeaf is given, so that run keeps
	// its states on the stack.
	leafState dstate

	// Accounting of the bytes of symbolic state the engine holds: leaves
	// kept, exclusion nodes allocated on the current path, and one saved
	// state per fork still being explored. base is what the explorer that
	// drives this one holds.
	base      int
	leafBytes int
	nodeBytes int
	depth     int
}

// counters are the totals one decompile or equivalence run is bounded by.
// The two explorers of [Equivalent] share one.
type counters struct {
	steps int
	paths int
	peak  int // most engine bytes held at once
}

const (
	dstateBytes = int(unsafe.Sizeof(dstate{}))
	nodeBytes   = int(unsafe.Sizeof(notNode{}))
	leafBytes   = int(unsafe.Sizeof(leaf{}))
)

// mem is the bytes of symbolic state the explorer holds now.
func (e *explorer) mem() int {
	return e.base + e.leafBytes + e.nodeBytes + e.depth*dstateBytes
}

// checkMem records the peak and fails when the memory limit is exceeded.
func (e *explorer) checkMem() error {
	m := e.mem()
	e.c.peak = max(e.c.peak, m)
	if m > e.cfg.maxBytes {
		return fmt.Errorf("%w: more than %d bytes of symbolic state (see DecompileMemory)", ErrDecompileBudget, e.cfg.maxBytes)
	}
	return nil
}

func (e *explorer) bad(pc int, format string, a ...any) error {
	return &DecompileError{PC: pc, Reason: fmt.Sprintf(format, a...)}
}

func constVal(c uint32) dval { return dval{kind: dConst, c: c} }

func (e *explorer) note(w uint8, c uint32) {
	if w > 1 || e.points[w] == nil {
		return
	}
	for _, v := range []uint32{c - 1, c, c + 1} {
		e.points[w][v] = struct{}{}
	}
}

// run executes from st.pc, forking at conditional jumps.
func (e *explorer) run(st dstate) error {
	for {
		e.c.steps++
		if e.c.steps > e.cfg.budget {
			return fmt.Errorf("%w: more than %d steps (see DecompileBudget)", ErrDecompileBudget, e.cfg.budget)
		}
		pc := st.pc
		ins := e.prog[pc]
		st.pc++
		switch ins.Op & bClsMask {
		case bLD:
			switch ins.Op & bModeMask {
			case bIMM:
				st.a = constVal(ins.K)
			case bABS:
				st.a = dval{kind: dWord, w: uint8(ins.K / 4), m: max32}
			case bMEM:
				st.a = st.mem[ins.K]
			case bLEN:
				st.a = constVal(DataSize)
			}
		case bLDX:
			switch ins.Op & bModeMask {
			case bIMM:
				st.x = constVal(ins.K)
			case bMEM:
				st.x = st.mem[ins.K]
			case bLEN:
				st.x = constVal(DataSize)
			}
		case bST:
			st.mem[ins.K] = st.a
		case bSTX:
			st.mem[ins.K] = st.x
		case bMISC:
			if ins.Op&0xf8 == 0x80 {
				st.a = st.x
			} else {
				st.x = st.a
			}
		case bALU:
			if op := ins.Op & bOpEq; ins.Op&bSrcX != 0 && (op == bDIV || op == bMOD) && st.x.kind == dConst && st.x.c == 0 {
				// The kernel ends the program with the result 0.
				return e.emit(0, st)
			}
			st.a = e.alu(pc, ins, &st)
		case bRET:
			v := constVal(ins.K)
			if ins.Op&0x18 == 0x10 { // RET A
				v = st.a
			}
			if v.kind != dConst {
				return e.bad(pc, "return value is not a constant (%s)", valWhy(v))
			}
			return e.emit(v.c, st)
		case bJMP:
			if ins.Op&bOpEq == bJA {
				st.pc += int(ins.K)
				continue
			}
			rhs := constVal(ins.K)
			if ins.Op&bSrcX != 0 {
				rhs = st.x
			}
			if e.product && st.a.kind == dWord && rhs.kind == dConst {
				// A test the constraints already decide forks nothing and
				// adds no exclusion.
				if r, ok := st.words[st.a.w].decides(st.a.m, ins.Op&bOpEq, rhs.c); ok {
					if r {
						st.pc += int(ins.Jt)
					} else {
						st.pc += int(ins.Jf)
					}
					continue
				}
			}
			var t, f dstate
			tok, fok, err := e.cond(pc, ins.Op&bOpEq, st.a, rhs, &st, &t, &f)
			if err != nil {
				return err
			}
			tpc, fpc := pc+1+int(ins.Jt), pc+1+int(ins.Jf)
			if ins.Jt != ins.Jf && st.a.kind == dWord {
				if tok && t.words[st.a.w].nots != st.words[st.a.w].nots {
					e.nodeBytes += nodeBytes
				}
				if fok && f.words[st.a.w].nots != st.words[st.a.w].nots {
					e.nodeBytes += nodeBytes
				}
			}
			t.pc = tpc
			f.pc = fpc
			switch {
			case !tok && !fok:
				return nil // contradictory path
			case ins.Jt == ins.Jf:
				// Both outcomes continue at the same instruction, so
				// the test decides nothing: keep one path with the
				// state as it was.
				st.pc = tpc
			case !fok:
				st = t
			case !tok:
				st = f
			default:
				n0 := e.nodeBytes
				e.depth++
				if err := e.checkMem(); err != nil {
					return err
				}
				if err := e.run(t); err != nil {
					return err
				}
				e.depth--
				if e.onLeaf != nil {
					// Nothing keeps the exclusions of the branch alive.
					e.nodeBytes = n0
				}
				st = f
			}
		}
	}
}

func valWhy(v dval) string {
	if v.kind == dBad {
		return v.why
	}
	return fmt.Sprintf("input word %d", v.w)
}

func (e *explorer) alu(pc int, ins cbpf.RawInstruction, st *dstate) dval {
	op := ins.Op & bOpEq
	a := st.a
	if op == bNEG {
		if a.kind == dConst {
			return constVal(-a.c)
		}
		return dval{kind: dBad, why: fmt.Sprintf("a negated input value (pc %d)", pc)}
	}
	rhs := constVal(ins.K)
	if ins.Op&bSrcX != 0 {
		rhs = st.x
	}
	if a.kind == dBad || rhs.kind == dBad {
		return dval{kind: dBad, why: "arithmetic on unknown value"}
	}
	if a.kind == dConst && rhs.kind == dConst {
		x, y := a.c, rhs.c
		switch op {
		case bADD:
			x += y
		case bSUB:
			x -= y
		case bMUL:
			x *= y
		case bDIV:
			if y == 0 {
				x = 0
			} else {
				x /= y
			}
		case bMOD:
			if y == 0 {
				x = 0
			} else {
				x %= y
			}
		case bOR:
			x |= y
		case bAND:
			x &= y
		case bLSH:
			x <<= y & 31
		case bRSH:
			x >>= y & 31
		case bXOR:
			x ^= y
		}
		return constVal(x)
	}
	if op == bAND {
		switch {
		case a.kind == dWord && rhs.kind == dConst:
			a.m &= rhs.c
			return a
		case rhs.kind == dWord && a.kind == dConst:
			rhs.m &= a.c
			return rhs
		}
	}
	return dval{kind: dBad, why: fmt.Sprintf("the result of ALU op %#x on input data (pc %d)", op, pc)}
}

// cond applies a comparison to st and writes the successors for the taken
// and not-taken branches to t and f. tok and fok report whether each is
// feasible; an infeasible one is left unwritten.
func (e *explorer) cond(pc int, op uint16, a, rhs dval, st, t, f *dstate) (tok, fok bool, err error) {
	if a.kind == dBad {
		return false, false, e.bad(pc, "comparison on %s", a.why)
	}
	if rhs.kind == dBad {
		return false, false, e.bad(pc, "comparison with %s", rhs.why)
	}
	if rhs.kind == dWord {
		return false, false, e.bad(pc, "comparison of two input-derived values")
	}
	c := rhs.c
	if a.kind == dConst {
		var r bool
		switch op {
		case bJEQ:
			r = a.c == c
		case bJGT:
			r = a.c > c
		case bJGE:
			r = a.c >= c
		case bJSET:
			r = a.c&c != 0
		}
		if r {
			*t = *st
			return true, false, nil
		}
		*f = *st
		return false, true, nil
	}
	w := a.w
	if (w == 2 || w == 3) && !e.product {
		return false, false, e.bad(pc, "comparison on instruction_pointer")
	}
	if w < 2 && !e.product {
		if a.m != max32 || op == bJSET {
			return false, false, e.bad(pc, "bit test on the %s", [2]string{"syscall number", "architecture"}[w])
		}
		e.note(w, c)
	}
	for i, dst := range [2]*dstate{t, f} {
		*dst = *st
		ok, why := applyCond(&dst.words[w], a.m, op, c, i == 0)
		if why != "" {
			return false, false, e.bad(pc, "%s", why)
		}
		if i == 0 {
			tok = ok
		} else {
			fok = ok
		}
	}
	return tok, fok, nil
}

// applyCond narrows w for (word&m op c) being taken or not. A non-empty why
// means the comparison cannot be modelled.
func applyCond(w *wcons, m uint32, op uint16, c uint32, taken bool) (ok bool, why string) {
	full := m == max32
	switch op {
	case bJEQ:
		if taken {
			return w.requireEq(m, c), ""
		}
		return w.requireNe(m, c), ""
	case bJSET:
		mm := m & c
		if taken {
			if mm == 0 {
				return false, ""
			}
			return w.requireNe(mm, 0), ""
		}
		return w.requireEq(mm, 0), ""
	case bJGT, bJGE:
		// Normalise to A >= k, where taken means A >= k.
		k := uint64(c)
		if op == bJGT {
			k++
		}
		if full {
			if taken {
				return k <= max32 && w.requireRange(uint32(k), max32), ""
			}
			return k > 0 && w.requireRange(0, uint32(min(k-1, max32))), ""
		}
		switch {
		case k == 0:
			return taken, ""
		case k > uint64(m):
			return !taken, ""
		case k == 1:
			if taken {
				return w.requireNe(m, 0), ""
			}
			return w.requireEq(m, 0), ""
		}
		return false, "ordering comparison on a masked value"
	}
	return false, "unsupported jump"
}

// emit handles a path that reaches a RET. It takes the state by value and
// hands the callback a copy kept in the explorer: passing the address of a
// local to the callback would move every state of run to the heap.
func (e *explorer) emit(act uint32, st dstate) error {
	e.leafState = st
	return e.emitState(act, &e.leafState)
}

func (e *explorer) emitState(act uint32, st *dstate) error {
	if e.onLeaf != nil {
		return e.onLeaf(act, st)
	}
	e.c.paths++
	if e.c.paths > e.cfg.maxPaths {
		return fmt.Errorf("%w: more than %d paths (see DecompilePaths)", ErrDecompileBudget, e.cfg.maxPaths)
	}
	l := leaf{act: act, w: st.words}
	for _, wi := range []int{0, 1} {
		w := &st.words[wi]
		r := rng{lo: w.lo, hi: w.hi}
		for n := w.nots; n != nil; n = n.next {
			r.nots = append(r.nots, n.v)
		}
		slices.Sort(r.nots)
		r.nots = slices.Compact(r.nots)
		if wi == 0 {
			l.nr = r
		} else {
			l.arch = r
		}
	}
	e.leaves = append(e.leaves, l)
	e.leafBytes += leafBytes + len(l.nr.nots)*4 + len(l.arch.nots)*4
	return e.checkMem()
}

// newDstate returns the state at the first instruction: registers and
// scratch memory zero, every input word unconstrained.
func newDstate() dstate {
	st := dstate{}
	for i := range st.words {
		st.words[i] = newWC()
	}
	for i := range st.mem {
		st.mem[i] = constVal(0)
	}
	st.a, st.x = constVal(0), constVal(0)
	return st
}

func newDecompileConfig(opts []DecompileOption) decompileConfig {
	cfg := decompileConfig{order: binary.LittleEndian, budget: defaultSteps, maxPaths: defaultPaths, maxBytes: defaultBytes}
	for _, o := range opts {
		o(&cfg)
	}
	return cfg
}

// Decompile recovers a [Policy] from a classic seccomp BPF program.
//
// The program is run symbolically over (arch, nr, args) with every 32-bit
// input word tracked as an unsigned range, known bits (from AND with a
// constant followed by an equality test) and excluded values; the
// accumulator may hold a constant, an input word, or an input word ANDed with
// a constant, and scratch memory and the X register are tracked the same way.
// Every path to a RET becomes a leaf. Leaves are then partitioned by
// architecture and system call number, the high and low halves of each
// 64-bit argument are recombined into [Cond] values, and the result is
// expressed as per-name rules. The default action is the action of the
// largest range of numbers no rule names, the bad-architecture action is the
// verdict for architectures the program does not know, and the x86_64 x32
// number range [X32SyscallBit, 0xfffffffe] is mapped to [ArchX32].
//
// The policy is semantically equivalent to prog: for any input,
// prog.Compile of the result and prog give the same verdict. It is not
// structurally identical to the policy that produced prog (rule order,
// GT versus GE, NE versus a range, rule splitting differ). Programs that do
// something a policy cannot say fail with [ErrNotRepresentable] unless
// [DecompileLossy] is set; a blown budget fails with [ErrDecompileBudget].
//
// Unless [DecompileLossy] is set, Decompile checks that claim: it compiles
// the policy (with the byte order and syscall table of the options, in the
// default multiplexer mode, or libseccomp's for a policy with conditions on a
// multiplexed call, which the default mode rejects) and runs [Equivalent] on the program and the result. A
// difference fails with a [*DecompileError] that names an input on which
// they differ. The two halves share one step budget: the check may use the
// steps [DecompileBudget] leaves after the decompilation, and fails with
// [ErrDecompileBudget] when none are left. [DecompilePaths] and
// [DecompileMemory] bound what each half holds at once, and the check gets
// the same limits, not what the decompilation left. A lossy result is
// allowed to differ and is not checked.
//
// Folding of the i386 socketcall and ipc multiplexers: a socketcall rule
// whose only condition is args[0] == the sub-call number, or an ipc rule
// whose only condition is args[0] & 0xffff == the sub-call number, backed by
// an identical unconditional rule on the direct system call number, is
// folded into a rule on the named sub-call ("socket", "shmat", ...). An ipc
// rule that compares all of args[0], as libseccomp's programs do, is not
// representable by a rule on the named call, which compiles to the masked
// test; Decompile fails for it with [ErrNotRepresentable] unless
// [DecompileLossy] is set, which folds it anyway. Anything else stays a rule
// on "socketcall" or "ipc" with an args[0] condition.
func Decompile(prog []cbpf.RawInstruction, opts ...DecompileOption) (*Policy, error) {
	pol, _, err := decompile(prog, newDecompileConfig(opts))
	return pol, err
}

// decompile is [Decompile] with the totals of the run: the steps of the
// decompilation and of the check, and the most engine bytes either held.
func decompile(prog []cbpf.RawInstruction, cfg decompileConfig) (*Policy, *counters, error) {
	if len(prog) == 0 {
		return nil, nil, fmt.Errorf("seccomp: decompile: empty program")
	}
	if err := ValidateFilter(prog); err != nil {
		return nil, nil, fmt.Errorf("seccomp: decompile: %w", err)
	}
	e := &explorer{prog: prog, cfg: cfg, c: new(counters)}
	e.points[0] = map[uint32]struct{}{}
	e.points[1] = map[uint32]struct{}{}
	if err := e.run(newDstate()); err != nil {
		return nil, e.c, err
	}
	pol, err := e.build()
	if err != nil {
		return nil, e.c, err
	}
	if !cfg.lossy {
		cnt, err := verifyDecompiled(prog, pol, cfg, e.c.steps)
		e.c.steps = max(e.c.steps, cnt.steps)
		e.c.peak = max(e.c.peak, cnt.peak)
		if err != nil {
			return nil, e.c, err
		}
	}
	return pol, e.c, nil
}

// notEquivalent starts the reason of the error [Decompile] returns for a
// result that does not behave like its program.
const notEquivalent = "the policy does not behave like the program"

// verifyDecompiled compiles pol the way [Policy.Compile] does, with the byte
// order and syscall table prog was decompiled with, and fails unless the
// result is [Equivalent] to prog. The check starts with the steps the
// decompilation used (used), so both together stay within the step budget.
// It returns the totals of the check, which are never nil.
func verifyDecompiled(prog []cbpf.RawInstruction, pol *Policy, cfg decompileConfig, used int) (*counters, error) {
	cnt := &counters{steps: used}
	opts := CompileOptions{ByteOrder: cfg.order, Syscalls: cfg.tbl}
	re, err := pol.CompileWith(opts)
	if errors.Is(err, ErrMultiplexedConds) {
		// A conditional rule on a multiplexed call, as libseccomp's programs
		// have (Docker's socket rules): only that mode compiles it.
		opts.Multiplexed = MultiplexLibseccomp
		re, err = pol.CompileWith(opts)
	}
	if err != nil {
		return cnt, &DecompileError{PC: -1, Reason: fmt.Sprintf("the policy does not compile: %v", err)}
	}
	cfg.used = used
	equal, w, c, err := equivalent(prog, re, cfg)
	if c != nil {
		cnt = c
	}
	if err != nil {
		return cnt, err
	}
	if !equal {
		return cnt, &DecompileError{PC: -1, Reason: fmt.Sprintf("%s: arch %#x, nr %d, args %#x differ", notEquivalent, w.Arch, w.NR, w.Args)}
	}
	return cnt, nil
}
