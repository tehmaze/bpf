package seccomp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"slices"

	"github.com/tehmaze/bpf/cbpf"
)

// errWitness stops the product exploration once it has found a path on which
// the two programs differ.
var errWitness = errors.New("seccomp: equivalence witness found")

// maxWitnessSteps bounds the search for a concrete value of one input word.
const maxWitnessSteps = 1 << 20

// Equivalent reports whether the seccomp filters a and b return the same
// verdict for every input. When they do not, it returns an input on which
// they differ; running both programs on it (see [NewFilter]) gives different
// return values.
//
// The comparison is a decision over all of struct seccomp_data: the
// architecture and number words, the twelve argument halves and the two
// instruction pointer words, and over the whole 32-bit return value, action
// and data bits alike. Equal programs are equal on architectures neither
// knows. No syscall table is involved; the programs are compared as numbers.
//
// The two programs are run symbolically side by side, as [Decompile] runs one:
// every path through a constrains each input word as an unsigned range, known
// bits and excluded masked values, and b is run under that constraint. The
// result is exact for the programs it models and an error otherwise, never a
// guess. It models what [Policy.Compile] and libseccomp emit: loads of whole
// words, LD/LDX of constants and of the length, scratch memory and the X
// register, AND with a constant, ALU on constants, equality, unsigned ordering
// and bit tests of a word, of a word ANDed with a constant (equality and bit
// tests only) or of a constant, jumps, and returns of constants. It fails
// with an error wrapping [ErrNotRepresentable] (a [*DecompileError]) for
// arithmetic other than AND on an input word, for a test that compares two
// input-derived values, for an ordering test on a masked word and for a
// return of an input-derived value.
//
// [DecompileByteOrder] says which half of a 64-bit argument or of the
// instruction pointer comes first in the programs' input, and so how the
// witness maps to the words they test; the default is little endian.
// [DecompileBudget], [DecompilePaths] and [DecompileMemory] bound the
// executed instructions, the paths (those of the first program and the pairs
// with a path of the second) and the symbolic state held, and fail with
// [ErrDecompileBudget]. The other options are ignored.
// Both programs must pass [ValidateFilter], whose error is returned.
func Equivalent(a, b []cbpf.RawInstruction, opts ...DecompileOption) (equal bool, witness *Data, err error) {
	equal, witness, _, err = equivalent(a, b, newDecompileConfig(opts))
	return equal, witness, err
}

// equivalent is [Equivalent] with the totals of the run.
func equivalent(a, b []cbpf.RawInstruction, cfg decompileConfig) (equal bool, witness *Data, cnt *counters, err error) {
	if _, err := isBigEndian(cfg.order); err != nil {
		return false, nil, cnt, fmt.Errorf("seccomp: equivalent: %w", err)
	}
	if err := ValidateFilter(a); err != nil {
		return false, nil, cnt, fmt.Errorf("seccomp: equivalent: first program: %w", err)
	}
	if err := ValidateFilter(b); err != nil {
		return false, nil, cnt, fmt.Errorf("seccomp: equivalent: second program: %w", err)
	}
	cnt = &counters{steps: cfg.used}
	ea := &explorer{prog: a, cfg: cfg, product: true, c: cnt}
	eb := &explorer{prog: b, cfg: cfg, product: true, c: cnt}
	var (
		retA  uint32
		found *Data
	)
	eb.onLeaf = func(retB uint32, st *dstate) error {
		cnt.paths++
		if cnt.paths > cfg.maxPaths {
			return fmt.Errorf("%w: more than %d paths (see DecompilePaths)", ErrDecompileBudget, cfg.maxPaths)
		}
		if retA == retB {
			return nil
		}
		d, ok, err := witnessData(&st.words, cfg.order)
		if err != nil {
			return err
		}
		if !ok {
			return nil // the constraints of this path have no solution
		}
		found = d
		return errWitness
	}
	ea.onLeaf = func(act uint32, st *dstate) error {
		cnt.paths++
		if cnt.paths > cfg.maxPaths {
			return fmt.Errorf("%w: more than %d paths (see DecompilePaths)", ErrDecompileBudget, cfg.maxPaths)
		}
		retA = act
		start := newDstate()
		start.words = st.words
		eb.base, eb.nodeBytes, eb.depth = ea.mem(), 0, 0
		if err := eb.checkMem(); err != nil {
			return err
		}
		return eb.run(start)
	}
	switch err := ea.run(newDstate()); {
	case err == nil:
		return true, nil, cnt, nil
	case !errors.Is(err, errWitness):
		return false, nil, cnt, err
	}
	fa, err := NewFilter(a, cfg.order)
	if err != nil {
		return false, nil, cnt, err
	}
	fb, err := NewFilter(b, cfg.order)
	if err != nil {
		return false, nil, cnt, err
	}
	ra, err := fa.Run(found)
	if err != nil {
		return false, nil, cnt, fmt.Errorf("seccomp: equivalent: running the first program on the witness: %w", err)
	}
	rb, err := fb.Run(found)
	if err != nil {
		return false, nil, cnt, fmt.Errorf("seccomp: equivalent: running the second program on the witness: %w", err)
	}
	if ra == rb {
		return false, nil, cnt, fmt.Errorf("seccomp: equivalent: internal error: the witness %+v gives %v from both programs", *found, ra)
	}
	return false, found, cnt, nil
}

// witnessData builds an input that satisfies the constraints of every word.
// ok is false when some word has no value left.
func witnessData(words *[nWords]wcons, order binary.ByteOrder) (d *Data, ok bool, err error) {
	var buf [DataSize]byte
	for i := range words {
		v, found, err := words[i].pick()
		if err != nil {
			return nil, false, err
		}
		if !found {
			return nil, false, nil
		}
		order.PutUint32(buf[4*i:], v)
	}
	d = new(Data)
	if err := d.Unmarshal(buf[:], order); err != nil {
		return nil, false, err
	}
	return d, true, nil
}

// pick returns the smallest value the constraints allow. The search skips an
// excluded class at a time; it fails with an error only when it cannot decide
// within a bounded number of steps.
func (w *wcons) pick() (v uint32, ok bool, err error) {
	cand := uint64(w.lo)
next:
	for step := 0; step < maxWitnessSteps; step++ {
		if cand > uint64(w.hi) {
			return 0, false, nil
		}
		if w.km != 0 {
			m, found := nextMatch(uint32(cand), w.km, w.kv)
			if !found || uint64(m) > uint64(w.hi) {
				return 0, false, nil
			}
			cand = uint64(m)
		}
		c := uint32(cand)
		for n := w.nots; n != nil; n = n.next {
			if c&n.m != n.v {
				continue
			}
			if n.m == 0 {
				return 0, false, nil
			}
			// Skip to the next block that differs from c in a masked bit.
			low := uint32(1) << bits.TrailingZeros32(n.m)
			cand = uint64(c|(low-1)) + 1
			continue next
		}
		return c, true, nil
	}
	return 0, false, &DecompileError{PC: -1, Reason: "no witness value found within the search limit"}
}

// EquivalentStack reports whether two stacks of seccomp filters give every
// input the same verdict. Each stack lists the programs of one process, oldest
// first, as PTRACE_SECCOMP_GET_FILTER returns them or as they were installed.
// The verdict of a stack for an input is what the kernel returns: it runs
// every program and keeps the result [CombineVerdicts] gives for their
// verdicts. A stack with no program has no filter, and the kernel allows every
// call ([ActAllow]). When the stacks differ, EquivalentStack returns an input
// on which they do; running each program (see [NewFilter]) and combining the
// verdicts gives a different result for each stack. It does not say which
// program made the difference.
//
// The stacks need not have the same depth or the same programs: a stack is
// equal to any other that gives the same verdicts, such as the one program
// that [Stack] and [Policy.Compile] make of its layers. Reordering programs
// changes the verdict only where two return the same action class with
// different data (two errnos), because the newest of those wins.
//
// The comparison is exact over all of struct seccomp_data, as [Equivalent]
// compares two programs, and fails with the same errors for programs it cannot
// model. [DecompileByteOrder], [DecompileBudget], [DecompilePaths] and
// [DecompileMemory] apply to the whole call: the budget is shared by every
// program of both stacks. The other options are ignored. Every program must
// pass [ValidateFilter], whose error is returned with the stack and the index
// of the program.
//
// Cost model. The engine runs the first program of the first stack
// symbolically and, at each path to a return, runs the second program from
// that path's constraints, then the third, and so on through the programs of
// the first stack and then those of the second. Every program therefore runs
// under the constraints of the combined path that leads to it. A test the
// constraints already decide costs one step and forks nothing, and a branch
// they exclude is dropped, so intersecting the regions of different programs
// costs nothing for the empty ones. A call number a program names pins the
// path to one value, and each later program walks to its verdict for that
// number in one pass over its instructions. The combined paths are the
// regions on which no program changes verdict; their number is close to the
// sum of the rules over the programs, not the product. Each path costs one
// pass over every program that follows, so the total is about
// (combined paths) x (instructions of the programs after it), on the order
// of (d x n)^2 / 2 steps for d programs of n instructions. Sixteen of
// the largest systemd programs of the test data (10,322 instructions in all)
// compare with themselves in 270,000 steps, 11 ms and 10 KB of engine state;
// sixteen programs of 500 numbered rules, which no real unit comes close to,
// need more than the default [DecompileBudget] and fail with
// [ErrDecompileBudget]. The state held is one saved state per open fork and
// the exclusions of the current path, so it follows the rules of one program,
// not the depth. The worst case, programs that test many unrelated arguments
// in each rule, is exponential in the number of such tests, as with
// [Equivalent]; such a call fails with [ErrDecompileBudget] naming the limit.
// Only paths that reach the end of both stacks count against [DecompilePaths].
func EquivalentStack(a, b [][]cbpf.RawInstruction, opts ...DecompileOption) (equal bool, witness *Data, err error) {
	equal, witness, _, err = equivalentStack(a, b, newDecompileConfig(opts))
	return equal, witness, err
}

// equivalentStack is [EquivalentStack] with the totals of the run.
func equivalentStack(a, b [][]cbpf.RawInstruction, cfg decompileConfig) (equal bool, witness *Data, cnt *counters, err error) {
	if _, err := isBigEndian(cfg.order); err != nil {
		return false, nil, cnt, fmt.Errorf("seccomp: equivalent stack: %w", err)
	}
	for i, p := range a {
		if err := ValidateFilter(p); err != nil {
			return false, nil, cnt, fmt.Errorf("seccomp: equivalent stack: first stack, program %d: %w", i, err)
		}
	}
	for i, p := range b {
		if err := ValidateFilter(p); err != nil {
			return false, nil, cnt, fmt.Errorf("seccomp: equivalent stack: second stack, program %d: %w", i, err)
		}
	}
	cnt = new(counters)
	progs := slices.Concat(a, b)
	na := len(a)
	if len(progs) == 0 {
		return true, nil, cnt, nil
	}
	verdicts := make([]Action, len(progs))
	exps := make([]*explorer, len(progs))
	var found *Data
	for j := range progs {
		exps[j] = &explorer{prog: progs[j], cfg: cfg, product: true, c: cnt}
	}
	last := len(progs) - 1
	for j, e := range exps {
		e.onLeaf = func(act uint32, st *dstate) error {
			verdicts[j] = Action(act)
			if j < last {
				next := exps[j+1]
				start := newDstate()
				start.words = st.words
				next.base, next.nodeBytes, next.depth = e.mem(), 0, 0
				if err := next.checkMem(); err != nil {
					return err
				}
				return next.run(start)
			}
			cnt.paths++
			if cnt.paths > cfg.maxPaths {
				return fmt.Errorf("%w: more than %d paths (see DecompilePaths)", ErrDecompileBudget, cfg.maxPaths)
			}
			if CombineVerdicts(verdicts[:na]...) == CombineVerdicts(verdicts[na:]...) {
				return nil
			}
			d, ok, err := witnessData(&st.words, cfg.order)
			if err != nil {
				return err
			}
			if !ok {
				return nil // the constraints of this path have no solution
			}
			found = d
			return errWitness
		}
	}
	switch err := exps[0].run(newDstate()); {
	case err == nil:
		return true, nil, cnt, nil
	case !errors.Is(err, errWitness):
		return false, nil, cnt, err
	}
	ra, err := runStack(a, found, cfg.order)
	if err != nil {
		return false, nil, cnt, fmt.Errorf("seccomp: equivalent stack: running the first stack on the witness: %w", err)
	}
	rb, err := runStack(b, found, cfg.order)
	if err != nil {
		return false, nil, cnt, fmt.Errorf("seccomp: equivalent stack: running the second stack on the witness: %w", err)
	}
	if ra == rb {
		return false, nil, cnt, fmt.Errorf("seccomp: equivalent stack: internal error: the witness %+v gives %v from both stacks", *found, ra)
	}
	return false, found, cnt, nil
}

// runStack runs every program of a stack on d and combines the verdicts.
func runStack(stack [][]cbpf.RawInstruction, d *Data, order binary.ByteOrder) (Action, error) {
	verdicts := make([]Action, len(stack))
	for i, p := range stack {
		f, err := NewFilter(p, order)
		if err != nil {
			return 0, err
		}
		if verdicts[i], err = f.Run(d); err != nil {
			return 0, err
		}
	}
	return CombineVerdicts(verdicts...), nil
}
