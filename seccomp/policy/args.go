package policy

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/seccomp"
)

// The operators of matchArgs. They follow Tetragon's ArgSelector where the
// meaning is the same (see tetragon.go); GreaterEqual, LessEqual, AllBitsSet,
// NoBitsSet and MaskedEqual are ours.
const (
	opEqual        = "Equal"
	opNotEqual     = "NotEqual"
	opGreaterThan  = "GreaterThan"
	opLessThan     = "LessThan"
	opGreaterEqual = "GreaterEqual"
	opLessEqual    = "LessEqual"
	opInRange      = "InRange"
	opNotInRange   = "NotInRange"
	opMask         = "Mask"
	opAllBitsSet   = "AllBitsSet"
	opNoBitsSet    = "NoBitsSet"
	opMaskedEqual  = "MaskedEqual"
)

// operatorNames are the operators of matchArgs, in the order of the
// documentation.
var operatorNames = []string{
	opEqual, opNotEqual, opGreaterThan, opLessThan, opGreaterEqual, opLessEqual,
	opInRange, opNotInRange, opMask, opAllBitsSet, opNoBitsSet, opMaskedEqual,
}

// maxAlternatives bounds the rules one source rule may lower to.
const maxAlternatives = 256

// multiplexed are the calls that i386 routes through socketcall or ipc:
// the library cannot test their arguments there, so a conditional rule on
// them must not apply to i386.
var multiplexed = map[string]string{
	"socket": "socketcall", "socketpair": "socketcall", "bind": "socketcall", "connect": "socketcall",
	"listen": "socketcall", "accept": "socketcall", "getsockname": "socketcall", "getpeername": "socketcall",
	"send": "socketcall", "recv": "socketcall", "sendto": "socketcall", "recvfrom": "socketcall",
	"shutdown": "socketcall", "setsockopt": "socketcall", "getsockopt": "socketcall", "sendmsg": "socketcall",
	"recvmsg": "socketcall", "accept4": "socketcall", "recvmmsg": "socketcall", "sendmmsg": "socketcall",
	"semop": "ipc", "semget": "ipc", "semctl": "ipc", "semtimedop": "ipc", "msgsnd": "ipc", "msgrcv": "ipc",
	"msgget": "ipc", "msgctl": "ipc", "shmat": "ipc", "shmdt": "ipc", "shmget": "ipc", "shmctl": "ipc",
}

// is32bit reports whether a compares the low 32 bits of every argument.
func is32bit(a seccomp.Arch) bool {
	return a == seccomp.ArchI386 || a == seccomp.ArchARM || a == seccomp.ArchX32
}

// declaredWidth returns the width in bits of argument idx of the call on
// the 64-bit ABIs, from the table generated from syscalls.h. known is false
// when the table does not have the call; nargs is its number of arguments.
func declaredWidth(name string, idx int) (width int, known bool, nargs int) {
	ws, ok := argWidths[name]
	if !ok {
		return 64, false, 0
	}

	if idx >= len(ws) {
		return 64, true, len(ws)
	}

	return int(ws[idx]), true, len(ws)
}

// ArgWidth returns the width in bits of argument index of the system call
// on the 64-bit ABIs, as the kernel declares it: 32 for an int or
// unsigned int, 64 for a pointer, long or size_t. It is the default width of
// a matchArgs entry. ok is false when the call is not in the table or has
// fewer arguments. The 32-bit ABIs compare 32 bits whatever the table says.
func ArgWidth(call string, index int) (bits int, ok bool) {
	w, known, nargs := declaredWidth(call, index)

	return w, known && index >= 0 && index < nargs
}

// argProblem is a finding about one entry of matchArgs, with the path of the
// field below the rule.
type argProblem struct {
	path string
	code string
	msg  string
}

// parseValue evaluates a value on architecture a: an integer, a constant or
// a "|"-joined list of them. A negative integer is its two's complement.
func parseValue(s string, a seccomp.Arch) (uint64, string) {
	var out uint64

	for _, term := range strings.Split(s, "|") {
		term = strings.TrimSpace(term)
		if term == "" {
			return 0, fmt.Sprintf("value %q has an empty term", s)
		}

		v, msg := parseTerm(term, a)
		if msg != "" {
			return 0, msg
		}

		out |= v
	}

	return out, ""
}

func parseTerm(t string, a seccomp.Arch) (uint64, string) {
	switch c := t[0]; {
	case c == '-':
		n, err := strconv.ParseInt(t, 0, 64)
		if err != nil {
			return 0, fmt.Sprintf("invalid integer %q", t)
		}

		return uint64(n), ""
	case c >= '0' && c <= '9':
		n, err := strconv.ParseUint(t, 0, 64)
		if err != nil {
			return 0, fmt.Sprintf("invalid integer %q", t)
		}

		return n, ""
	}

	if c, ok := lookupConst(t); ok {
		if v, ok := c.on(a); ok {
			return v, ""
		}
	}

	return 0, constHint(t, a)
}

// fit checks that v is a value of a width-bit argument and returns it cut
// to that width: a negative number that fits is taken modulo 2^width.
func fit(v uint64, width int) (uint64, bool) {
	if width >= 64 {
		return v, true
	}

	limit := uint64(1)<<width - 1
	if v <= limit {
		return v, true
	}

	// A negative number: all bits above the width, and the top bit of the
	// width, are set.
	if ^v>>(width-1) == 0 {
		return v & limit, true
	}

	return 0, false
}

func domainMax(width int) uint64 {
	if width >= 64 {
		return ^uint64(0)
	}

	return uint64(1)<<width - 1
}

// lowerMatchArgs lowers the entries of matchArgs, ANDed, to alternatives:
// a list of conjunctions of conditions, ORed. An empty result matches
// nothing; an empty conjunction among them matches everything. The problems
// are the reasons the entries cannot be lowered for this call on arch a.
func lowerMatchArgs(args []MatchArg, a seccomp.Arch, name string) ([][]seccomp.Cond, []argProblem) {
	var probs []argProblem

	alts := [][]seccomp.Cond{nil}

	for j := range args {
		entry, ps := lowerEntry(&args[j], j, a, name)
		probs = append(probs, ps...)

		if len(ps) > 0 {
			continue
		}

		if len(alts)*len(entry) > maxAlternatives {
			probs = append(probs, argProblem{
				path: fmt.Sprintf("matchArgs[%d]", j),
				code: CodeArgsTooMany,
				msg:  fmt.Sprintf("the entries lower to more than %d rules for %s; split the rule", maxAlternatives, name),
			})

			return nil, probs
		}

		next := make([][]seccomp.Cond, 0, len(alts)*len(entry))

		for _, x := range alts {
			for _, y := range entry {
				next = append(next, append(slices.Clone(x), y...))
			}
		}

		alts = next
	}

	if len(probs) > 0 {
		return nil, probs
	}

	return dedupeAlts(alts), nil
}

func dedupeAlts(alts [][]seccomp.Cond) [][]seccomp.Cond {
	seen := map[string]bool{}
	out := alts[:0:0]

	for _, a := range alts {
		k := fmt.Sprint(a)
		if !seen[k] {
			seen[k] = true

			out = append(out, a)
		}
	}

	return out
}

// entryShape checks what does not depend on the call or the architecture:
// the index, the operator, the number of values, the mask and the width.
func entryShape(e *MatchArg) []argProblem {
	var probs []argProblem

	bad := func(path, code, format string, args ...any) {
		probs = append(probs, argProblem{path: path, code: code, msg: fmt.Sprintf(format, args...)})
	}

	switch {
	case !e.hasIndex:
		bad("", CodeRequired, "index is required")
	case e.Index < 0 || e.Index > 5:
		bad(".index", CodeArgsIndex, "index must be 0 to 5, not %d", e.Index)
	}

	if e.Width != 0 && e.Width != 32 && e.Width != 64 {
		bad(".width", CodeArgsWidth, "width must be 32 or 64, not %d", e.Width)
	}

	if e.Operator == "" {
		bad("", CodeRequired, "operator is required")

		return probs
	}

	if !slices.Contains(operatorNames, e.Operator) {
		if hint, ok := tetragonOperators[e.Operator]; ok {
			bad(".operator", CodeTetragon, "operator %s: %s", e.Operator, hint)
		} else if h := closest(operatorNames, e.Operator); h != "" {
			bad(".operator", CodeArgsOperator, "unknown operator %q (did you mean %s?)", e.Operator, h)
		} else {
			bad(".operator", CodeArgsOperator, "unknown operator %q (known: %s)", e.Operator, strings.Join(operatorNames, ", "))
		}

		return probs
	}

	if e.Mask != "" && e.Operator != opMaskedEqual {
		bad(".mask", CodeArgsOperator, "mask only applies to MaskedEqual")
	}

	if e.Operator == opMaskedEqual && e.Mask == "" {
		bad("", CodeRequired, "MaskedEqual needs a mask")
	}

	n := len(e.Values)

	switch e.Operator {
	case opGreaterThan, opLessThan, opGreaterEqual, opLessEqual:
		if n != 1 {
			bad(".values", CodeArgsOperator, "%s compares with exactly one value, not %d", e.Operator, n)
		}
	default:
		if n == 0 {
			bad(".values", CodeRequired, "values is required and must not be empty")
		}
	}

	return probs
}

// entryWidth is the width that the conditions of an entry compare: the
// declared width unless the entry gives one.
func entryWidth(e *MatchArg, name string) int {
	if e.Width != 0 {
		return e.Width
	}

	w, _, _ := declaredWidth(name, e.Index)

	return w
}

func lowerEntry(e *MatchArg, j int, a seccomp.Arch, name string) ([][]seccomp.Cond, []argProblem) {
	base := fmt.Sprintf("matchArgs[%d]", j)

	var probs []argProblem

	bad := func(path, code, format string, args ...any) {
		probs = append(probs, argProblem{path: base + path, code: code, msg: fmt.Sprintf(format, args...)})
	}

	if _, known, nargs := declaredWidth(name, e.Index); known && e.Index >= nargs {
		bad(".index", CodeArgsIndex, "%s has %d arguments, not %d", name, nargs, e.Index+1)

		return nil, probs
	}

	w := entryWidth(e, name)

	// The width the comparison has on this ABI: a 32-bit ABI compares the
	// low word whatever the declared width.
	ew := w
	if is32bit(a) {
		ew = 32
	}

	var cw uint8
	if w == 32 {
		cw = 32
	}

	val := func(s, path string) (uint64, bool) {
		v, msg := parseValue(s, a)
		if msg != "" {
			bad(path, CodeArgsValue, "%s", msg)

			return 0, false
		}

		f, ok := fit(v, ew)
		if !ok {
			where := "of the argument"
			if is32bit(a) && w > 32 {
				where = "compared on the 32-bit ABIs (i386, arm, x32); limit the rule to the other architectures"
			}

			bad(path, CodeArgsValue, "%s is %#x, which does not fit the %d bits %s", s, v, ew, where)

			return 0, false
		}

		return f, true
	}

	idx := uint8(e.Index)
	cond := func(op seccomp.Op, v uint64) seccomp.Cond {
		return seccomp.Cond{Arg: idx, Op: op, Value: v, Width: cw}
	}
	masked := func(mask, v uint64) seccomp.Cond {
		return seccomp.Cond{Arg: idx, Op: seccomp.OpMaskedEqual, Value: mask, ValueTwo: v, Width: cw}
	}

	values := make([]uint64, 0, len(e.Values))

	if sp := entryShape(e); len(sp) > 0 {
		for _, p := range sp {
			p.path = base + p.path
			probs = append(probs, p)
		}

		return nil, probs
	}

	// Operators that take a plain list of values.
	switch e.Operator {
	case opInRange, opNotInRange:
	default:
		for k, s := range e.Values {
			if v, ok := val(s, fmt.Sprintf(".values[%d]", k)); ok {
				values = append(values, v)
			}
		}
	}

	if len(probs) > 0 {
		return nil, probs
	}

	var alts [][]seccomp.Cond

	switch e.Operator {
	case opEqual:
		for _, v := range values {
			alts = append(alts, []seccomp.Cond{cond(seccomp.OpEqual, v)})
		}
	case opNotEqual:
		conj := make([]seccomp.Cond, 0, len(values))
		for _, v := range values {
			conj = append(conj, cond(seccomp.OpNotEqual, v))
		}

		alts = [][]seccomp.Cond{conj}
	case opGreaterThan:
		alts = [][]seccomp.Cond{{cond(seccomp.OpGreaterThan, values[0])}}
	case opLessThan:
		alts = [][]seccomp.Cond{{cond(seccomp.OpLessThan, values[0])}}
	case opGreaterEqual:
		alts = [][]seccomp.Cond{{cond(seccomp.OpGreaterEqual, values[0])}}
	case opLessEqual:
		alts = [][]seccomp.Cond{{cond(seccomp.OpLessEqual, values[0])}}
	case opInRange, opNotInRange:
		ranges, rp := parseRanges(e, base, val)
		probs = append(probs, rp...)

		if len(rp) > 0 {
			return nil, probs
		}

		if e.Operator == opInRange {
			for _, r := range ranges {
				alts = append(alts, rangeConds(r, ew, cond))
			}

			break
		}

		for _, gap := range gaps(ranges, ew) {
			alts = append(alts, rangeConds(gap, ew, cond))
		}
	case opMask:
		var all uint64
		for _, v := range values {
			all |= v
		}

		if all == 0 {
			bad(".values", CodeArgsValue, "Mask needs at least one bit set in its values")

			return nil, probs
		}

		for b := range 64 {
			if all&(1<<b) != 0 {
				alts = append(alts, []seccomp.Cond{masked(1<<b, 1<<b)})
			}
		}
	case opAllBitsSet, opNoBitsSet:
		var all uint64
		for _, v := range values {
			all |= v
		}

		if all == 0 {
			bad(".values", CodeArgsValue, "%s needs at least one bit set in its values", e.Operator)

			return nil, probs
		}

		datum := all
		if e.Operator == opNoBitsSet {
			datum = 0
		}

		alts = [][]seccomp.Cond{{masked(all, datum)}}
	case opMaskedEqual:
		mask, ok := val(e.Mask, ".mask")
		if !ok {
			return nil, probs
		}

		for k, v := range values {
			if v&^mask != 0 {
				bad(fmt.Sprintf(".values[%d]", k), CodeArgsValue, "value %s has bits outside the mask %s, so it can never match", e.Values[k], e.Mask)

				return nil, probs
			}

			alts = append(alts, []seccomp.Cond{masked(mask, v)})
		}
	}

	if len(alts) > maxAlternatives {
		bad("", CodeArgsTooMany, "the entry lowers to %d rules for %s, more than %d; split the rule", len(alts), name, maxAlternatives)

		return nil, probs
	}

	return alts, probs
}

// valueRange is an inclusive range of an unsigned argument.
type valueRange struct{ lo, hi uint64 }

func parseRanges(e *MatchArg, base string, val func(s, path string) (uint64, bool)) ([]valueRange, []argProblem) {
	var (
		out   []valueRange
		probs []argProblem
	)

	for k, s := range e.Values {
		path := fmt.Sprintf("%s.values[%d]", base, k)

		lo, hi, ok := strings.Cut(s, ":")
		if !ok {
			probs = append(probs, argProblem{path, CodeArgsValue, fmt.Sprintf("%s: expected \"min:max\"", s)})

			continue
		}

		l, ok1 := val(strings.TrimSpace(lo), fmt.Sprintf(".values[%d]", k))
		h, ok2 := val(strings.TrimSpace(hi), fmt.Sprintf(".values[%d]", k))

		if !ok1 || !ok2 {
			continue
		}

		if l > h {
			probs = append(probs, argProblem{path, CodeArgsValue, fmt.Sprintf("%s: the range is empty, %#x is above %#x", s, l, h)})

			continue
		}

		out = append(out, valueRange{l, h})
	}

	return out, probs
}

// rangeConds are the conditions of one range: a bound is left out when it
// is the end of the domain.
func rangeConds(r valueRange, width int, cond func(seccomp.Op, uint64) seccomp.Cond) []seccomp.Cond {
	var out []seccomp.Cond

	if r.lo > 0 {
		out = append(out, cond(seccomp.OpGreaterEqual, r.lo))
	}

	if r.hi < domainMax(width) {
		out = append(out, cond(seccomp.OpLessEqual, r.hi))
	}

	return out
}

// gaps returns the ranges of the domain that none of ranges covers.
func gaps(ranges []valueRange, width int) []valueRange {
	rs := slices.Clone(ranges)
	sort.Slice(rs, func(i, j int) bool { return rs[i].lo < rs[j].lo })

	var out []valueRange

	max := domainMax(width)
	next := uint64(0) // the lowest value not yet covered

	covered := false // next has wrapped past max

	for _, r := range rs {
		if covered {
			break
		}

		if r.lo > next {
			out = append(out, valueRange{next, r.lo - 1})
		}

		if r.hi == max {
			covered = true

			continue
		}

		next = max64(next, r.hi+1)
	}

	if !covered {
		out = append(out, valueRange{next, max})
	}

	return out
}

func max64(a, b uint64) uint64 {
	if a > b {
		return a
	}

	return b
}
