package seccomp

import (
	"slices"
	"strconv"

	"github.com/tehmaze/bpf/cbpf"
)

// The optimizer rewrites the compiled filter without changing its verdict
// on any input. It works on the instructions the compiler recorded, before
// layout, as a graph whose edges all point forward:
//
//   - jumps to a JA go straight to its target, and a conditional jump
//     whose two targets are the same becomes no jump at all;
//   - a value-range analysis of the accumulator removes loads of a word
//     that A already holds on every path, loads whose value nothing reads,
//     ANDs that change nothing, and comparisons whose outcome is already
//     known;
//   - the two comparisons with which the binary search singles out one
//     number become one equality test, and a small subtree of the search
//     becomes a sequence of tests when that is shorter and no input runs
//     more comparisons;
//   - identical instructions with identical successors are merged, from
//     the RETs up: the RET copies of the tree islands, and argument tests
//     that several syscalls or architectures share;
//   - the graph is laid out again, keeping one pooled copy of each RET
//     value within reach of the 8-bit jumps that use it.
//
// The compiler keeps its own layout when the rewrite is not shorter.

// optNode is one instruction of the optimizer graph. For a load or an AND,
// t is the next instruction; for a conditional jump, t and f are the
// targets; for a JA, t is the target.
type optNode struct {
	op   uint16
	k    uint32
	t, f int
}

func (n *optNode) isCond() bool {
	switch n.op {
	case opJEQ, opJGT, opJGE:
		return true
	}
	return false
}

// optGraph is the program as a graph. Node i only jumps to nodes > i.
type optGraph struct {
	nodes []optNode
	entry int
	in    []accState // state of A at each node, from the last simplify
}

// graph converts the recorded instructions. It reports false for anything
// the optimizer does not handle: unknown opcodes or labels, or a jump that
// does not go forward.
func (a *assembler) graph() (*optGraph, bool) {
	n := len(a.items)
	g := &optGraph{nodes: make([]optNode, n)}
	target := func(i int, l label) (int, bool) {
		if l == fall {
			return i + 1, i+1 < n
		}
		j, ok := a.binds[l]
		return j, ok && j > i && j < n
	}
	for i, it := range a.items {
		nd := optNode{op: it.op, k: it.k}
		var ok bool
		switch it.op {
		case opLdAbsW, opAndK:
			nd.t, ok = i+1, i+1 < n
		case opRetK:
			ok = true
		case opJA:
			nd.t, ok = target(i, it.t)
		case opJEQ, opJGT, opJGE:
			var okT, okF bool
			nd.t, okT = target(i, it.t)
			nd.f, okF = target(i, it.f)
			ok = okT && okF
		}
		if !ok {
			return nil, false
		}
		g.nodes[i] = nd
	}
	return g, n > 0
}

// accState is what the analysis knows about A at an instruction: whether
// it holds the word at off, masked by mask, and the range of its value.
type accState struct {
	known     bool
	off, mask uint32
	lo, hi    uint32
}

var anyAcc = accState{hi: 0xffffffff}

func meetAcc(x, y accState) accState {
	out := accState{lo: min(x.lo, y.lo), hi: max(x.hi, y.hi)}
	if x.known && y.known && x.off == y.off && x.mask == y.mask {
		out.known, out.off, out.mask = true, x.off, x.mask
	}
	return out
}

// refine returns the state of A on the true (taken) or false side of a
// conditional jump, and false if that side can never be taken.
func refine(s accState, op uint16, k uint32, taken bool) (accState, bool) {
	switch op {
	case opJEQ:
		if taken {
			if k < s.lo || k > s.hi {
				return s, false
			}
			s.lo, s.hi = k, k
			return s, true
		}
		if s.lo == k && s.hi == k {
			return s, false
		}
		if s.lo == k {
			s.lo++
		}
		if s.hi == k {
			s.hi--
		}
	case opJGT:
		if taken {
			if s.hi <= k {
				return s, false
			}
			s.lo = max(s.lo, k+1)
			return s, true
		}
		if s.lo > k {
			return s, false
		}
		s.hi = min(s.hi, k)
	default: // JGE
		if taken {
			if s.hi < k {
				return s, false
			}
			s.lo = max(s.lo, k)
			return s, true
		}
		if s.lo >= k {
			return s, false
		}
		s.hi = min(s.hi, k-1)
	}
	return s, true
}

// simplify threads jumps, removes redundant and dead loads and folds
// comparisons with a known outcome. It reports whether anything changed.
func (g *optGraph) simplify() bool {
	n := len(g.nodes)
	skip := make([]int, n) // node -> the node it is replaced by, or -1
	for i := range skip {
		skip[i] = -1
	}
	resolve := func(i int) int {
		for {
			switch {
			case g.nodes[i].op == opJA:
				i = g.nodes[i].t
			case skip[i] >= 0:
				i = skip[i]
			default:
				return i
			}
		}
	}
	in := make([]accState, n)
	reached := make([]bool, n)
	push := func(j int, s accState) {
		j = resolve(j)
		if reached[j] {
			in[j] = meetAcc(in[j], s)
		} else {
			in[j], reached[j] = s, true
		}
	}
	changed := false
	push(g.entry, anyAcc)
	for i := range g.nodes {
		if !reached[i] || skip[i] >= 0 || g.nodes[i].op == opJA {
			continue
		}
		nd := &g.nodes[i]
		s := in[i]
		switch nd.op {
		case opLdAbsW, opAndK:
			next := resolve(nd.t)
			dead := g.nodes[next].op == opLdAbsW || g.nodes[next].op == opRetK
			var redundant bool
			if nd.op == opLdAbsW {
				redundant = s.known && s.off == nd.k && s.mask == 0xffffffff
			} else {
				redundant = s.known && s.mask&nd.k == s.mask
			}
			if dead || redundant {
				skip[i], changed = next, true
				push(next, s)
				continue
			}
			nd.t = next
			if nd.op == opLdAbsW {
				push(next, accState{known: true, off: nd.k, mask: 0xffffffff, hi: 0xffffffff})
			} else {
				push(next, accState{known: s.known, off: s.off, mask: s.mask & nd.k, hi: min(s.hi, nd.k)})
			}
		case opJEQ, opJGT, opJGE:
			t, f := resolve(nd.t), resolve(nd.f)
			st, okT := refine(s, nd.op, nd.k, true)
			sf, okF := refine(s, nd.op, nd.k, false)
			switch {
			case t == f:
				skip[i], changed = t, true
				push(t, s)
			case !okF:
				skip[i], changed = t, true
				push(t, st)
			case !okT:
				skip[i], changed = f, true
				push(f, sf)
			default:
				nd.t, nd.f = t, f
				push(t, st)
				push(f, sf)
			}
		}
	}
	// Edges of nodes visited before their target was replaced.
	for i := range g.nodes {
		nd := &g.nodes[i]
		if !reached[i] || skip[i] >= 0 || nd.op == opJA || nd.op == opRetK {
			continue
		}
		if t := resolve(nd.t); t != nd.t {
			nd.t, changed = t, true
		}
		if nd.isCond() {
			if f := resolve(nd.f); f != nd.f {
				nd.f, changed = f, true
			}
		}
	}
	if e := resolve(g.entry); e != g.entry {
		g.entry, changed = e, true
	}
	g.in = in
	return changed
}

// points rewrites the two comparisons with which the binary search singles
// out one number a into one: "A >= a ? (A >= a+1 ? D : X) : D" and
// "A >= a+1 ? D : (A >= a ? X : D)" are both "A == a ? X : D". The inner
// node stays for its other predecessors, if any. It reports whether
// anything changed.
func (g *optGraph) points() bool {
	changed := false
	for _, i := range g.reachable() {
		n := &g.nodes[i]
		if n.op != opJGE {
			continue
		}
		if m := &g.nodes[n.t]; m.op == opJGE && n.k != 0xffffffff && m.k == n.k+1 && m.t == n.f {
			n.op, n.t, changed = opJEQ, m.f, true
			continue
		}
		if m := &g.nodes[n.f]; m.op == opJGE && m.k != 0xffffffff && n.k == m.k+1 && m.f == n.t {
			n.op, n.k, n.t, n.f, changed = opJEQ, m.k, m.t, n.t, true
		}
	}
	return changed
}

// succs returns the successors of node i.
func (g *optGraph) succs(i int) []int {
	nd := &g.nodes[i]
	switch {
	case nd.op == opRetK:
		return nil
	case nd.isCond():
		return []int{nd.t, nd.f}
	}
	return []int{nd.t}
}

// reachable lists the nodes reachable from the entry, in index order.
func (g *optGraph) reachable() []int {
	seen := make([]bool, len(g.nodes))
	seen[g.entry] = true
	stack := []int{g.entry}
	out := []int{}
	for len(stack) > 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		out = append(out, i)
		for _, j := range g.succs(i) {
			if !seen[j] {
				seen[j] = true
				stack = append(stack, j)
			}
		}
	}
	slices.Sort(out)
	return out
}

// renumber drops unreachable nodes and numbers the others in a topological
// order, so that every edge points forward again.
func (g *optGraph) renumber() {
	n := len(g.nodes)
	state := make([]uint8, n) // 0 new, 1 on the stack, 2 done
	post := make([]int, 0, n)
	type frame struct{ i, next int }
	stack := []frame{{g.entry, 0}}
	state[g.entry] = 1
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		ss := g.succs(top.i)
		if top.next < len(ss) {
			j := ss[top.next]
			top.next++
			if state[j] == 0 {
				state[j] = 1
				stack = append(stack, frame{j, 0})
			}
			continue
		}
		state[top.i] = 2
		post = append(post, top.i)
		stack = stack[:len(stack)-1]
	}
	idx := make([]int, n)
	nodes := make([]optNode, len(post))
	for k, i := range slices.Backward(post) {
		_ = k
		idx[i] = len(post) - 1 - k
	}
	for _, i := range post {
		nd := g.nodes[i]
		nd.t, nd.f = idx[nd.t], idx[nd.f]
		nodes[idx[i]] = nd
	}
	g.nodes, g.entry, g.in = nodes, idx[g.entry], nil
}

// chainMax bounds the comparisons of a subtree that chains considers.
const chainMax = 8

// chains rewrites a subtree of comparisons on A as a sequence of tests
// when that is shorter and no input runs more comparisons than before:
// the tree spends two comparisons on a number that stands alone, a
// sequence one. The subtree is a node and the comparisons below it that
// have no other predecessor. Each value range of A ends at one leaf of the
// subtree; the leaf with no test of its own (the background) is where a
// value that passes all tests goes. It needs the states of the last
// simplify, and renumbers the graph when anything changed.
func (g *optGraph) chains() bool {
	if g.in == nil {
		return false
	}
	live := g.reachable()
	indeg := make([]int, len(g.nodes))
	for _, i := range live {
		for _, j := range g.succs(i) {
			indeg[j]++
		}
	}
	isCmp := func(i int) bool {
		switch g.nodes[i].op {
		case opJEQ, opJGT, opJGE:
			return true
		}
		return false
	}
	type piece struct {
		lo, hi uint32
		leaf   int
		depth  int
	}
	var (
		inner, queue   []int
		pieces, merged []piece
	)
	gone := make([]bool, len(g.nodes))
	changed := false
	for _, root := range live {
		if gone[root] || !isCmp(root) {
			continue
		}
		inner = append(inner[:0], root)
		queue = append(queue[:0], root)
		for len(queue) > 0 && len(inner) < chainMax {
			u := queue[0]
			queue = queue[1:]
			for _, v := range g.succs(u) {
				if len(inner) < chainMax && isCmp(v) && indeg[v] == 1 && !slices.Contains(inner, v) {
					inner = append(inner, v)
					queue = append(queue, v)
				}
			}
		}
		if len(inner) < 2 {
			continue
		}
		pieces = pieces[:0]
		var walk func(i int, set []span, depth int)
		walk = func(i int, set []span, depth int) {
			if len(set) == 0 {
				return
			}
			if !slices.Contains(inner, i) {
				for _, r := range set {
					pieces = append(pieces, piece{r.lo, r.hi, i, depth})
				}
				return
			}
			nd := &g.nodes[i]
			walk(nd.t, splitSpans(set, nd.op, nd.k, true), depth+1)
			walk(nd.f, splitSpans(set, nd.op, nd.k, false), depth+1)
		}
		lo, hi := g.in[root].lo, g.in[root].hi
		walk(root, []span{{lo, hi}}, 0)
		slices.SortFunc(pieces, func(x, y piece) int { return cmpU32(x.lo, y.lo) })
		merged = merged[:0]
		for _, p := range pieces {
			if n := len(merged); n > 0 && merged[n-1].leaf == p.leaf && merged[n-1].hi+1 == p.lo {
				merged[n-1].hi = p.hi
				merged[n-1].depth = min(merged[n-1].depth, p.depth)
				continue
			}
			merged = append(merged, p)
		}
		cost := func(p piece) int {
			if p.lo == p.hi || p.lo == lo || p.hi == hi {
				return 1
			}
			return 2
		}
		// Try each leaf as the background; keep the shortest sequence
		// that runs no input longer than the tree does. The tests run in
		// order of depth, the shallowest first.
		slices.SortStableFunc(merged, func(x, y piece) int { return x.depth - y.depth })
		bestBG, bestCost := -1, len(inner)
		for c, cand := range merged {
			bg := cand.leaf
			if slices.ContainsFunc(merged[:c], func(p piece) bool { return p.leaf == bg }) {
				continue // tried already
			}
			total, ok := 0, true
			for _, p := range merged {
				if p.leaf == bg {
					continue
				}
				total += cost(p)
				ok = ok && total <= p.depth
			}
			// The background is reached after all tests; merged is in
			// order of depth, so its shallowest piece is cand.
			if ok && total <= cand.depth && total < bestCost {
				bestBG, bestCost = bg, total
			}
		}
		if bestBG < 0 {
			continue
		}
		best := slices.DeleteFunc(merged, func(p piece) bool { return p.leaf == bestBG })
		// Emit the tests back to front; the first one takes the root's
		// place, so its predecessors need no change.
		next := bestBG
		for k := len(best) - 1; k >= 0; k-- {
			p := best[k]
			var nds []optNode
			switch {
			case p.lo == p.hi:
				nds = []optNode{{op: opJEQ, k: p.lo, t: p.leaf, f: next}}
			case p.hi == hi:
				nds = []optNode{{op: opJGE, k: p.lo, t: p.leaf, f: next}}
			case p.lo == lo:
				nds = []optNode{{op: opJGT, k: p.hi, t: next, f: p.leaf}}
			default:
				second := len(g.nodes)
				g.nodes = append(g.nodes, optNode{op: opJGT, k: p.hi, t: next, f: p.leaf})
				nds = []optNode{{op: opJGE, k: p.lo, t: second, f: next}}
			}
			if k == 0 {
				g.nodes[root] = nds[0]
			} else {
				next = len(g.nodes)
				g.nodes = append(g.nodes, nds[0])
			}
		}
		if len(best) == 0 {
			g.nodes[root] = optNode{op: opJEQ, t: bestBG, f: bestBG}
		}
		for _, i := range inner {
			gone[i] = true
		}
		changed = true
	}
	if changed {
		g.renumber()
	}
	return changed
}

// span is an inclusive range of values of A.
type span struct{ lo, hi uint32 }

// splitSpans returns the values of set for which the comparison op k is
// true (taken) or false.
func splitSpans(set []span, op uint16, k uint32, taken bool) []span {
	var out []span
	add := func(lo, hi uint32) {
		if lo <= hi {
			out = append(out, span{lo, hi})
		}
	}
	for _, r := range set {
		switch {
		case op == opJEQ && taken:
			if r.lo <= k && k <= r.hi {
				add(k, k)
			}
		case op == opJEQ:
			if k < r.lo || k > r.hi {
				add(r.lo, r.hi)
				continue
			}
			if k > r.lo {
				add(r.lo, k-1)
			}
			if k < r.hi {
				add(k+1, r.hi)
			}
		case op == opJGT && taken:
			if k < r.hi {
				add(max(r.lo, k+1), r.hi)
			}
		case op == opJGT:
			add(r.lo, min(r.hi, k))
		case op == opJGE && taken:
			add(max(r.lo, k), r.hi)
		default: // JGE, not taken
			if k > 0 {
				add(r.lo, min(r.hi, k-1))
			}
		}
	}
	return out
}

func cmpU32(x, y uint32) int {
	switch {
	case x < y:
		return -1
	case x > y:
		return 1
	}
	return 0
}

// share merges identical nodes: same instruction, same successors. A node
// that a load or AND falls through to only merges with one reached the same
// way, so that sharing never costs a JA. The representative of a class is
// its last member, so every edge still points forward. It reports whether
// anything changed.
func (g *optGraph) share() bool {
	type key struct {
		op     uint16
		k      uint32
		t, f   int
		viaOp  uint16
		viaK   uint32
		hasVia bool
	}
	live := g.reachable()
	type via struct {
		op uint16
		k  uint32
	}
	ft := make(map[int]via, len(live))
	for _, i := range live {
		if nd := &g.nodes[i]; nd.op == opLdAbsW || nd.op == opAndK {
			if _, ok := ft[nd.t]; !ok {
				ft[nd.t] = via{nd.op, nd.k}
			}
		}
	}
	rep := make([]int, len(g.nodes))
	for i := range rep {
		rep[i] = i
	}
	classes := make(map[key]int, len(live))
	changed := false
	for _, i := range slices.Backward(live) {
		nd := &g.nodes[i]
		k := key{op: nd.op, k: nd.k}
		switch {
		case nd.op == opRetK:
		case nd.isCond():
			nd.t, nd.f = rep[nd.t], rep[nd.f]
			k.t, k.f = nd.t, nd.f
		default:
			nd.t = rep[nd.t]
			k.t = nd.t
		}
		if v, ok := ft[i]; ok {
			k.viaOp, k.viaK, k.hasVia = v.op, v.k, true
		}
		if r, ok := classes[k]; ok {
			rep[i], changed = r, true
			continue
		}
		classes[k] = i
	}
	g.entry = rep[g.entry]
	return changed
}

// layout emits the graph through a [cbpf.Assembler]. Nodes are placed
// depth first, the false side before the true side, as the compiler does,
// and a node with several predecessors once all of them are placed. RETs
// are not placed as nodes: each jump to a RET goes to a pooled copy of its
// value, and pooled RETs are written out (after a jump, where nothing
// falls into them) before their oldest user would be out of 8-bit reach.
func (g *optGraph) layout() ([]cbpf.RawInstruction, error) {
	live := g.reachable()
	indeg := map[int]int{}
	for _, i := range live {
		nd := &g.nodes[i]
		switch {
		case nd.op == opRetK:
		case nd.isCond():
			indeg[nd.t]++
			indeg[nd.f]++
		default:
			indeg[nd.t]++
		}
	}
	// The slack covers the trampolines the assembler may still add.
	const reach = 255 - 8
	var ca cbpf.Assembler
	nodeLabel := func(i int) string { return "n" + strconv.Itoa(i) }
	type pooled struct {
		name  string
		first int // position of the first jump to it
	}
	pool := map[uint32]*pooled{}
	var poolOrder []uint32
	nPool := 0
	retLabel := func(v uint32) string {
		if p, ok := pool[v]; ok {
			return p.name
		}
		nPool++
		p := &pooled{name: "r" + strconv.Itoa(nPool), first: ca.Len()}
		pool[v] = p
		poolOrder = append(poolOrder, v)
		return p.name
	}
	// flush writes out the pooled RETs whose oldest jump would be out of
	// reach after a run of l more instructions, or all of them. The pool is
	// in order of the oldest jump, so those due come first.
	flush := func(l int, all bool) {
		n := 0
		for _, v := range poolOrder {
			if !all && ca.Len()+2*l+len(poolOrder)-pool[v].first <= reach {
				break
			}
			ca.Label(pool[v].name)
			ca.Emit(cbpf.RawInstruction{Op: opRetK, K: v})
			delete(pool, v)
			n++
		}
		poolOrder = poolOrder[n:]
	}
	// runLen is the number of instructions a run from node i emits.
	runLen := func(i int) int {
		n := 1
		for nd := &g.nodes[i]; nd.op == opLdAbsW || nd.op == opAndK; nd = &g.nodes[nd.t] {
			n++
		}
		return n
	}
	// owned is the number of instructions below node i that only i leads
	// to: the size of what is laid out when i is.
	ownMemo := map[int]int{}
	var owned func(i int) int
	owned = func(i int) int {
		if n, ok := ownMemo[i]; ok {
			return n
		}
		n := 1
		for _, j := range g.succs(i) {
			if g.nodes[j].op != opRetK && indeg[j] == 1 {
				n += owned(j)
			}
		}
		ownMemo[i] = n
		return n
	}
	for _, i := range live {
		owned(i) // before layout changes indeg
	}
	stack := []int{g.entry}
	for len(stack) > 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		flush(runLen(i), false)
		for {
			nd := &g.nodes[i]
			ca.Label(nodeLabel(i))
			if nd.op == opRetK {
				ca.Emit(cbpf.RawInstruction{Op: opRetK, K: nd.k})
				break
			}
			if nd.isCond() {
				side := func(j int) string {
					if g.nodes[j].op == opRetK {
						return retLabel(g.nodes[j].k)
					}
					return nodeLabel(j)
				}
				ca.JumpIf(jumpTest(nd.op), nd.k, side(nd.t), side(nd.f))
				var ready []int
				for _, j := range []int{nd.t, nd.f} {
					if g.nodes[j].op == opRetK {
						continue
					}
					if indeg[j]--; indeg[j] == 0 {
						ready = append(ready, j)
					}
				}
				// The smaller side goes first, so that the jump to the
				// other one stays short.
				if len(ready) == 2 && owned(ready[0]) < owned(ready[1]) {
					ready[0], ready[1] = ready[1], ready[0]
				}
				stack = append(stack, ready...)
				break
			}
			ca.Emit(cbpf.RawInstruction{Op: nd.op, K: nd.k})
			j := nd.t
			if g.nodes[j].op == opRetK {
				ca.Emit(cbpf.RawInstruction{Op: opRetK, K: g.nodes[j].k})
				break
			}
			if indeg[j]--; indeg[j] > 0 {
				ca.Jump(nodeLabel(j))
				break
			}
			i = j
		}
	}
	flush(0, true)
	return ca.Assemble()
}

// optimize returns the optimized program, or ok false when the recorded
// program is outside what the optimizer handles.
func (a *assembler) optimize() (prog []cbpf.RawInstruction, ok bool, err error) {
	g, ok := a.graph()
	if !ok {
		return nil, false, nil
	}
	for range 8 {
		s := g.simplify()
		pt := g.points()
		ch := g.chains()
		if !g.share() && !s && !pt && !ch {
			break
		}
	}
	prog, err = g.layout()
	return prog, true, err
}
