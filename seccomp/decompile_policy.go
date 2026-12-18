package seccomp

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
)

type decompiler struct {
	cfg          decompileConfig
	leaves       []leaf
	littleEndian bool
}

// region is the part of an audit architecture's number space one Policy
// architecture covers.
type region struct {
	arch    Arch
	classes []nrClass
	def     uint32 // action of the largest class
	present bool
}

// nrClass is a range of system call numbers the program treats alike.
type nrClass struct {
	lo, hi  uint32
	matches []*leaf
	uniform bool // one leaf, no argument constraints
	act     uint32
}

func (c nrClass) size() uint64 { return uint64(c.hi) - uint64(c.lo) + 1 }

var auditArches = []struct {
	audit   uint32
	regions []Arch
}{
	{uint32(ArchX86_64), []Arch{ArchX86_64, ArchX32}},
	{uint32(ArchI386), []Arch{ArchI386}},
	{uint32(ArchAARCH64), []Arch{ArchAARCH64}},
	{uint32(ArchARM), []Arch{ArchARM}},
	{uint32(ArchRISCV64), []Arch{ArchRISCV64}},
}

func (e *explorer) build() (*Policy, error) {
	d := &decompiler{cfg: e.cfg, leaves: e.leaves}
	d.littleEndian = e.cfg.order.Uint32([]byte{1, 0, 0, 0}) == 1
	return d.policy(e.points)
}

func classPoints(consts map[uint32]struct{}, extra ...uint32) []uint32 {
	set := map[uint32]struct{}{0: {}, max32: {}}
	for v := range consts {
		set[v] = struct{}{}
	}
	for _, v := range extra {
		set[v] = struct{}{}
	}
	pts := make([]uint32, 0, len(set))
	for v := range set {
		pts = append(pts, v)
	}
	slices.Sort(pts)
	return pts
}

// intervals splits the 32-bit space at pts into singleton and gap ranges.
func intervals(pts []uint32) [][2]uint32 {
	var out [][2]uint32
	for i, p := range pts {
		out = append(out, [2]uint32{p, p})
		if i+1 < len(pts) && pts[i+1]-p > 1 {
			out = append(out, [2]uint32{p + 1, pts[i+1] - 1})
		}
	}
	return out
}

func hasArgs(l *leaf) bool {
	for i := 4; i < nWords; i++ {
		if !l.w[i].free() {
			return true
		}
	}
	return false
}

func (d *decompiler) err(format string, a ...any) error {
	return &DecompileError{PC: -1, Reason: fmt.Sprintf(format, a...)}
}

func (d *decompiler) policy(points [2]map[uint32]struct{}) (*Policy, error) {
	// Unknown architectures decide the bad-architecture action.
	known := map[uint32]bool{}
	var archExtra []uint32
	for _, a := range auditArches {
		known[a.audit] = true
		archExtra = append(archExtra, a.audit)
	}
	archPts := classPoints(points[1], archExtra...)
	var badAct uint32
	haveBad := false
	type archLeaves struct {
		audit  uint32
		leaves []*leaf
	}
	var knownArches []archLeaves
	for _, iv := range intervals(archPts) {
		rep := iv[0]
		var ls []*leaf
		for i := range d.leaves {
			if d.leaves[i].arch.has(rep) {
				ls = append(ls, &d.leaves[i])
			}
		}
		if known[rep] {
			knownArches = append(knownArches, archLeaves{rep, ls})
			continue
		}
		for _, l := range ls {
			if !haveBad {
				badAct, haveBad = l.act, true
			} else if l.act != badAct {
				return nil, d.err("the verdict for unknown architecture %#x depends on more than the architecture", rep)
			}
		}
	}

	nrPts := classPoints(points[0], 0x3fffffff, X32SyscallBit, 0xfffffffe)
	nrIvs := intervals(nrPts)
	var regions []*region
	for _, ka := range knownArches {
		for _, ra := range auditRegions(ka.audit) {
			reg := &region{arch: ra}
			for _, iv := range nrIvs {
				x32 := iv[0] >= X32SyscallBit && iv[0] <= 0xfffffffe
				if ka.audit == uint32(ArchX86_64) && x32 != (ra == ArchX32) {
					continue
				}
				c := nrClass{lo: iv[0], hi: iv[1]}
				for _, l := range ka.leaves {
					if l.nr.has(iv[0]) {
						c.matches = append(c.matches, l)
					}
				}
				if len(c.matches) == 0 {
					return nil, d.err("internal: no path for architecture %#x number %#x", ka.audit, iv[0])
				}
				if len(c.matches) == 1 && !hasArgs(c.matches[0]) {
					c.uniform, c.act = true, c.matches[0].act
				}
				reg.classes = append(reg.classes, c)
			}
			regions = append(regions, reg)
		}
	}
	for _, reg := range regions {
		// The default is the action of the largest class.
		best := -1
		for i, c := range reg.classes {
			if best < 0 || c.size() > reg.classes[best].size() {
				best = i
			}
		}
		if best < 0 {
			continue
		}
		if !reg.classes[best].uniform {
			return nil, d.err("the action for %s system calls without a rule depends on arguments", reg.arch)
		}
		reg.def = reg.classes[best].act
	}
	// Number -1 is "native" for libseccomp but x32 for a compiler that sends
	// every number >= X32SyscallBit down the x32 path: put it with whichever
	// region it agrees with.
	for i, reg := range regions {
		if reg.arch != ArchX86_64 || i+1 >= len(regions) || regions[i+1].arch != ArchX32 {
			continue
		}
		for k, c := range reg.classes {
			if c.lo == max32 && c.hi == max32 && c.uniform && c.act != reg.def && c.act == regions[i+1].def {
				reg.classes = slices.Delete(reg.classes, k, k+1)
				regions[i+1].classes = append(regions[i+1].classes, c)
				break
			}
		}
	}
	for _, reg := range regions {
		for _, c := range reg.classes {
			if !c.uniform || c.act != badAct {
				reg.present = true
			}
		}
	}

	pol := &Policy{BadArchAction: Action(badAct)}
	haveDef := false
	var present []*region
	for _, r := range regions {
		if !r.present {
			continue
		}
		if !haveDef {
			pol.DefaultAction, haveDef = Action(r.def), true
		} else if Action(r.def) != pol.DefaultAction && !d.cfg.lossy {
			return nil, d.err("architectures disagree on the default action (%s: %#x, others: %#x)", r.arch, r.def, uint32(pol.DefaultAction))
		}
		present = append(present, r)
	}
	if !haveDef {
		// Every architecture gets the bad-architecture verdict. A policy needs
		// an architecture, and one that does nothing else says the same.
		pol.DefaultAction = Action(badAct)
		present = append(present, &region{arch: ArchX86_64})
		present[0].present = true
	}
	defAct := uint32(pol.DefaultAction)

	// Rules per architecture and syscall number.
	perArch := map[Arch]map[int32][]Rule{}
	for _, r := range present {
		byNR := map[int32][]Rule{}
		// The multiplexers keep the rules that equal the default action in
		// full: they say what the multiplexer does, which differs from the
		// named sub-call when that has a rule of its own.
		full := map[int32][]Rule{}
		muxNRs := map[int32]bool{}
		if r.arch == ArchI386 {
			for _, m := range []string{"socketcall", "ipc"} {
				if nr, ok := d.cfg.tbl.Number(ArchI386, m); ok {
					muxNRs[nr] = true
				}
			}
		}
		for _, c := range r.classes {
			var inMux []int32
			for nr := range muxNRs {
				if uint32(nr) >= c.lo && uint32(nr) <= c.hi {
					inMux = append(inMux, nr)
				}
			}
			// rulesFor renders the class; keepDef keeps the paths whose
			// action is the default.
			rulesFor := func(keepDef bool) ([]Rule, error) {
				if c.uniform {
					if c.act == defAct && !keepDef {
						return nil, nil
					}
					return []Rule{{Action: Action(c.act)}}, nil
				}
				var boxes []box
				for _, l := range c.matches {
					if l.act == defAct && !keepDef {
						continue
					}
					bs, err := d.leafBoxes(l, is32bit(r.arch))
					if err != nil {
						return nil, err
					}
					boxes = append(boxes, bs...)
				}
				if len(boxes) == 0 {
					return nil, nil
				}
				return boxRules(mergeBoxes(boxes)), nil
			}
			if len(inMux) > 0 {
				rules, err := rulesFor(true)
				if err != nil {
					return nil, err
				}
				for _, nr := range inMux {
					full[nr] = rules
				}
			}
			rules, err := rulesFor(false)
			if err != nil {
				return nil, err
			}
			if len(rules) == 0 {
				continue
			}
			nrs := namedNumbers(d.cfg.tbl, r.arch, c.lo, c.hi)
			if uint64(len(nrs)) != c.size() {
				if !d.cfg.lossy {
					if c.lo == c.hi {
						return nil, d.err("%s system call number %d has no name, so a rule cannot refer to it", r.arch, int32(c.lo))
					}
					return nil, d.err("%s system call numbers %d..%d are not all named but differ from the default", r.arch, int32(c.lo), int32(c.hi))
				}
				if c.lo == c.hi {
					nrs = append(nrs, int32(c.lo))
				}
			}
			for _, nr := range nrs {
				byNR[nr] = rules
			}
		}
		if r.arch == ArchI386 {
			if err := foldMultiplexers(byNR, full, defAct, d.cfg.tbl, d.cfg.lossy); err != nil {
				return nil, d.err("%v", err)
			}
		}
		perArch[r.arch] = byNR
	}

	// Rules by name, identical on every architecture that has the name.
	type nameEntry struct {
		rules []Rule
		from  Arch
	}
	byName := map[string]nameEntry{}
	archOrder := Arches()
	var arches []Arch
	for _, a := range archOrder {
		if _, ok := perArch[a]; ok {
			arches = append(arches, a)
		}
	}
	pol.Arches = arches
	names := map[string]bool{}
	nameOf := func(a Arch, nr int32) string {
		if n, ok := d.cfg.tbl.Name(a, nr); ok {
			return n
		}
		return fmt.Sprintf("__nr_%d", nr)
	}
	for _, a := range arches {
		for nr := range perArch[a] {
			names[nameOf(a, nr)] = true
		}
	}
	for _, n := range slices.Sorted(mapKeys(names)) {
		var ref []Rule
		var refArch Arch
		have := false
		for _, a := range arches {
			if strings.HasPrefix(n, "__nr_") {
				continue
			}
			nr, ok := d.cfg.tbl.Number(a, n)
			if !ok {
				continue
			}
			rs := canonRules(perArch[a][nr])
			switch {
			case !have:
				ref, refArch, have = rs, a, true
			case sameRules(refArch, ref, a, rs):
				// A rule that reads the same on a 32-bit and a 64-bit ABI
				// once its values are cut to 32 bits is kept in its 64-bit
				// form, which the 64-bit ABI needs exactly.
				if is32bit(refArch) && !is32bit(a) {
					ref, refArch = rs, a
				}
			default:
				if d.cfg.lossy {
					if len(ref) == 0 {
						ref, refArch = rs, a
					}
					continue
				}
				if refArch == ArchX86_64 && a == ArchX32 {
					return nil, d.err("system call %q is filtered for x86_64 but not for x32: the program does not send numbers >= X32SyscallBit to the bad-architecture action", n)
				}
				return nil, d.err("system call %q behaves differently on %s and %s, which one rule cannot express (%v vs %v)", n, refArch, a, ref, rs)
			}
		}
		if strings.HasPrefix(n, "__nr_") {
			for _, a := range arches {
				for nr, rs := range perArch[a] {
					if nameOf(a, nr) == n {
						ref, have = canonRules(rs), true
					}
				}
			}
		}
		if have {
			byName[n] = nameEntry{ref, refArch}
		}
	}
	for _, n := range slices.Sorted(mapKeys(byName)) {
		for _, r := range byName[n].rules {
			r.Syscall = n
			pol.Rules = append(pol.Rules, r)
		}
	}
	return pol, nil
}

func mapKeys[K cmp.Ordered, V any](m map[K]V) func(func(K) bool) {
	return func(yield func(K) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func auditRegions(audit uint32) []Arch {
	for _, a := range auditArches {
		if a.audit == audit {
			return a.regions
		}
	}
	return nil
}

// sameRules reports whether the rules of one syscall on two architectures say
// the same: exactly if both are 64-bit ABIs, else as a 32-bit ABI reads them
// (only the low words of values and arguments count, see [normConds]), which
// is checked on the argument values the rules' constants single out, the
// bounds of every interval their conditions cut the arguments into.
func sameRules(a1 Arch, r1 []Rule, a2 Arch, r2 []Rule) bool {
	if !is32bit(a1) && !is32bit(a2) {
		return slices.EqualFunc(r1, r2, func(x, y Rule) bool { return ruleKey(x) == ruleKey(y) })
	}
	norm := func(rs []Rule) []Rule {
		out := make([]Rule, len(rs))
		for i, r := range rs {
			r.Conds = normConds(r.Conds, true)
			out[i] = r
		}
		return out
	}
	n1, n2 := norm(r1), norm(r2)
	// Candidate values per argument.
	var cand [6]map[uint64]bool
	add := func(arg uint8, vs ...uint64) {
		if cand[arg] == nil {
			cand[arg] = map[uint64]bool{0: true, max32: true}
		}
		for _, v := range vs {
			cand[arg][v&max32] = true
		}
	}
	for _, rs := range [][]Rule{n1, n2} {
		for _, r := range rs {
			for _, c := range r.Conds {
				add(c.Arg, c.Value, c.Value+1, c.Value-1, c.ValueTwo, c.ValueTwo+1, c.ValueTwo-1)
				if c.Op == OpMaskedEqual {
					add(c.Arg, ^c.Value, c.ValueTwo|^c.Value, c.ValueTwo&c.Value)
					for bit := range 32 {
						add(c.Arg, c.ValueTwo^1<<bit, c.ValueTwo&c.Value^1<<bit)
					}
				}
			}
		}
	}
	// Add a point inside every gap between neighbouring candidates.
	var vals [6][]uint64
	var used []int
	for i := range cand {
		if cand[i] == nil {
			continue
		}
		list := slices.Sorted(mapKeys(cand[i]))
		all := slices.Clone(list)
		for j := 1; j < len(list); j++ {
			if list[j]-list[j-1] > 1 {
				all = append(all, list[j-1]+(list[j]-list[j-1])/2)
			}
		}
		slices.Sort(all)
		vals[i] = all
		used = append(used, i)
	}
	eval := func(rs []Rule, args *[6]uint64) (Action, bool) {
		best, have := Action(0), false
	next:
		for _, r := range rs {
			for _, c := range r.Conds {
				if !condHolds(c, args[c.Arg]) {
					continue next
				}
			}
			if !have || moreRestrictive(r.Action, best) < 0 {
				best, have = r.Action, true
			}
		}
		return best, have
	}
	total := 1
	for _, i := range used {
		total *= len(vals[i])
		if total > 1<<16 {
			total = 1 << 16
			break
		}
	}
	rng := rand.New(rand.NewPCG(1, 2))
	var args [6]uint64
	for n := range total {
		rem := n
		for _, i := range used {
			l := len(vals[i])
			if total == 1<<16 {
				args[i] = vals[i][rng.IntN(l)]
			} else {
				args[i], rem = vals[i][rem%l], rem/l
			}
		}
		a1, h1 := eval(n1, &args)
		a2, h2 := eval(n2, &args)
		if a1 != a2 || h1 != h2 {
			return false
		}
	}
	return true
}

func canonRules(rs []Rule) []Rule {
	out := slices.Clone(rs)
	slices.SortFunc(out, func(a, b Rule) int { return strings.Compare(ruleKey(a), ruleKey(b)) })
	return slices.CompactFunc(out, func(a, b Rule) bool { return ruleKey(a) == ruleKey(b) })
}

// namedNumbers returns the distinct numbers of a's named system calls in
// [lo, hi] (compared as unsigned).
func namedNumbers(tbl *SyscallTable, a Arch, lo, hi uint32) []int32 {
	if lo == hi {
		if _, ok := tbl.Name(a, int32(lo)); ok {
			return []int32{int32(lo)}
		}
		return nil
	}
	var out []int32
	for _, nr := range tbl.All(a) {
		if u := uint32(nr); u >= lo && u <= hi && !slices.Contains(out, nr) {
			out = append(out, nr)
		}
	}
	return out
}

// Demultiplexed system calls on i386: sub-call number to name.
var (
	socketcallNames = map[uint64]string{1: "socket", 2: "bind", 3: "connect", 4: "listen", 5: "accept",
		6: "getsockname", 7: "getpeername", 8: "socketpair", 9: "send", 10: "recv", 11: "sendto",
		12: "recvfrom", 13: "shutdown", 14: "setsockopt", 15: "getsockopt", 16: "sendmsg",
		17: "recvmsg", 18: "accept4", 19: "recvmmsg", 20: "sendmmsg"}
	ipcNames = map[uint64]string{1: "semop", 2: "semget", 3: "semctl", 4: "semtimedop", 11: "msgsnd",
		12: "msgrcv", 13: "msgget", 14: "msgctl", 21: "shmat", 22: "shmdt", 23: "shmget", 24: "shmctl"}
)

// foldMux describes a multiplexer for [foldMultiplexers].
type foldMux struct {
	name   string
	names  map[uint64]string // sub-call number -> call name
	masked bool              // the compiler tests the low 16 bits of args[0]
}

// sub returns the sub-call that r tests for: "args[0] == sub-call" on
// socketcall, "args[0] & 0xffff == sub-call" on ipc. exact is set for the
// whole-argument test on ipc, which libseccomp emits and a rule on the named
// call no longer compiles to.
func (m foldMux) sub(r Rule) (sub string, exact, ok bool) {
	if len(r.Conds) != 1 || r.Conds[0].Arg != 0 {
		return "", false, false
	}
	c := r.Conds[0]
	var n uint64
	switch {
	case c.Op == OpEqual:
		n, exact = c.Value, m.masked
	case m.masked && c.Op == OpMaskedEqual && uint32(c.Value) == ipcCallMask:
		n = c.ValueTwo
	default:
		return "", false, false
	}
	sub, ok = m.names[n]
	return sub, exact, ok
}

// foldMultiplexers drops socketcall and ipc rules that test the sub-call
// number when the direct system call has the identical unconditional rule,
// which is what the compiler emits for such a call. full holds the
// multiplexers' rules including those that equal the default action def.
//
// A fold is only valid when compiling the named rule gives the multiplexer
// arm what the program gives it. A rule on the named call also covers the
// multiplexer's sub-call, so a multiplexer rule that equals the default
// action must stay whenever a named sub-call has a rule of its own that
// differs from it; the compiler resolves the clash to the more restrictive
// action. Rules that equal the default and clash with nothing are dropped.
//
// An ipc rule that compares the whole argument (libseccomp's) cannot be
// folded without changing what the program does with version bits in
// args[0], because a rule on the named call compiles to the masked test; it
// is an error unless lossy is set, which folds it anyway.
func foldMultiplexers(byNR, full map[int32][]Rule, def uint32, tbl *SyscallTable, lossy bool) error {
	for _, mux := range []foldMux{{"socketcall", socketcallNames, false}, {"ipc", ipcNames, true}} {
		nr, ok := tbl.Number(ArchI386, mux.name)
		if !ok {
			continue
		}
		rules, ok := full[nr]
		if !ok {
			rules = byNR[nr]
		}
		// Sub-call numbers whose named call has a rule of its own.
		var ruled []uint64
		for n, name := range mux.names {
			if dnr, ok := tbl.Number(ArchI386, name); ok && len(byNR[dnr]) > 0 {
				ruled = append(ruled, n)
			}
		}
		clashes := func(r Rule) bool {
			return slices.ContainsFunc(ruled, func(n uint64) bool {
				for _, c := range r.Conds {
					if c.Arg == 0 && !condHolds(c, n) {
						return false
					}
				}
				return true
			})
		}
		var keep []Rule
		for _, r := range rules {
			sub, exact, subOK := mux.sub(r)
			var dr []Rule
			named := false
			if subOK {
				var dnr int32
				dnr, named = tbl.Number(ArchI386, sub)
				dr = byNR[dnr]
			}
			switch {
			case named && len(dr) == 1 && len(dr[0].Conds) == 0 && dr[0].Action == r.Action:
				if exact && !lossy {
					return fmt.Errorf("ipc compares all of args[0] with sub-call %q, but a rule on %q ignores the version bits above bit 16; use DecompileLossy to accept the difference", sub, sub)
				}
				continue
			case uint32(r.Action) == def && !clashes(r):
				continue
			}
			keep = append(keep, r)
		}
		if len(keep) == 0 {
			delete(byNR, nr)
		} else {
			byNR[nr] = keep
		}
	}
	return nil
}
