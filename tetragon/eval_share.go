package tetragon

import (
	"fmt"
	"slices"
	"strings"
)

// filterSite is a matchArgs entry of a selector of a hook.
type filterSite struct {
	hook     *Hook
	sel, arg int
}

// filterMaps are the IDs of the maps a filter uses; -1 is no map. An InMap
// filter and a port, protocol, family or state filter have one map of numbers,
// an address filter an IPv4 and an IPv6 map of networks, for the families that
// it lists a network of.
type filterMaps struct {
	numbers, v4, v6 int
}

// mapKey is a map of a multi program: the kind of its hooks, what it holds and
// its ID.
type mapKey struct {
	kind HookKind
	of   mapContent
	id   int
}

type mapContent int

const (
	mapNumbers mapContent = iota
	mapV4
	mapV6
)

// mapOwner is the filter whose map an ID ends up with. One of sock and num is
// set.
type mapOwner struct {
	site filterSite
	sock *sockPlan
	num  *numPlan
}

// sharedMaps is what a multi program (kprobe-multi or uprobe-multi) does to the
// filters of a policy that has several hooks of one kind.
//
// Tetragon numbers the maps of each hook from zero, one sequence for the numbers
// and one for each address family, in the order of its selectors and filters,
// and loads them into the maps all hooks of the multi program share. The later
// hook replaces the map of an earlier one that has the same ID, whatever the
// filters ask for. Attached one by one, each hook has maps of its own.
//
// Strings use IDs that are global to the hooks, so they are not affected, except
// for uprobes and USDT probes before v1.8.0: their strings are numbered per hook
// too. Which map a string is in depends on its length, which is not modelled, so
// such a filter is undecided.
type sharedMaps struct {
	sites  map[filterSite]filterMaps
	owners map[mapKey]mapOwner

	// strings has the reason why a string filter is undecided.
	strings map[filterSite]string
}

// planMaps numbers the filters of the hooks of p that share a multi program.
// Filters that do not compile are left out; compiling the hook reports them.
func planMaps(p *Policy, noKprobeMulti, noUprobeMulti bool) *sharedMaps {
	sm := &sharedMaps{sites: map[filterSite]filterMaps{}, owners: map[mapKey]mapOwner{}, strings: map[filterSite]string{}}

	if !noKprobeMulti {
		sm.plan(p, p.Spec.KProbes)
	}

	if !noUprobeMulti {
		for _, hooks := range [][]*Hook{p.Spec.UProbes, p.Spec.USDTs} {
			sm.plan(p, hooks)

			if releaseOf(p.Release)&relV17X != 0 {
				sm.planStrings(hooks)
			}
		}
	}

	return sm
}

func (sm *sharedMaps) plan(p *Policy, hooks []*Hook) {
	if len(hooks) < 2 {
		return
	}

	for _, h := range hooks {
		var next [mapV6 + 1]int

		take := func(of mapContent, own mapOwner) int {
			id := next[of]
			next[of]++
			sm.owners[mapKey{h.Kind, of, id}] = own

			return id
		}

		for i, s := range h.Selectors {
			for j, f := range s.MatchArgs {
				own, ok := newMapOwner(p, filterSite{h, i, j}, f)
				if !ok {
					continue
				}

				m := filterMaps{numbers: -1, v4: -1, v6: -1}

				switch {
				case own.num != nil:
					m.numbers = take(mapNumbers, own)
				case isAddrOp(f.Operator):
					if len(own.sock.v4) > 0 {
						m.v4 = take(mapV4, own)
					}

					if len(own.sock.v6) > 0 {
						m.v6 = take(mapV6, own)
					}
				case isPortPrivOp(f.Operator):
				default:
					m.numbers = take(mapNumbers, own)
				}

				sm.sites[own.site] = m
			}
		}
	}
}

// newMapOwner compiles a filter that has a map.
func newMapOwner(p *Policy, site filterSite, f ArgFilter) (mapOwner, bool) {
	own := mapOwner{site: site}

	pos, err := resolveArgs(site.hook, f)
	if err != nil || len(pos) != 1 {
		return own, false
	}

	values, err := expandValues(p, f)
	if err != nil {
		return own, false
	}

	switch typ := site.hook.Args[pos[0]].Type; classify(typ) { //nolint:exhaustive // the others have no such map.
	case classSock:
		own.sock, err = compileSock(f.Operator, values)
	case classNum:
		if f.Operator != OpInMap && f.Operator != OpNotInMap {
			return own, false
		}

		own.num, err = compileNum(numKinds[typ], f.Operator, values, p)
	default:
		return own, false
	}

	return own, err == nil
}

// planStrings finds the string filters whose map a later hook may replace.
func (sm *sharedMaps) planStrings(hooks []*Hook) {
	last := map[*Hook]filterSite{}

	for _, h := range hooks {
		for i, s := range h.Selectors {
			for j, f := range s.MatchArgs {
				if stringFilter(h, f) {
					last[h] = filterSite{h, i, j}
				}
			}
		}
	}

	for n, h := range hooks {
		for _, later := range hooks[n+1:] {
			o, ok := last[later]
			if !ok {
				continue
			}

			for i, s := range h.Selectors {
				for j, f := range s.MatchArgs {
					if stringFilter(h, f) {
						sm.strings[filterSite{h, i, j}] = "a string filter of " + hookPath(o.hook) + " may have replaced the values of this one: " + multiOf(h.Kind)
					}
				}
			}
		}
	}
}

// stringFilter reports a filter whose values are in a map of strings.
func stringFilter(h *Hook, f ArgFilter) bool {
	pos, err := resolveArgs(h, f)
	if err != nil || len(pos) != 1 {
		return false
	}

	switch classify(h.Args[pos[0]].Type) { //nolint:exhaustive // the others have no strings.
	case classString, classBuf, classPath:
		return f.Operator != OpFileType && f.Operator != OpNotFileType
	default:
		return false
	}
}

// compile compiles the filter at site for an argument of type typ with the maps
// the filter ends up with.
func (sm *sharedMaps) compile(p *Policy, site filterSite, typ string, f ArgFilter, values []string) (cmp, error) {
	m, ok := sm.sites[site]
	why := sm.strings[site]

	var (
		fn  cmp
		err error
	)

	switch {
	case ok && classify(typ) == classSock:
		fn, err = compileSockCmp(typ, f.Operator, values, func(sp *sockPlan) { why = sm.applySock(site, m, sp) })
	case ok:
		fn, err = compileNumCmp(typ, f.Operator, values, p, func(np *numPlan) (note string) {
			note, why = sm.applyNum(site, m, np)

			return note
		})
	default:
		fn, err = compileCmp(p, typ, f, values)
	}

	if err != nil || why == "" {
		return fn, err
	}

	return func(v *Value) outcome { return undecided(fn(v).observed, why) }, nil
}

// owner returns the filter of another hook that took over the map id of site.
func (sm *sharedMaps) owner(site filterSite, of mapContent, id int) (mapOwner, bool) {
	if id < 0 {
		return mapOwner{}, false
	}

	o := sm.owners[mapKey{site.hook.Kind, of, id}]

	return o, o.site.hook != site.hook
}

// applySock replaces the maps of plan, the filter at site, with those of the
// later hooks that took over their IDs. A map with the same contents is left
// alone. It returns why the filter is undecided, or "".
func (sm *sharedMaps) applySock(site filterSite, m filterMaps, plan *sockPlan) string {
	if o, taken := sm.owner(site, mapNumbers, m.numbers); taken {
		if o.sock == nil {
			return otherTypeNote(o.site)
		}

		if !slices.Equal(o.sock.ranges, plan.ranges) {
			plan.ranges, plan.swapped = o.sock.ranges, o.sock.swapped
			plan.shared = sharedNote(o.site)
		}
	}

	if o, taken := sm.owner(site, mapV4, m.v4); taken && !slices.Equal(o.sock.v4, plan.v4) {
		plan.v4 = o.sock.v4
		plan.shared = sharedNote(o.site)
	}

	if o, taken := sm.owner(site, mapV6, m.v6); taken && !slices.Equal(o.sock.v6, plan.v6) {
		plan.v6 = o.sock.v6
		plan.shared = sharedNote(o.site)
	}

	return ""
}

// applyNum is applySock for an InMap or NotInMap filter. It also returns the
// note for a filter whose values were replaced.
func (sm *sharedMaps) applyNum(site filterSite, m filterMaps, plan *numPlan) (note, why string) {
	o, taken := sm.owner(site, mapNumbers, m.numbers)
	if !taken {
		return "", ""
	}

	if o.num == nil || o.num.kind != plan.kind {
		return "", otherTypeNote(o.site)
	}

	if slices.Equal(o.num.ranges, plan.ranges) && slices.Equal(o.num.sys, plan.sys) {
		return "", ""
	}

	plan.ranges, plan.sys = o.num.ranges, o.num.sys

	return sharedNote(o.site), ""
}

func sitePath(s filterSite) string {
	return fmt.Sprintf("%s.selectors[%d].matchArgs[%d]", hookPath(s.hook), s.sel, s.arg)
}

// multiOf says what the multi program of a hook kind does, and how to avoid it.
func multiOf(kind HookKind) string {
	const text = "Tetragon's PROBE-multi program numbers the filter maps of each hook from zero in maps all hooks share, and the last hook's map wins (attach with --disable-PROBE-multi to keep each hook's own)"

	return strings.ReplaceAll(text, "PROBE", multiProbe(kind))
}

// multiProbe is the probe in the name of the multi program of a hook kind: a USDT
// probe attaches as a uprobe.
func multiProbe(kind HookKind) string {
	if kind == HookKprobe {
		return "kprobe"
	}

	return "uprobe"
}

func sharedNote(o filterSite) string {
	return "the values of this filter were replaced by those of " + sitePath(o) + ": " + multiOf(o.hook.Kind)
}

func otherTypeNote(o filterSite) string {
	return "the values of this filter were replaced by those of " + sitePath(o) + ", which are of another type: " + multiOf(o.hook.Kind)
}
