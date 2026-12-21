package tracingpolicy

import (
	"fmt"
	"slices"
)

// sockSite is a filter on a socket argument: a matchArgs entry of a selector
// of a hook.
type sockSite struct {
	hook     *Hook
	sel, arg int
}

// sockMaps are the IDs of the maps a socket filter uses; -1 is no map. A
// port, protocol, family or state filter has one map of numbers, an address
// filter an IPv4 and an IPv6 map of networks, for the families that it lists
// a network of.
type sockMaps struct {
	numbers, v4, v6 int
}

// sockOwner is the filter whose map an ID ends up with.
type sockOwner struct {
	site sockSite
	plan *sockPlan
}

// sharedSockMaps is what kprobe-multi does to the filter maps of the socket
// filters of a policy. Tetragon numbers the maps of each hook from zero, one
// sequence for the numbers and one for each address family, in the order of
// its selectors and filters, and loads them into the maps all hooks of the
// multi program share. With several hooks the later one replaces the map of
// an earlier one that has the same ID, whatever the filters ask for. Without
// kprobe-multi each hook has maps of its own. Strings use IDs that are global
// to the policy and are not affected. The numeric InMap filters are not
// modelled, though they probably share the sequence of the numbers.
type sharedSockMaps struct {
	sites map[sockSite]sockMaps

	// numbers, v4 and v6 are the last owner of each ID.
	numbers, v4, v6 map[int]sockOwner
}

// planSockMaps numbers the socket filters of the kprobes of p. Filters that
// do not compile are left out; compiling the hook reports them.
func planSockMaps(p *Policy) *sharedSockMaps {
	sm := &sharedSockMaps{
		sites:   map[sockSite]sockMaps{},
		numbers: map[int]sockOwner{}, v4: map[int]sockOwner{}, v6: map[int]sockOwner{},
	}

	for _, h := range p.Spec.KProbes {
		var nNum, n4, n6 int

		for i, s := range h.Selectors {
			for j, f := range s.MatchArgs {
				pos, err := resolveArgs(h, f)
				if err != nil || len(pos) != 1 || classify(h.Args[pos[0]].Type) != classSock {
					continue
				}

				values, err := expandValues(p, f)
				if err != nil {
					continue
				}

				plan, err := compileSock(f.Operator, values)
				if err != nil {
					continue
				}

				site := sockSite{h, i, j}
				m := sockMaps{numbers: -1, v4: -1, v6: -1}
				own := sockOwner{site, plan}

				switch {
				case isAddrOp(f.Operator):
					if len(plan.v4) > 0 {
						m.v4 = n4
						n4++
						sm.v4[m.v4] = own
					}

					if len(plan.v6) > 0 {
						m.v6 = n6
						n6++
						sm.v6[m.v6] = own
					}
				case isPortPrivOp(f.Operator):
				default:
					m.numbers = nNum
					nNum++
					sm.numbers[m.numbers] = own
				}

				sm.sites[site] = m
			}
		}
	}

	return sm
}

// site reports whether the filter at site is numbered. It is safe on nil.
func (sm *sharedSockMaps) site(site sockSite) (sockMaps, bool) {
	if sm == nil {
		return sockMaps{}, false
	}

	m, ok := sm.sites[site]

	return m, ok
}

// apply replaces the maps of plan, the filter at site, with those of the
// later hooks that took over their IDs. A map with the same contents is
// left alone.
func (sm *sharedSockMaps) apply(site sockSite, plan *sockPlan) {
	m, ok := sm.sites[site]
	if !ok {
		return
	}

	if m.numbers >= 0 {
		if o := sm.numbers[m.numbers]; o.site.hook != site.hook && !slices.Equal(o.plan.ranges, plan.ranges) {
			plan.ranges, plan.swapped = o.plan.ranges, o.plan.swapped
			plan.shared = sharedNote(o.site)
		}
	}

	if m.v4 >= 0 {
		if o := sm.v4[m.v4]; o.site.hook != site.hook && !slices.Equal(o.plan.v4, plan.v4) {
			plan.v4 = o.plan.v4
			plan.shared = sharedNote(o.site)
		}
	}

	if m.v6 >= 0 {
		if o := sm.v6[m.v6]; o.site.hook != site.hook && !slices.Equal(o.plan.v6, plan.v6) {
			plan.v6 = o.plan.v6
			plan.shared = sharedNote(o.site)
		}
	}
}

func sharedNote(o sockSite) string {
	return fmt.Sprintf(
		"the values of this filter were replaced by those of %s.selectors[%d].matchArgs[%d]: Tetragon's kprobe-multi program numbers the filter maps of each hook from zero in maps all hooks share, and the last hook's map wins (attach with --disable-kprobe-multi to keep each hook's own)",
		hookPath(o.hook), o.sel, o.arg)
}
