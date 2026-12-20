package tracingpolicy

import (
	"fmt"
	"strconv"
	"strings"
)

// Item kinds of a CoverageItem.
const (
	// CoverageHook is a hook. It fires when an event belongs to the hook.
	CoverageHook = "hook"

	// CoverageSelector is a selector. It fires when it is the selector that
	// decides the verdict: the first one whose filters all match.
	CoverageSelector = "selector"

	// CoverageValue is one value of a matchArgs or matchReturnArgs filter
	// whose operator matches on a single value: Equal, Prefix, Postfix,
	// SubString, SubStringIgnCase, Mask, GreaterThan, LessThan, InRange, In,
	// InMap, SAddr, DAddr, SPort, DPort, Protocol, Family, State and
	// FileType. It fires when the value is the one that made the filter
	// match, in a selector that decided. A value written as "list:NAME" in
	// an InMap filter is reported once per member of the list.
	CoverageValue = "value"

	// CoverageFilter is a whole filter that has no single matching value:
	// a negated operator (NotEqual, NotPrefix, NotIn, NotSAddr, NotInRange
	// and so on), the privileged-port operators and CapabilitiesGained, and
	// a NotIn filter of matchPIDs, matchNamespaces, matchCapabilities,
	// matchNamespaceChanges or matchCapabilityChanges. It fires when the
	// filter matched, in a selector that decided.
	CoverageFilter = "filter"

	// CoverageBinary is one value of a matchBinaries or matchParentBinaries
	// filter with In, Prefix or Postfix. It fires when the value is the one
	// that matched the executable, in a selector that decided. A negated
	// binary filter is a CoverageFilter item instead.
	CoverageBinary = "binary"

	// CoverageProcess is one value of a process filter with In: a process ID
	// of matchPIDs, a namespace inode or host_ns of matchNamespaces, a
	// capability of matchCapabilities or matchCapabilityChanges, or a
	// namespace type of matchNamespaceChanges. It fires when the value is the
	// one that made the filter match, in a selector that decided: the first
	// listed PID or namespace that is the process's, the first listed
	// capability the process holds (matchCapabilities) or whose bit differs
	// from the baseline (matchCapabilityChanges), the first listed namespace
	// type whose inode changed. A NotIn filter is a CoverageFilter item
	// instead, because no listed value decides it. Only the first entry of
	// matchPIDs, matchCapabilities, matchNamespaceChanges and
	// matchCapabilityChanges counts, as in Tetragon; later entries are
	// ignored by the evaluator and have no items.
	CoverageProcess = "process"

	// CoverageAction is one entry of matchActions or matchReturnActions. It
	// fires when it ran: every action of the deciding selector runs, and the
	// return actions run when the hook has a return probe and the return
	// filters matched.
	CoverageAction = "action"
)

// maxWhatValues is how many values a CoverageFilter item names in What.
const maxWhatValues = 5

// Coverage collects verdicts of one policy over an event set. It is not safe
// for concurrent use.
type Coverage struct {
	policy *Policy

	items []CoverageItem

	hooks map[hookKey]*hookCov

	events    int
	unmatched int
}

type hookKey struct {
	kind  HookKind
	index int
}

type filterKey struct {
	field string
	index int
}

// hookCov is where the items of one hook are.
type hookCov struct {
	item int
	sels []*selCov
}

// selCov is where the items of one selector are.
type selCov struct {
	item    int
	filters map[filterKey]*filterCov
	actions []int
	returns []int
}

// filterCov is where the items of one filter are. values is indexed by the
// value index of a FilterTrace; -1 marks a value that has no item.
type filterCov struct {
	whole  int
	values []int
}

// NewCoverage starts an empty coverage of p.
func NewCoverage(p *Policy) *Coverage {
	c := &Coverage{policy: p, hooks: map[hookKey]*hookCov{}}
	if p == nil {
		c.policy = &Policy{}

		return c
	}

	for _, h := range p.Hooks() {
		c.addHook(h)
	}

	return c
}

func (c *Coverage) push(it CoverageItem) int {
	c.items = append(c.items, it)

	return len(c.items) - 1
}

func (c *Coverage) addHook(h *Hook) {
	hp := hookPath(h)
	hc := &hookCov{item: c.push(CoverageItem{
		Kind: CoverageHook, Path: hp, Hook: hp,
		What: fmt.Sprintf("%s %s", h.Kind, hookName(h)), Pos: h.Pos,
	})}

	c.hooks[hookKey{h.Kind, h.Index}] = hc

	for i, s := range h.Selectors {
		hc.sels = append(hc.sels, c.addSelector(h, hp, i, s))
	}
}

func (c *Coverage) addSelector(h *Hook, hp string, i int, s *Selector) *selCov {
	base := fmt.Sprintf("%s.selectors[%d]", hp, i)

	what := fmt.Sprintf("selector %d", i)
	if s.Label != "" {
		what += fmt.Sprintf(" %q", s.Label)
	}

	sc := &selCov{
		item:    c.push(CoverageItem{Kind: CoverageSelector, Path: base, Hook: hp, What: what, Pos: s.Pos}),
		filters: map[filterKey]*filterCov{},
	}

	for j, f := range s.MatchArgs {
		sc.filters[filterKey{"matchArgs", j}] = c.addArgFilter(c.policy, hp, fmt.Sprintf("%s.matchArgs[%d]", base, j), f)
	}

	for j, f := range s.MatchReturnArgs {
		sc.filters[filterKey{"matchReturnArgs", j}] = c.addArgFilter(c.policy, hp, fmt.Sprintf("%s.matchReturnArgs[%d]", base, j), f)
	}

	for j, f := range s.MatchBinaries {
		sc.filters[filterKey{"matchBinaries", j}] = c.addBinaryFilter(hp, fmt.Sprintf("%s.matchBinaries[%d]", base, j), f)
	}

	for j, f := range s.MatchParentBinaries {
		sc.filters[filterKey{"matchParentBinaries", j}] = c.addBinaryFilter(hp, fmt.Sprintf("%s.matchParentBinaries[%d]", base, j), f)
	}

	sc.addProcessFilters(c, hp, base, s)

	for j, a := range s.MatchActions {
		sc.actions = append(sc.actions, c.push(c.actionItem(hp, fmt.Sprintf("%s.matchActions[%d]", base, j), a)))
	}

	for j, a := range s.MatchReturnActions {
		sc.returns = append(sc.returns, c.push(c.actionItem(hp, fmt.Sprintf("%s.matchReturnActions[%d]", base, j), a)))
	}

	return sc
}

// addProcessFilters adds the items of the process filters of s. Entries
// after the first of matchPIDs, matchCapabilities, matchNamespaceChanges and
// matchCapabilityChanges are ignored by Tetragon and get no items.
func (sc *selCov) addProcessFilters(c *Coverage, hp, base string, s *Selector) {
	for j, f := range s.MatchPIDs {
		if j > 0 {
			break
		}

		values := make([]string, len(f.Values))
		for k, v := range f.Values {
			values[k] = strconv.FormatUint(uint64(v), 10)
		}

		sc.filters[filterKey{"matchPIDs", j}] = c.addProcessFilter(hp, fmt.Sprintf("%s.matchPIDs[%d]", base, j), f.Operator, values, nil, f.Pos)
	}

	for j, f := range s.MatchNamespaces {
		what := make([]string, len(f.Values))
		for k, v := range f.Values {
			what[k] = f.Namespace + " " + v
		}

		sc.filters[filterKey{"matchNamespaces", j}] = c.addProcessFilter(hp, fmt.Sprintf("%s.matchNamespaces[%d]", base, j), f.Operator, f.Values, what, f.Pos)
	}

	for j, f := range s.MatchNamespaceChanges {
		if j > 0 {
			break
		}

		sc.filters[filterKey{"matchNamespaceChanges", j}] = c.addProcessFilter(hp, fmt.Sprintf("%s.matchNamespaceChanges[%d]", base, j), f.Operator, f.Values, nil, f.Pos)
	}

	for j, f := range s.MatchCapabilities {
		if j > 0 {
			break
		}

		sc.filters[filterKey{"matchCapabilities", j}] = c.addProcessFilter(hp, fmt.Sprintf("%s.matchCapabilities[%d]", base, j), f.Operator, f.Values, nil, f.Pos)
	}

	for j, f := range s.MatchCapabilityChanges {
		if j > 0 {
			break
		}

		sc.filters[filterKey{"matchCapabilityChanges", j}] = c.addProcessFilter(hp, fmt.Sprintf("%s.matchCapabilityChanges[%d]", base, j), f.Operator, f.Values, nil, f.Pos)
	}
}

// addProcessFilter adds the items of one process filter: a CoverageProcess
// item per value of an In filter, one CoverageFilter item for any other
// operator. what, when not nil, is the text of each value.
func (c *Coverage) addProcessFilter(hp, path string, op Operator, values, what []string, pos Pos) *filterCov {
	if op != OpIn {
		return &filterCov{whole: c.push(wholeFilterItem(hp, path, op, values, pos))}
	}

	fc := &filterCov{whole: -1, values: make([]int, len(values))}

	for i, v := range values {
		if what != nil {
			v = what[i]
		}

		fc.values[i] = c.push(CoverageItem{
			Kind: CoverageProcess, Hook: hp, What: v, Pos: pos,
			Path: fmt.Sprintf("%s.values[%d]", path, i),
		})
	}

	return fc
}

func (c *Coverage) actionItem(hp, path string, a Action) CoverageItem {
	return CoverageItem{Kind: CoverageAction, Path: path, Hook: hp, What: string(a.Name), Pos: a.Pos}
}

// singleValue reports whether op matches on one value of the filter, so each
// value gets an item. The other operators get one item for the filter.
func singleValue(op Operator) bool {
	switch op {
	case OpEqual, OpPrefix, OpPostfix, OpSubString, OpSubStringIgnCase, OpMask,
		OpGreaterThan, OpLessThan, OpInRange, OpIn, OpInMap,
		OpSAddr, OpDAddr, OpSPort, OpDPort, OpProtocol, OpFamily, OpState, OpFileType:
		return true
	}

	return false
}

// wholeFilterItem is the item of a filter without a single matching value.
func wholeFilterItem(hp, path string, op Operator, values []string, pos Pos) CoverageItem {
	shown := values
	suffix := ""

	if len(shown) > maxWhatValues {
		shown, suffix = shown[:maxWhatValues], ", ..."
	}

	return CoverageItem{
		Kind: CoverageFilter, Path: path, Hook: hp, Pos: pos,
		What: strings.TrimSpace(string(op) + " " + strings.Join(shown, ", ") + suffix),
	}
}

// member is one value of a filter after list expansion.
type member struct {
	text string
	path string
	what string
}

// expandMembers lists the values of a filter the way the evaluator does:
// list references of InMap filters are replaced by the members of the list.
func expandMembers(p *Policy, path string, op Operator, values []string) []member {
	var out []member

	for k, v := range values {
		vp := fmt.Sprintf("%s.values[%d]", path, k)

		if op == OpInMap || op == OpNotInMap {
			if name, ok := strings.CutPrefix(v, "list:"); ok {
				if l := p.List(name); l != nil {
					for _, m := range l.Values {
						out = append(out, member{text: m, path: vp, what: "list:" + name + ": " + m})
					}

					continue
				}
			}
		}

		out = append(out, member{text: v, path: vp, what: v})
	}

	return out
}

func (c *Coverage) addArgFilter(p *Policy, hp, path string, f ArgFilter) *filterCov {
	if !singleValue(f.Operator) {
		values := f.Values
		if f.Operator == OpNotInMap {
			values = nil

			for _, m := range expandMembers(p, path, f.Operator, f.Values) {
				values = append(values, m.text)
			}
		}

		return &filterCov{whole: c.push(wholeFilterItem(hp, path, f.Operator, values, f.Pos))}
	}

	ms := expandMembers(p, path, f.Operator, f.Values)
	fc := &filterCov{whole: -1, values: make([]int, len(ms))}

	for i, m := range ms {
		fc.values[i] = c.push(CoverageItem{Kind: CoverageValue, Path: m.path, Hook: hp, What: m.what, Pos: f.Pos})
	}

	if f.Operator == OpInMap {
		fc.values = syscallOrder(ms, fc.values)
	}

	return fc
}

// syscallOrder reorders the items of an InMap filter to the order of the
// value indexes the evaluator reports: numbers and ranges first, then system
// call names.
func syscallOrder(ms []member, items []int) []int {
	out := make([]int, 0, len(items))

	for i, m := range ms {
		if _, name := parseSyscallName(m.text); !name {
			out = append(out, items[i])
		}
	}

	for i, m := range ms {
		if _, name := parseSyscallName(m.text); name {
			out = append(out, items[i])
		}
	}

	return out
}

func (c *Coverage) addBinaryFilter(hp, path string, f BinaryFilter) *filterCov {
	switch f.Operator {
	case OpIn, OpPrefix, OpPostfix:
	default:
		return &filterCov{whole: c.push(wholeFilterItem(hp, path, f.Operator, f.Values, f.Pos))}
	}

	fc := &filterCov{whole: -1, values: make([]int, len(f.Values))}

	for i, v := range f.Values {
		fc.values[i] = c.push(CoverageItem{
			Kind: CoverageBinary, Hook: hp, What: v, Pos: f.Pos,
			Path: fmt.Sprintf("%s.values[%d]", path, i),
		})
	}

	return fc
}

// Add records a verdict of the policy. A verdict of another policy is
// ignored. A verdict without a hook counts as an event and as unmatched.
func (c *Coverage) Add(v *Verdict) {
	if v == nil || v.Policy != c.policy.Name {
		return
	}

	c.events++

	if v.Hook == nil {
		c.unmatched++

		return
	}

	hc := c.hooks[hookKey{v.Hook.Kind, v.Hook.Index}]
	if hc == nil {
		return
	}

	c.items[hc.item].Hits++

	if v.Selector < 0 || v.Selector >= len(hc.sels) {
		return
	}

	sc := hc.sels[v.Selector]
	c.items[sc.item].Hits++

	if v.Selector < len(v.Selectors) {
		for _, ft := range v.Selectors[v.Selector].Filters {
			c.addFilter(sc, ft)
		}
	}

	c.addActions(sc.actions, v.Actions)
	c.addActions(sc.returns, v.ReturnActions)
}

func (c *Coverage) addFilter(sc *selCov, ft FilterTrace) {
	fc := sc.filters[filterKey{ft.Field, ft.Index}]
	if fc == nil || !ft.Matched {
		return
	}

	if fc.whole >= 0 {
		c.items[fc.whole].Hits++

		return
	}

	if ft.Value >= 0 && ft.Value < len(fc.values) {
		c.items[fc.values[ft.Value]].Hits++
	}
}

// addActions counts the actions of a selector that ran. The verdict lists
// the actions of the selector, in order.
func (c *Coverage) addActions(items []int, ran []Action) {
	for i := range min(len(items), len(ran)) {
		c.items[items[i]].Hits++
	}
}

// Report lists what never fired. It can be called again after more verdicts
// were added; each report is a snapshot.
func (c *Coverage) Report() *CoverageReport {
	r := &CoverageReport{
		Policy:    c.policy.Name,
		Events:    c.events,
		Unmatched: c.unmatched,
		Items:     append([]CoverageItem(nil), c.items...),
		Ratio:     1,
	}

	if n := len(r.Items); n > 0 {
		r.Ratio = float64(r.Fired()) / float64(n)
	}

	return r
}

// CoverageOf evaluates events with ev, or with a new Evaluator of p when ev
// is nil, and returns the coverage of p over them. The events are taken in
// order, as one Session per source file (Pos.File).
func CoverageOf(p *Policy, ev *Evaluator, events []*Event) (*CoverageReport, error) {
	if ev == nil {
		var err error

		if ev, err = NewEvaluator(p); err != nil {
			return nil, err
		}
	}

	c := NewCoverage(p)

	var (
		sess *Session
		file string
	)

	for _, e := range events {
		if sess == nil || (e != nil && e.Pos.File != file) {
			sess = NewSession()
		}

		if e != nil {
			file = e.Pos.File
		}

		v, err := ev.EvaluateIn(sess, e)
		if err != nil {
			return nil, err
		}

		c.Add(v)
	}

	return c.Report(), nil
}

// CoverageItem is one part of a policy that can fire: a hook, a selector, a
// filter value, a binary, a process filter value or an action.
type CoverageItem struct {
	// Kind is "hook", "selector", "value", "filter", "binary", "process" or
	// "action"; see the Coverage constants for when each fires.
	Kind string

	// Path is the YAML path of the item, such as
	// "spec.kprobes[0].selectors[1].matchArgs[0].values[2]".
	Path string

	// Hook is the YAML path of the hook the item belongs to, such as
	// "spec.kprobes[0]".
	Hook string

	// What is the item, such as the value or the action name. A member of a
	// list is "list:NAME: member".
	What string

	// Hits is how many events made it fire.
	Hits int

	// Pos is where the item is in the policy.
	Pos Pos
}

// Fired reports whether any event made the item fire.
func (it CoverageItem) Fired() bool { return it.Hits > 0 }

// CoverageReport is the coverage of one policy.
type CoverageReport struct {
	// Policy is the policy name.
	Policy string

	// Events is the number of verdicts of the policy added, including the
	// Unmatched ones.
	Events int

	// Unmatched is how many of the events belonged to no hook.
	Unmatched int

	// Items are all items, in policy order: a hook, then its selectors, each
	// followed by its filter values, binaries and actions.
	Items []CoverageItem

	// Ratio is the share of items that fired, from 0 to 1. It is 1 for a
	// policy without items.
	Ratio float64
}

// Fired returns how many items fired.
func (r *CoverageReport) Fired() int {
	n := 0

	for _, it := range r.Items {
		if it.Fired() {
			n++
		}
	}

	return n
}

// Unfired returns the items that never fired, in policy order.
func (r *CoverageReport) Unfired() []CoverageItem {
	var out []CoverageItem

	for _, it := range r.Items {
		if !it.Fired() {
			out = append(out, it)
		}
	}

	return out
}

// KindRatio returns the share of the items of one kind that fired, and how
// many items of the kind there are. The share is 1 when there are none.
func (r *CoverageReport) KindRatio(kind string) (ratio float64, total int) {
	fired := 0

	for _, it := range r.Items {
		if it.Kind != kind {
			continue
		}

		total++

		if it.Fired() {
			fired++
		}
	}

	if total == 0 {
		return 1, 0
	}

	return float64(fired) / float64(total), total
}

// Below reports whether the share of fired items is under min, a fraction
// from 0 to 1. A CI job fails the build when it is true.
func (r *CoverageReport) Below(min float64) bool { return r.Ratio < min }

// BelowKind is Below for the items of one kind. Without items of the kind it
// is false.
func (r *CoverageReport) BelowKind(kind string, min float64) bool {
	ratio, total := r.KindRatio(kind)

	return total > 0 && ratio < min
}
