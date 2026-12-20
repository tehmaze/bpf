package tracingpolicy

import "io"

// Coverage collects verdicts of one policy over an event set.
type Coverage struct {
	policy *Policy
}

// NewCoverage starts an empty coverage of p.
func NewCoverage(p *Policy) *Coverage { return &Coverage{policy: p} }

// Add records a verdict of the policy.
func (c *Coverage) Add(v *Verdict) {}

// Report lists what never fired.
func (c *Coverage) Report() *CoverageReport { return &CoverageReport{Policy: c.policy.Name} }

// CoverageItem is one part of a policy that can fire: a hook, a selector, a
// filter value, a binary or an action.
type CoverageItem struct {
	// Kind is "hook", "selector", "value", "binary" or "action".
	Kind string

	// Path is the YAML path of the item, such as
	// "spec.kprobes[0].selectors[1].matchArgs[0].values[2]".
	Path string

	// What is the item, such as the value or the action name.
	What string

	// Hits is how many events made it fire.
	Hits int

	// Pos is where the item is in the policy.
	Pos Pos
}

// CoverageReport is the coverage of one policy.
type CoverageReport struct {
	// Policy is the policy name.
	Policy string

	// Events is the number of verdicts added.
	Events int

	// Items are all items, in policy order.
	Items []CoverageItem

	// Ratio is the share of items that fired, from 0 to 1.
	Ratio float64
}

// Unfired returns the items that never fired.
func (r *CoverageReport) Unfired() []CoverageItem { return nil }

// WriteText writes the report for people.
func (r *CoverageReport) WriteText(w io.Writer) error { return errNotImplemented }

// WriteJSON writes the report as JSON.
func (r *CoverageReport) WriteJSON(w io.Writer) error { return errNotImplemented }
