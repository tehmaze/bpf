package tracingpolicy

// Evaluator gives the verdict of one policy for events.
type Evaluator struct {
	policy *Policy
}

// NewEvaluator prepares p for evaluation. It fails when a filter value
// cannot be compiled for its argument type.
func NewEvaluator(p *Policy) (*Evaluator, error) {
	return nil, errNotImplemented
}

// Policy returns the policy being evaluated.
func (e *Evaluator) Policy() *Policy { return e.policy }

// Evaluate returns the verdict for ev. An event that no hook of the policy
// matches gives a Verdict with a nil Hook.
func (e *Evaluator) Evaluate(ev *Event) (*Verdict, error) {
	return nil, errNotImplemented
}

// Verdict is what a policy does with one event.
type Verdict struct {
	// Policy is the policy name.
	Policy string

	// Event is the event evaluated.
	Event *Event

	// Hook is the hook the event belongs to; nil when the policy has none.
	Hook *Hook

	// Selector is the index of the deciding selector: the first one whose
	// filters all match. It is -1 when no selector matched or the hook has
	// none.
	Selector int

	// Selectors has the trace of each selector, in order, as far as
	// evaluation went.
	Selectors []SelectorTrace

	// Actions are the actions that run, in order. A hook without selectors,
	// or a matching selector without matchActions, posts the event.
	Actions []Action

	// Posted reports whether Tetragon exports the event.
	Posted bool

	// Killed reports that an action kills the process.
	Killed bool

	// Signal is the signal an action sends, 0 for none.
	Signal uint32

	// Override reports that an action skips the function and makes it
	// return Errno.
	Override bool

	// Errno is the error returned under Override.
	Errno int32

	// Notes are remarks on the evaluation, such as a value Tetragon would
	// have truncated.
	Notes []string
}

// SelectorTrace is how one selector fared.
type SelectorTrace struct {
	// Selector is the selector.
	Selector *Selector

	// Matched reports that all its filters matched.
	Matched bool

	// Filters has one entry per filter, in the order they were checked.
	Filters []FilterTrace
}

// FilterTrace is how one filter fared.
type FilterTrace struct {
	// Field is the selector field, such as "matchArgs" or "matchBinaries".
	Field string

	// Index is the filter's position in that field.
	Index int

	// Operator is the filter's operator.
	Operator Operator

	// Values are the filter's values, with lists expanded.
	Values []string

	// Observed is the event's value the filter compared, formatted.
	Observed string

	// Matched reports whether the filter matched.
	Matched bool

	// Value is the index in Values of the value that matched, -1 when none
	// did or the operator matches on no single value.
	Value int

	// Pos is where the filter is in the policy.
	Pos Pos
}
