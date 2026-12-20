package tracingpolicy

import "io"

// Explain writes a readable account of v: the hook, each selector with the
// result of each filter, the deciding selector and the actions that run.
func (v *Verdict) Explain(w io.Writer) error {
	return errNotImplemented
}
