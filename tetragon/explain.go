package tetragon

import (
	"fmt"
	"io"
	"strings"
)

// maxExplainValues is how many values of a filter Explain lists before it
// cuts the list.
const maxExplainValues = 8

// Explain writes a readable account of v: the hook, each selector with the
// result of each filter, the deciding selector and the actions that run.
func (v *Verdict) Explain(w io.Writer) error {
	var sb strings.Builder

	v.explain(&sb)

	_, err := io.WriteString(w, sb.String())

	return err
}

func (v *Verdict) explain(sb *strings.Builder) {
	if v.Hook == nil {
		fmt.Fprintf(sb, "policy %s: no hook matches %s\n", v.Policy, describeEvent(v.Event))
		writeNotes(sb, v.Notes)

		return
	}

	h := v.Hook

	fmt.Fprintf(sb, "policy %s, %s %s (%s", v.Policy, h.Kind, hookName(h), hookPath(h))

	if pos := h.Pos.String(); pos != "" {
		sb.WriteString(", " + pos)
	}

	sb.WriteString(")\n")

	for i, tr := range v.Selectors {
		label := ""
		if tr.Selector != nil && tr.Selector.Label != "" {
			label = fmt.Sprintf(" %q", tr.Selector.Label)
		}

		result := "no match"
		if tr.undecided {
			result = "unknown"
		}

		if tr.Matched {
			result = "match"
			if i == v.Selector {
				result += "  <- decides"
			}
		}

		fmt.Fprintf(sb, "  selector %d%s: %s\n", i, label, result)

		for _, f := range tr.Filters {
			writeFilter(sb, f)
		}
	}

	switch {
	case v.Hook != nil && len(v.Hook.Selectors) == 0:
		sb.WriteString("  no selectors: every call is posted\n")
	case v.Selector < 0 && len(v.Unknown) == 0:
		sb.WriteString("  no selector matches\n")
	}

	if len(v.Actions) > 0 {
		fmt.Fprintf(sb, "  actions: %s\n", actionList(v.Actions, v.Selector < 0 || selectorHasNoActions(v)))
	}

	if len(v.ReturnActions) > 0 {
		fmt.Fprintf(sb, "  return actions: %s\n", actionList(v.ReturnActions, false))
	}

	fmt.Fprintf(sb, "  result: %s\n", v.result())
	writeNotes(sb, v.Notes)
}

func selectorHasNoActions(v *Verdict) bool {
	if v.Selector < 0 || v.Selector >= len(v.Selectors) {
		return len(v.Actions) == 1 && v.Actions[0].Written == string(ActionPost)
	}

	s := v.Selectors[v.Selector].Selector

	return s != nil && len(s.MatchActions) == 0
}

func hookName(h *Hook) string {
	switch h.Kind {
	case HookTracepoint:
		return h.Subsystem + "/" + h.Event
	case HookUprobe:
		if len(h.Symbols) > 0 {
			return h.Path + " " + strings.Join(h.Symbols, ",")
		}

		return h.Path
	case HookUSDT:
		return h.Path + " " + h.Provider + ":" + h.Probe
	}

	return h.Call
}

func describeEvent(ev *Event) string {
	if ev == nil {
		return "the event"
	}

	switch ev.Kind {
	case EventTracepoint:
		return fmt.Sprintf("tracepoint %s/%s", ev.Subsystem, ev.Event)
	case EventLSM:
		return "LSM hook " + ev.Function
	case EventUprobe:
		if ev.Symbol == "" {
			return "uprobe " + ev.Path
		}

		return "uprobe " + ev.Path + " " + ev.Symbol
	case EventUSDT:
		return "USDT probe " + ev.Path + " " + ev.Provider + ":" + ev.Probe
	}

	return "kprobe " + ev.Function
}

func writeFilter(sb *strings.Builder, f FilterTrace) {
	sb.WriteString("    ")

	if f.Observed == "not supported" && f.Operator == "" {
		fmt.Fprintf(sb, "%s: not supported, cannot be evaluated\n", f.Field)

		return
	}

	fmt.Fprintf(sb, "%s[%d]", f.Field, f.Index)

	if f.Arg != "" {
		sb.WriteString(" " + f.Arg)
	}

	fmt.Fprintf(sb, " %s [%s]: %s ", f.Operator, listValues(f.Values), f.Observed)

	if f.Matched {
		sb.WriteString("match")
	} else {
		sb.WriteString("no match")
	}

	if f.Note != "" {
		fmt.Fprintf(sb, " (%s)", f.Note)
	}

	sb.WriteByte('\n')
}

func listValues(vals []string) string {
	if len(vals) > maxExplainValues {
		return strings.Join(vals[:maxExplainValues], " ") + fmt.Sprintf(" ... %d more", len(vals)-maxExplainValues)
	}

	return strings.Join(vals, " ")
}

func actionList(as []Action, implicit bool) string {
	parts := make([]string, len(as))

	for i, a := range as {
		s := string(a.Name)

		switch a.Name {
		case ActionOverride:
			s += fmt.Sprintf("(%d)", a.ArgError)
		case ActionSignal:
			s += fmt.Sprintf("(%d)", a.ArgSig)
		}

		parts[i] = s
	}

	out := strings.Join(parts, ", ")
	if implicit {
		out += " (implicit)"
	}

	return out
}

// result summarises what happens to the event.
func (v *Verdict) result() string {
	if len(v.Unknown) > 0 {
		return "unknown: " + strings.Join(v.Unknown, "; ")
	}

	parts := []string{"not posted"}
	if v.Posted {
		parts[0] = "posted"
	}

	if v.Killed {
		parts = append(parts, "process killed")
	} else if v.Signal != 0 {
		parts = append(parts, fmt.Sprintf("signal %d sent", v.Signal))
	}

	if v.Override {
		parts = append(parts, fmt.Sprintf("call overridden, returns %d", v.Errno))
	}

	if v.Monitor {
		parts = append(parts, "monitor mode, nothing enforced")
	}

	return strings.Join(parts, ", ")
}

func writeNotes(sb *strings.Builder, notes []string) {
	for _, n := range notes {
		fmt.Fprintf(sb, "  note: %s\n", n)
	}
}
