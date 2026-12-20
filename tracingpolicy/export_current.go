package tracingpolicy

import (
	"encoding/json"
	"fmt"
	"maps"
)

// currentKey is the key of an optional annotation next to the event body in
// an export line. Tetragon's export shows a process by what it was at exec:
// the ns and cap of a process_kprobe event are those of the process_exec
// event, however the process changed afterwards. The VM harness adds
// currentKey to kprobe and tracepoint events with the namespaces and
// capability sets the workload helper observed on the hooked thread, so that
// the filters that depend on the state at the hook can be checked:
//
//	"tvm_current": {
//	  "ns":  {"uts": {"inum": 4026532500, "is_host": false}, ...},
//	  "cap_masks": {"permitted": "0x1ff", "effective": "0x1ff", "inheritable": "0x0"}
//	}
//
// Both members are optional. Namespace types that ns leaves out keep their
// exec-time value.
const currentKey = "tvm_current"

type wireCurrent struct {
	NS       *wireNamespaces `json:"ns"`
	CapMasks *struct {
		Permitted   string `json:"permitted"`
		Effective   string `json:"effective"`
		Inheritable string `json:"inheritable"`
	} `json:"cap_masks"`
}

// applyBaseline sets ExecNamespaces and ExecCaps of a process from the first
// exec event of its PID seen so far in the export. It also serves the
// processes in EventSet.Processes, so that an event built from one carries
// the baseline.
func applyBaseline(set *EventSet, p *Process) {
	if p == nil {
		return
	}

	b, ok := set.baseline[p.PID]
	if !ok {
		return
	}

	if b.Namespaces != nil {
		p.ExecNamespaces = maps.Clone(b.Namespaces)
	}

	if b.CapsKnown {
		c := b.Caps
		p.ExecCaps = &c
	}
}

// applyCurrent overlays an annotation (see currentKey) on the process of an
// event.
func applyCurrent(ev *Event, raw json.RawMessage) error {
	var w wireCurrent
	if err := json.Unmarshal(raw, &w); err != nil {
		return err
	}

	if w.NS != nil {
		merged := maps.Clone(ev.Process.Namespaces)
		if merged == nil {
			merged = map[string]Namespace{}
		}

		maps.Copy(merged, w.NS.namespaces())
		ev.Process.Namespaces = merged
	}

	if m := w.CapMasks; m != nil {
		var c Capabilities

		for _, f := range []struct {
			name string
			in   string
			dst  *[]string
		}{{"permitted", m.Permitted, &c.Permitted}, {"effective", m.Effective, &c.Effective}, {"inheritable", m.Inheritable, &c.Inheritable}} {
			mask, ok := parseHexMask(f.in)
			if !ok {
				return fmt.Errorf("cap_masks.%s: %q is not a hexadecimal mask", f.name, f.in)
			}

			*f.dst = capsFromMask(mask)
		}

		ev.Process.Caps, ev.Process.CapsKnown = c, true
	}

	return nil
}
