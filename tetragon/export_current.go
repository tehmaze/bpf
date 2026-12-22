package tetragon

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"time"
)

// retiredCurrentKey is the key an earlier recorder added to the export lines
// themselves. An export is what the agent wrote, so ReadExport rejects the
// key; the annotation lives in the sidecar file read by ApplyCurrent.
const retiredCurrentKey = "tvm_current"

// ApplyCurrent reads the sidecar file current.jsonl that the VM recorder
// writes next to an export.json, and overlays it on the events of the set.
// Tetragon's export shows a process by what it was at exec: the ns and cap of
// a process_kprobe event are those of the process_exec event, however the
// process changed afterwards. The sidecar holds the namespaces and capability
// sets the workload helper observed on the hooked thread, so that the filters
// that depend on the state at the hook can be checked. name names the input
// in diagnostics.
//
// The file has one JSON object per line. exec_id and time identify the event,
// as they appear in the export line (the process's exec_id and the line's
// top-level time):
//
//	{"exec_id":"...","time":"2026-12-20T16:22:27.46Z",
//	 "ns":{"uts":{"inum":4026532500,"is_host":false}},
//	 "cap_masks":{"permitted":"0x1ff","effective":"0x1ff","inheritable":"0x0"}}
//
// ns and cap_masks are both optional. Namespace types that ns leaves out keep
// their exec-time value. An annotated event has Process.StateAtExec false; the
// events without a line keep it true. A line that matches no event, matches
// more than one, or repeats an earlier line is an error, reported as a
// CodeEvent diagnostic with its line number; all such lines are collected in
// the returned Diagnostics, and the lines that are fine are applied.
func (s *EventSet) ApplyCurrent(r io.Reader, name string) error {
	index := map[eventID][]*Event{}

	for _, ev := range s.Events {
		k := eventID{ev.Process.ExecID, ev.Time.UnixNano()}
		index[k] = append(index[k], ev)
	}

	var (
		diags Diagnostics
		seen  = map[eventID]bool{}
	)

	br := bufio.NewReader(r)

	for line := 1; ; line++ {
		data, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(data)) > 0 {
			if derr := s.applyCurrentLine(data, index, seen); derr != nil {
				diags = append(diags, Diagnostic{
					Code:     CodeEvent,
					Severity: SeverityError,
					Pos:      Pos{File: name, Line: line, Column: 1},
					Message:  derr.Error(),
				})
			}
		}

		if err != nil {
			if !errors.Is(err, io.EOF) {
				diags = append(diags, Diagnostic{
					Code:     CodeEvent,
					Severity: SeverityError,
					Pos:      Pos{File: name, Line: line, Column: 1},
					Message:  "read: " + err.Error(),
				})
			}

			break
		}
	}

	if len(diags) > 0 {
		return diags
	}

	return nil
}

// eventID identifies an event of an export: the exec_id of its process and
// its time in nanoseconds.
type eventID struct {
	execID string
	time   int64
}

type wireCurrent struct {
	ExecID   string          `json:"exec_id"`
	Time     string          `json:"time"`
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
func applyBaseline(set *EventSet, node string, p *Process) {
	if p == nil {
		return
	}

	b, ok := set.baseline[nodePID{node, p.PID}]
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

// applyCurrentLine applies one sidecar line. The index maps the identity of
// each event to the events with it; seen records the identities applied.
func (s *EventSet) applyCurrentLine(data []byte, index map[eventID][]*Event, seen map[eventID]bool) error {
	var w wireCurrent

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	if err := dec.Decode(&w); err != nil {
		return fmt.Errorf("current: %w", err)
	}

	if w.ExecID == "" || w.Time == "" {
		return errors.New("current: exec_id and time are required")
	}

	when, err := time.Parse(time.RFC3339Nano, w.Time)
	if err != nil {
		return fmt.Errorf("current: time: %w", err)
	}

	k := eventID{w.ExecID, when.UnixNano()}

	evs := index[k]

	switch {
	case len(evs) == 0:
		return fmt.Errorf("current: no event with exec_id %q at %s", w.ExecID, w.Time)
	case len(evs) > 1:
		return fmt.Errorf("current: %d events have exec_id %q at %s", len(evs), w.ExecID, w.Time)
	case seen[k]:
		return fmt.Errorf("current: a second line for exec_id %q at %s", w.ExecID, w.Time)
	}

	seen[k] = true

	return applyCurrent(evs[0], &w)
}

// applyCurrent overlays an annotation on the process of an event.
func applyCurrent(ev *Event, w *wireCurrent) error {
	ev.Process.StateAtExec = false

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
