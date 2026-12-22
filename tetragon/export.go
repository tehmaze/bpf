package tetragon

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// The export's event types that feed the process table.
const (
	kindExec EventKind = "process_exec"
	kindExit EventKind = "process_exit"
)

// maxAncestors bounds the walk up the process tree, so a cycle in a
// malformed export cannot loop.
const maxAncestors = 4096

// ReadExport reads Tetragon's JSON export (one JSON object per line, as
// written by --export-filename or "tetra getevents -o json"). It keeps
// process_kprobe, process_tracepoint, process_lsm, process_uprobe and process_usdt events,
// uses process_exec events to fill in each event's parent and ancestors, and
// skips other event types.
// name names the input in positions and diagnostics.
//
// The export is protojson with proto field names (snake_case). Integers may
// be JSON numbers or strings. Every exported event gets an Observed with
// Posted true, the policy name, the action as exported (such as
// "KPROBE_ACTION_SIGKILL") and Actions holding its canonical ActionName.
// Capability names are normalised to the CAP_ spelling.
//
// The export shows a process by its exec: the ns and cap of a kprobe event
// are those of the process_exec event, whatever the process did afterwards.
// Process.Namespaces and Caps therefore hold the exec-time values, unless
// a sidecar overlays them (see EventSet.ApplyCurrent). A line with the
// "tvm_current" key of an earlier recorder is rejected. The
// baseline of matchNamespaceChanges and matchCapabilityChanges
// (Process.ExecNamespaces and ExecCaps) is that of the first process_exec
// event of the event's PID on its node; it stays unknown when the file has
// none, or when the export carries no ns or cap.
//
// Parent and Ancestors come from the event's own parent and ancestors
// objects when present and from the processes seen earlier in the file
// (keyed by exec_id, following parent_exec_id) otherwise. Ancestors lists
// the binaries from the parent up, nearest first, and stops at the first
// process that is not known, or at a process that is its own parent.
// Embedded parent and ancestor processes are added to EventSet.Processes
// when no process_exec for them was seen.
//
// The export of an agent with several policies holds the events of all of
// them. Observed.PolicyName is the policy an event came from. An [Evaluator]
// and [CoverageOf] do not look at it: they take any event that fits a hook of
// their own policy. To compare a verdict with Observed, or to count only what
// one policy saw, select the events by that name first.
//
// A file can hold the exports of several nodes. Event.Node tells them apart,
// and a baseline belongs to a process on its node.
//
// Nothing in an export names the release that wrote it. Fields that the reader
// does not know are ignored, and an action that it does not know is kept in
// Observed.Action, with no Actions. The exports of Tetragon v1.7.1 and v1.8.0
// are tested.
//
// A line that is not valid JSON, or whose event cannot be decoded, is
// skipped and reported as a CodeEvent diagnostic with its line number. All
// such lines are collected: the returned error is a Diagnostics, and the
// EventSet holds what could be read.
func ReadExport(r io.Reader, name string) (*EventSet, error) {
	set := &EventSet{Processes: map[string]*Process{}, baseline: map[nodePID]*Process{}}

	var diags Diagnostics

	br := bufio.NewReader(r)

	for line := 1; ; line++ {
		data, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(data)) > 0 {
			if derr := readExportLine(set, data, Pos{File: name, Line: line, Column: 1}); derr != nil {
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
		return set, diags
	}

	return set, nil
}

type wireEvent struct {
	Process   *wireProcess  `json:"process"`
	Parent    *wireProcess  `json:"parent"`
	Ancestors []wireProcess `json:"ancestors"`

	// kprobe, lsm, uprobe and usdt
	FunctionName string            `json:"function_name"`
	Args         []json.RawMessage `json:"args"`
	Return       json.RawMessage   `json:"return"`

	// uprobe and usdt
	Path     string `json:"path"`
	Symbol   string `json:"symbol"`
	Provider string `json:"provider"`
	Name     string `json:"name"`

	// tracepoint
	Subsys string `json:"subsys"`
	Event  string `json:"event"`

	PolicyName   string   `json:"policy_name"`
	Action       string   `json:"action"`
	ReturnAction string   `json:"return_action"`
	Message      string   `json:"message"`
	Tags         []string `json:"tags"`
}

func readExportLine(set *EventSet, data []byte, pos Pos) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return fmt.Errorf("not a JSON object: %w", err)
	}

	var (
		kind EventKind
		body json.RawMessage
	)

	for _, k := range []string{"process_exec", "process_exit", "process_kprobe", "process_tracepoint", "process_lsm", "process_uprobe", "process_usdt"} {
		if b, ok := top[k]; ok {
			kind, body = EventKind(k), b

			break
		}
	}

	if kind == "" {
		return nil
	}

	var when time.Time

	if t, ok := top["time"]; ok {
		var s string
		if err := json.Unmarshal(t, &s); err != nil {
			return fmt.Errorf("time: %w", err)
		}

		if s != "" {
			parsed, err := time.Parse(time.RFC3339Nano, s)
			if err != nil {
				return fmt.Errorf("time: %w", err)
			}

			when = parsed
		}
	}

	var node string

	if n, ok := top["node_name"]; ok {
		if err := json.Unmarshal(n, &node); err != nil {
			return fmt.Errorf("node_name: %w", err)
		}
	}

	var w wireEvent
	if err := json.Unmarshal(body, &w); err != nil {
		return fmt.Errorf("%s: %w", kind, err)
	}

	if w.Process == nil {
		return fmt.Errorf("%s: no process", kind)
	}

	switch kind {
	case kindExec:
		p := w.Process.process()
		if _, seen := set.baseline[nodePID{node, p.PID}]; !seen {
			// Only the first exec after the fork counts: Tetragon keeps
			// the namespaces and capabilities of that one.
			set.baseline[nodePID{node, p.PID}] = &p
		}

		registerProcess(set, w.Process, true)
		applyBaseline(set, node, set.Processes[w.Process.ExecID])
		registerProcess(set, w.Parent, false)

		for i := range w.Ancestors {
			registerProcess(set, &w.Ancestors[i], false)
		}

		return nil
	case kindExit:
		delete(set.baseline, nodePID{node, uint32(w.Process.PID)}) //nolint:gosec // Tetragon's pid is a uint32.
		registerProcess(set, w.Process, false)
		registerProcess(set, w.Parent, false)

		return nil
	}

	ev, err := buildEvent(set, kind, &w, pos)
	if err != nil {
		return err
	}

	applyBaseline(set, node, &ev.Process)

	if _, ok := top[retiredCurrentKey]; ok {
		return fmt.Errorf("%s: %q is not part of Tetragon's export; the observed state belongs in current.jsonl (see ApplyCurrent)",
			kind, retiredCurrentKey)
	}

	ev.Process.StateAtExec = true

	ev.Node, ev.Time = node, when
	set.Events = append(set.Events, ev)

	return nil
}

// registerProcess records a process by exec ID. An exec event replaces what
// an embedded copy left.
func registerProcess(set *EventSet, w *wireProcess, replace bool) {
	if w == nil || w.ExecID == "" {
		return
	}

	if _, ok := set.Processes[w.ExecID]; ok && !replace {
		return
	}

	p := w.process()
	set.Processes[w.ExecID] = &p
}

func buildEvent(set *EventSet, kind EventKind, w *wireEvent, pos Pos) (*Event, error) {
	ev := &Event{
		Kind:    kind,
		Process: w.Process.process(),
		Pos:     pos,
	}

	switch kind { //nolint:exhaustive // the remaining kinds are tracepoints.
	case EventKprobe, EventLSM:
		ev.Function = w.FunctionName
	case EventUprobe:
		ev.Path, ev.Symbol = w.Path, w.Symbol
	case EventUSDT:
		ev.Path, ev.Provider, ev.Probe = w.Path, w.Provider, w.Name
	default:
		ev.Subsystem, ev.Event = w.Subsys, w.Event
	}

	for i, a := range w.Args {
		v, err := decodeArg(a)
		if err != nil {
			return nil, fmt.Errorf("%s: args[%d]: %w", kind, i, err)
		}

		ev.Args = append(ev.Args, v)
	}

	if len(w.Return) > 0 && string(w.Return) != "null" {
		v, err := decodeArg(w.Return)
		if err != nil {
			return nil, fmt.Errorf("%s: return: %w", kind, err)
		}

		ev.Return = &v
	}

	ev.Observed = &Observed{
		PolicyName:   w.PolicyName,
		Action:       w.Action,
		ReturnAction: w.ReturnAction,
		Posted:       true,
		Message:      w.Message,
		Tags:         w.Tags,
	}

	if a, ok := ExportAction(w.Action); ok {
		ev.Observed.Actions = []ActionName{a}
	}

	registerProcess(set, w.Process, false)
	registerProcess(set, w.Parent, false)

	for i := range w.Ancestors {
		registerProcess(set, &w.Ancestors[i], false)
	}

	linkAncestry(set, ev, w)

	return ev, nil
}

// linkAncestry fills Parent and Ancestors.
func linkAncestry(set *EventSet, ev *Event, w *wireEvent) {
	seen := map[string]bool{}
	if ev.Process.ExecID != "" {
		seen[ev.Process.ExecID] = true
	}

	var chain []*Process

	add := func(p *Process) bool {
		if p == nil || (p.ExecID != "" && seen[p.ExecID]) || len(chain) >= maxAncestors {
			return false
		}

		if p.ExecID != "" {
			seen[p.ExecID] = true
		}

		chain = append(chain, p)

		return true
	}

	if w.Parent != nil {
		p := w.Parent.process()
		add(&p)
	} else if id := ev.Process.ParentExecID; id != "" {
		add(set.Processes[id])
	}

	for i := range w.Ancestors {
		p := w.Ancestors[i].process()
		if !add(&p) {
			break
		}
	}

	for len(chain) > 0 {
		next := chain[len(chain)-1].ParentExecID
		if next == "" || !add(set.Processes[next]) {
			break
		}
	}

	if len(chain) == 0 {
		return
	}

	parent := *chain[0]
	ev.Parent = &parent

	for _, p := range chain {
		ev.Ancestors = append(ev.Ancestors, p.Binary)
	}
}

// ExportAction maps an action name of Tetragon's export, such as
// KPROBE_ACTION_SIGKILL or TRACEPOINT_ACTION_POST, to the action. It reports
// false for a name that no action has, such as KPROBE_ACTION_UNKNOWN.
func ExportAction(s string) (ActionName, bool) {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "KPROBE_ACTION_"), "TRACEPOINT_ACTION_")

	switch s {
	case "POST":
		return ActionPost, true
	case "NOPOST":
		return ActionNoPost, true
	case "SIGKILL":
		return ActionSigkill, true
	case "SIGNAL":
		return ActionSignal, true
	case "OVERRIDE":
		return ActionOverride, true
	case "GETURL":
		return ActionGetURL, true
	case "DNSLOOKUP":
		return ActionDNSLookup, true
	case "TRACKSOCK":
		return ActionTrackSock, true
	case "UNTRACKSOCK":
		return ActionUntrackSock, true
	case "NOTIFYENFORCER":
		return ActionNotifyEnforcer, true
	case "CLEANUPENFORCERNOTIFICATION":
		return ActionCleanupEnforcerNotification, true
	case "SET":
		return ActionSet, true
	case "UPDATE_STATE":
		return ActionUpdateState, true
	case "FOLLOWFD":
		return ActionFollowFd, true
	case "UNFOLLOWFD":
		return ActionUnfollowFd, true
	case "COPYFD":
		return ActionCopyFd, true
	}

	return "", false
}
