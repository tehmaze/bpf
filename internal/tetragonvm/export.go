package tetragonvm

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/tehmaze/bpf/internal/tetragonvm/scenario"
)

// Event is one line of Tetragon's JSON export.
//
// The export wraps each event in an object with one key naming the event
// kind (process_exec, process_exit, process_kprobe, process_tracepoint, ...)
// next to the node name and the time. Raw is the whole line.
type Event struct {
	// Type is the event key, such as "process_kprobe".
	Type string

	// Time is the event time reported by the agent.
	Time time.Time

	// NodeName is the agent's node name.
	NodeName string

	// Body is the object under the event key.
	Body json.RawMessage

	// Raw is the complete export line.
	Raw json.RawMessage
}

// nonEventKeys are the top-level keys that are not the event body.
var nonEventKeys = map[string]bool{
	"node_name": true, "time": true, "node_labels": true, "cluster_name": true, "aggregation_options": true,
}

// ParseEvent parses one export line.
func ParseEvent(line []byte) (Event, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(line, &top); err != nil {
		return Event{}, fmt.Errorf("export line: %w", err)
	}
	e := Event{Raw: append(json.RawMessage(nil), line...)}
	var kinds []string
	for k := range top {
		if !nonEventKeys[k] {
			kinds = append(kinds, k)
		}
	}
	if len(kinds) != 1 {
		sort.Strings(kinds)
		return Event{}, fmt.Errorf("export line: want one event key, got %v", kinds)
	}
	e.Type = kinds[0]
	e.Body = top[e.Type]
	if raw, ok := top["time"]; ok {
		if err := json.Unmarshal(raw, &e.Time); err != nil {
			return Event{}, fmt.Errorf("export line: time: %w", err)
		}
	}
	if raw, ok := top["node_name"]; ok {
		_ = json.Unmarshal(raw, &e.NodeName)
	}
	return e, nil
}

// ReadExport parses an export file: one JSON event per line. Blank lines are
// skipped.
func ReadExport(r io.Reader) ([]Event, error) {
	var evs []Event
	sc := bufio.NewReaderSize(r, 1<<20)
	for n := 1; ; n++ {
		line, err := sc.ReadBytes('\n')
		if t := bytes.TrimSpace(line); len(t) > 0 {
			e, perr := ParseEvent(t)
			if perr != nil {
				return evs, fmt.Errorf("line %d: %w", n, perr)
			}
			evs = append(evs, e)
		}
		if err != nil {
			if err == io.EOF {
				return evs, nil
			}
			return evs, err
		}
	}
}

// Process is the process part of an event, reduced to the fields the policy
// comparisons need.
type Process struct {
	ExecID    string `json:"exec_id"`
	PID       uint32 `json:"pid"`
	UID       uint32 `json:"uid"`
	Binary    string `json:"binary"`
	Arguments string `json:"arguments"`
	Flags     string `json:"flags"`
	StartTime string `json:"start_time"`
	CWD       string `json:"cwd"`
}

// Kprobe is the body of a process_kprobe event, reduced to the fields that
// identify the policy and the enforcement action. The full body is in
// [Event.Body].
type Kprobe struct {
	Process      Process         `json:"process"`
	Parent       Process         `json:"parent"`
	FunctionName string          `json:"function_name"`
	PolicyName   string          `json:"policy_name"`
	Action       string          `json:"action"`
	Message      string          `json:"message"`
	Tags         []string        `json:"tags"`
	Args         json.RawMessage `json:"args"`
	Return       json.RawMessage `json:"return"`
}

// Kprobe decodes the body of a process_kprobe event.
func (e Event) Kprobe() (Kprobe, error) {
	var k Kprobe
	if e.Type != "process_kprobe" {
		return k, fmt.Errorf("event is %s, not process_kprobe", e.Type)
	}
	if err := json.Unmarshal(e.Body, &k); err != nil {
		return k, err
	}
	return k, nil
}

// ProcessOf decodes the process of any event that has one.
func (e Event) ProcessOf() (Process, error) {
	var b struct {
		Process Process `json:"process"`
	}
	if err := json.Unmarshal(e.Body, &b); err != nil {
		return Process{}, err
	}
	return b.Process, nil
}

// FilterToSteps keeps the events that concern the scenario's step processes:
// every event whose process is a step, plus the process_exec and process_exit
// events of processes a step started (children). The rest of the export, the
// guest's own processes and the agent's, is dropped. The order is kept.
func FilterToSteps(events []Event, out *scenario.Outcomes) []Event {
	keep := map[uint32]bool{}
	for _, s := range out.Steps {
		if s.PID > 0 {
			keep[uint32(s.PID)] = true
		}
	}
	// Children first: a child's exec event names a step as its parent.
	for _, e := range events {
		if e.Type != "process_exec" {
			continue
		}
		var b struct {
			Process Process `json:"process"`
			Parent  Process `json:"parent"`
		}
		if json.Unmarshal(e.Body, &b) == nil && keep[b.Parent.PID] && b.Process.PID != 0 {
			keep[b.Process.PID] = true
		}
	}
	var res []Event
	for _, e := range events {
		p, err := e.ProcessOf()
		if err == nil && keep[p.PID] {
			res = append(res, e)
		}
	}
	return res
}

// CurrentFile is the name of the sidecar file CurrentLines renders, next to
// the export.
const CurrentFile = "current.jsonl"

// CurrentLines renders the sidecar file (CurrentFile) that records the
// state the workload helper observed on the hooked thread
// (HelperResult.State) for the process_kprobe and process_tracepoint events
// of the steps that report one. Tetragon exports a process by what it was at
// exec, so without it the namespaces and capabilities a thread had when the
// hook fired are not in the record. The export lines themselves stay as the
// agent wrote them.
//
// Each line is a JSON object holding the exec_id of the event's process and
// the event's top-level time, which together identify the event, followed by
// the members of the ThreadState. It returns nil when no event has a state.
func CurrentLines(events []Event, out *scenario.Outcomes) ([]byte, error) {
	state := map[uint32]*scenario.ThreadState{}
	for _, s := range out.Steps {
		if s.PID > 0 && s.Result != nil && s.Result.State != nil {
			state[uint32(s.PID)] = s.Result.State
		}
	}
	var buf bytes.Buffer
	for i, e := range events {
		if e.Type != "process_kprobe" && e.Type != "process_tracepoint" {
			continue
		}
		p, err := e.ProcessOf()
		if err != nil || state[p.PID] == nil {
			continue
		}
		var top struct {
			Time string `json:"time"`
		}
		if err := json.Unmarshal(e.Raw, &top); err != nil || top.Time == "" || p.ExecID == "" {
			return nil, fmt.Errorf("export line %d: no exec_id or time to identify the event", i+1)
		}
		b, err := json.Marshal(struct {
			ExecID string `json:"exec_id"`
			Time   string `json:"time"`
			*scenario.ThreadState
		}{p.ExecID, top.Time, state[p.PID]})
		if err != nil {
			return nil, err
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if buf.Len() == 0 {
		return nil, nil
	}
	return buf.Bytes(), nil
}

// JoinRaw renders events as an export file: one raw line per event.
func JoinRaw(events []Event) []byte {
	var buf bytes.Buffer
	for _, e := range events {
		buf.Write(e.Raw)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}
