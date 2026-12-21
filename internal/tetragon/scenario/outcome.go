package scenario

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// Outcomes is what the guest driver records about one run.
type Outcomes struct {
	// Scenario is the scenario name.
	Scenario string `json:"scenario"`

	// Tetragon describes the agent process.
	Tetragon AgentOutcome `json:"tetragon"`

	// Steps has one entry per step that was started, in order.
	Steps []StepOutcome `json:"steps"`

	// Error is set when the driver itself failed, e.g. the agent never became
	// ready. The steps are then missing or incomplete.
	Error string `json:"error,omitempty"`
}

// AgentOutcome is how the Tetragon process behaved.
type AgentOutcome struct {
	// Argv is the command line the agent was started with.
	Argv []string `json:"argv"`

	// PID is the agent's process id in the guest.
	PID int `json:"pid"`

	// Started is when the driver started the agent.
	Started time.Time `json:"started"`

	// Ready is when the readiness marker appeared in the agent log; zero if
	// it never did.
	Ready time.Time `json:"ready"`

	// StartSeconds is Ready minus Started.
	StartSeconds float64 `json:"start_seconds"`

	// Stopped is when the agent had ended.
	Stopped time.Time `json:"stopped"`

	// ExitCode is the agent's exit status, -1 if it was killed by a signal.
	ExitCode int `json:"exit_code"`

	// Signal names the signal that ended the agent, if any.
	Signal string `json:"signal,omitempty"`

	// KilledByDriver reports that the agent ignored SIGTERM and had to be
	// killed, so the export file may be incomplete.
	KilledByDriver bool `json:"killed_by_driver,omitempty"`
}

// StepOutcome is what happened to one step's process.
type StepOutcome struct {
	// Name is the step name.
	Name string `json:"name"`

	// Argv is the process's argv.
	Argv []string `json:"argv"`

	// PID is the process id in the guest; zero if it did not start.
	PID int `json:"pid"`

	// Start and End bracket the process's life, in guest wall-clock time.
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`

	// ExitCode is the exit status; -1 if a signal ended the process.
	ExitCode int `json:"exit_code"`

	// Signal names the signal that killed the process, such as "SIGKILL";
	// empty if it exited by itself.
	Signal string `json:"signal,omitempty"`

	// TimedOut reports that the driver killed the process after the step
	// timeout.
	TimedOut bool `json:"timed_out,omitempty"`

	// StartError is set if the process could not be started at all.
	StartError string `json:"start_error,omitempty"`

	// Stdout and Stderr are what the process printed, truncated.
	Stdout string `json:"stdout,omitempty"`
	Stderr string `json:"stderr,omitempty"`

	// Result is the helper's own report, from the last JSON line on stdout;
	// nil if the process was killed before it reported, or printed none.
	Result *HelperResult `json:"result,omitempty"`
}

// Killed reports whether a signal ended the process, and which.
func (s StepOutcome) Killed() (signal string, ok bool) { return s.Signal, s.Signal != "" }

// HelperResult is the JSON line a workload helper prints.
type HelperResult struct {
	// Op is the subcommand.
	Op string `json:"op"`

	// Ret is the return value of the decisive syscall: the first one that
	// failed, else the last one made.
	Ret int64 `json:"ret"`

	// Errno is the errno of that syscall, 0 on success.
	Errno int `json:"errno"`

	// ErrName is the symbolic name of Errno, such as "EPERM".
	ErrName string `json:"errname,omitempty"`

	// Calls lists every syscall the helper made, in order.
	Calls []Call `json:"calls,omitempty"`

	// Note carries operation specifics, such as the child pid of a ptrace.
	Note string `json:"note,omitempty"`

	// State is what the helper's thread looked like when a subcommand had
	// changed its namespaces or capabilities and before it ran the next
	// subcommand; nil when no subcommand changed either.
	State *ThreadState `json:"state,omitempty"`
}

// ThreadState is the namespaces and capability sets of one thread. Tetragon's
// export shows a process by its exec, so this is the only record of what the
// hooked thread had when a policy filtered on its namespaces or capabilities.
// The members are those of the lines of current.jsonl that
// tetragonvm-record writes next to the export of an oracle case.
type ThreadState struct {
	// NS maps a namespace type, in the spelling of Tetragon's export, to
	// the namespace.
	NS map[string]Namespace `json:"ns"`

	// CapMasks are the capability sets as hexadecimal masks.
	CapMasks CapMasks `json:"cap_masks"`
}

// Namespace is one namespace of a thread.
type Namespace struct {
	// Inum is the inode number of the namespace.
	Inum uint64 `json:"inum"`

	// IsHost reports that it is the namespace of pid 1.
	IsHost bool `json:"is_host"`
}

// CapMasks are the three capability sets, each as a hexadecimal mask with
// bit n for capability n.
type CapMasks struct {
	Permitted   string `json:"permitted"`
	Effective   string `json:"effective"`
	Inheritable string `json:"inheritable"`
}

// Call is one syscall made by a helper.
type Call struct {
	Name    string `json:"name"`
	Ret     int64  `json:"ret"`
	Errno   int    `json:"errno"`
	ErrName string `json:"errname,omitempty"`
}

// ParseHelperResult extracts the helper report from a process's stdout: the
// last line that is a JSON object with an "op" key. It returns nil if there is
// none.
func ParseHelperResult(stdout string) *HelperResult {
	lines := bytes.Split([]byte(stdout), []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var r HelperResult
		if err := json.Unmarshal(line, &r); err == nil && r.Op != "" {
			return &r
		}
	}
	return nil
}

// ReadOutcomes parses the outcomes file the guest wrote.
func ReadOutcomes(data []byte) (*Outcomes, error) {
	var o Outcomes
	if err := json.Unmarshal(data, &o); err != nil {
		return nil, fmt.Errorf("outcomes: %w", err)
	}
	return &o, nil
}

// Step returns the outcome of the step with the given name.
func (o *Outcomes) Step(name string) (StepOutcome, bool) {
	for _, s := range o.Steps {
		if s.Name == name {
			return s, true
		}
	}
	return StepOutcome{}, false
}
