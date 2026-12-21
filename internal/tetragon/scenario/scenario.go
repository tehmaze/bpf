package scenario

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"go.yaml.in/yaml/v3"
)

// HelperPaths are the guest paths of the workload helper. They are identical
// copies of one binary, so a policy can select the steps by binary path.
var HelperPaths = []string{
	"/usr/bin/tvw",
	"/opt/tvm/other/tvw",
	"/usr/local/sbin/tvw-third",
}

// Defaults for the optional step and scenario fields.
const (
	DefaultSettle  = 500 * time.Millisecond
	DefaultDrain   = time.Second
	DefaultAfter   = 300 * time.Millisecond
	DefaultTimeout = 10 * time.Second
)

// Duration is a [time.Duration] that reads and writes as text such as "300ms".
type Duration time.Duration

// UnmarshalText parses the [time.ParseDuration] syntax.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	if v < 0 {
		return fmt.Errorf("negative duration %q", b)
	}
	*d = Duration(v)
	return nil
}

// MarshalText renders the duration as text.
func (d Duration) MarshalText() ([]byte, error) {
	return []byte(time.Duration(d).String()), nil
}

// Std returns d as a [time.Duration].
func (d Duration) Std() time.Duration { return time.Duration(d) }

// Scenario is an ordered list of steps run while the policy is loaded.
type Scenario struct {
	// Name labels the scenario in the outcomes.
	Name string `yaml:"name" json:"name"`

	// Description is free text.
	Description string `yaml:"description,omitempty" json:"description,omitempty"`

	// AgentArgs are extra flags for the tetragon command line, such as
	// --disable-kprobe-multi, which Override actions on non-syscall functions
	// need.
	AgentArgs []string `yaml:"agent_args,omitempty" json:"agent_args,omitempty"`

	// Settle is the wait between Tetragon reporting ready and the first step.
	Settle Duration `yaml:"settle,omitempty" json:"settle"`

	// Drain is the wait between the last step and stopping Tetragon, so late
	// events reach the export file.
	Drain Duration `yaml:"drain,omitempty" json:"drain"`

	// Steps run one after the other.
	Steps []Step `yaml:"steps" json:"steps"`
}

// Step runs one helper process.
type Step struct {
	// Name labels the step; it must be unique within the scenario.
	Name string `yaml:"name" json:"name"`

	// Bin is the guest path of the helper copy to run; one of HelperPaths.
	Bin string `yaml:"bin,omitempty" json:"bin"`

	// Args are the helper's arguments: a subcommand and its operands.
	Args []string `yaml:"args" json:"args"`

	// UID and GID, when set, are the credentials the process starts with.
	UID *uint32 `yaml:"uid,omitempty" json:"uid,omitempty"`
	GID *uint32 `yaml:"gid,omitempty" json:"gid,omitempty"`

	// After is the wait after the process ended, so its events are exported
	// before the next step starts.
	After Duration `yaml:"after,omitempty" json:"after"`

	// Timeout kills the process if it has not ended by then.
	Timeout Duration `yaml:"timeout,omitempty" json:"timeout"`
}

// Parse reads a scenario from YAML, rejects unknown keys, fills in defaults
// and validates it.
func Parse(data []byte) (*Scenario, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var s Scenario
	if err := dec.Decode(&s); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("scenario: empty document")
		}
		return nil, fmt.Errorf("scenario: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("scenario: more than one document")
	}
	s.applyDefaults()
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

func (s *Scenario) applyDefaults() {
	if s.Settle == 0 {
		s.Settle = Duration(DefaultSettle)
	}
	if s.Drain == 0 {
		s.Drain = Duration(DefaultDrain)
	}
	for i := range s.Steps {
		st := &s.Steps[i]
		if st.Bin == "" {
			st.Bin = HelperPaths[0]
		}
		if st.After == 0 {
			st.After = Duration(DefaultAfter)
		}
		if st.Timeout == 0 {
			st.Timeout = Duration(DefaultTimeout)
		}
	}
}

// Validate checks the scenario.
func (s *Scenario) Validate() error {
	if s.Name == "" {
		return errors.New("scenario: name is empty")
	}
	if len(s.Steps) == 0 {
		return errors.New("scenario: no steps")
	}
	seen := map[string]bool{}
	for i, st := range s.Steps {
		switch {
		case st.Name == "":
			return fmt.Errorf("scenario: step %d has no name", i+1)
		case seen[st.Name]:
			return fmt.Errorf("scenario: duplicate step name %q", st.Name)
		case !slices.Contains(HelperPaths, st.Bin):
			return fmt.Errorf("scenario: step %q: bin %q is not one of %v", st.Name, st.Bin, HelperPaths)
		case len(st.Args) == 0:
			return fmt.Errorf("scenario: step %q: no args (the first is the helper subcommand)", st.Name)
		}
		seen[st.Name] = true
	}
	return nil
}

// JSON renders the scenario in the form the guest driver reads.
func (s *Scenario) JSON() ([]byte, error) { return json.MarshalIndent(s, "", "  ") }

// ParseJSON reads the scenario from the guest's JSON form.
func ParseJSON(data []byte) (*Scenario, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var s Scenario
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("scenario: %w", err)
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}
