package guest

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/tehmaze/bpf/internal/tetragon/scenario"
)

// Guest paths of the staged inputs. The host copies them into the initramfs.
const (
	// ConfigPath is the driver configuration, a JSON [Config].
	ConfigPath = "/tetragonvm/config.json"

	// ScenarioPath is the scenario in its JSON form.
	ScenarioPath = "/tetragonvm/scenario.json"

	// PolicyPath is the TracingPolicy under test.
	PolicyPath = "/tetragonvm/policy.yaml"

	// DriverPath is where the driver binary sits; vmrun puts the test binary
	// at /test.
	DriverPath = "/test"

	// TetragonPath is the agent binary.
	TetragonPath = "/usr/local/bin/tetragon"

	// BPFLib is the directory with the agent's BPF objects.
	BPFLib = "/usr/local/lib/tetragon/bpf/"

	// LSMPath is the kernel's list of active security modules.
	LSMPath = "/sys/kernel/security/lsm"

	// OutDir receives the files the host copies back.
	OutDir = "/tmp/tvm-out"
)

// Names of the files in OutDir.
const (
	ExportFile   = "export.json"
	AgentLogFile = "agent.log"
	OutcomesFile = "outcomes.json"
	HelpFile     = "tetragon-help.txt"
	LSMFile      = "lsm"
)

// DefaultReadyMarker is the agent log text that means the agent is loaded and
// listening for events.
const DefaultReadyMarker = "Listening for events"

// Config tells the driver how to run the agent.
type Config struct {
	// ExtraArgs are appended to the agent's command line.
	ExtraArgs []string `json:"extra_args,omitempty"`

	// ReadyMarker is the text in the agent log that signals readiness; empty
	// means [DefaultReadyMarker].
	ReadyMarker string `json:"ready_marker,omitempty"`

	// StartTimeout bounds the wait for readiness; zero means five minutes.
	StartTimeout scenario.Duration `json:"start_timeout,omitempty"`

	// StopTimeout bounds the wait for the agent to end after SIGTERM; zero
	// means 30 seconds.
	StopTimeout scenario.Duration `json:"stop_timeout,omitempty"`

	// LogLevel is the agent's --log-level; empty means "info".
	LogLevel string `json:"log_level,omitempty"`

	// Help makes the driver save "tetragon --help" in OutDir first.
	Help bool `json:"help,omitempty"`
}

func (c Config) readyMarker() string {
	if c.ReadyMarker == "" {
		return DefaultReadyMarker
	}
	return c.ReadyMarker
}

func (c Config) logLevel() string {
	if c.LogLevel == "" {
		return "info"
	}
	return c.LogLevel
}

func (c Config) startTimeout() time.Duration {
	if c.StartTimeout == 0 {
		return 5 * time.Minute
	}
	return c.StartTimeout.Std()
}

func (c Config) stopTimeout() time.Duration {
	if c.StopTimeout == 0 {
		return 30 * time.Second
	}
	return c.StopTimeout.Std()
}

// AgentArgs returns the agent's command line, program name excluded.
//
// The agent runs standalone: no Kubernetes, no CRI, no metrics or gops
// listener, and a unix-socket gRPC server in the guest.
func AgentArgs(c Config) []string {
	args := []string{
		"--bpf-lib", BPFLib,
		"--export-filename", OutDir + "/" + ExportFile,
		"--tracing-policy", PolicyPath,
		"--server-address", "unix:///var/run/tetragon/tetragon.sock",
		"--metrics-server", "",
		"--gops-address", "",
		"--enable-k8s-api=false",
		"--enable-cri=false",
		"--log-level", c.logLevel(),
		"--log-format", "text",
	}
	return append(args, c.ExtraArgs...)
}

// ParseConfig reads a JSON [Config].
func ParseConfig(data []byte) (Config, error) {
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return c, fmt.Errorf("guest config: %w", err)
	}
	return c, nil
}
