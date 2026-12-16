package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// wlMount is a file of the workload directory placed in the workload's
// filesystem.
type wlMount struct {
	Src string `yaml:"src"`
	Dst string `yaml:"dst"`
}

// wlDocker says how to run the workload as a container.
type wlDocker struct {
	Image string `yaml:"image"`

	// Command overrides the image's command.
	Command []string `yaml:"command"`

	// Ports are the container ports published on 127.0.0.1.
	Ports []int `yaml:"ports"`

	// Tmpfs are directories mounted as tmpfs, for the logs that the image
	// links to stdout.
	Tmpfs []string `yaml:"tmpfs"`

	// Reload is the signal that reloads the service ("HUP").
	Reload string `yaml:"reload"`
}

// wlSystemd says how to run the workload as a unit of a distro's systemd,
// under the baseline as a drop-in.
type wlSystemd struct {
	// Rows are rows of the oracle's releases.tsv.
	Rows []string `yaml:"rows"`

	// Packages are installed per package family (apt or dnf) before the unit
	// starts.
	Packages map[string][]string `yaml:"packages"`

	Unit  string `yaml:"unit"`
	Ports []int  `yaml:"ports"`

	// Reset are files emptied before each start.
	Reset []string `yaml:"reset"`
}

// wlManifest is workloads/<builtin>/workload.yaml: a real workload of the
// baseline's users. Script is run on the host after the service is up, with
// the environment docs/policy.md lists: WORKLOAD_MODE,
// WORKLOAD_HTTP (the host:port of the first port), WORKLOAD_HTTPS (the second),
// WORKLOAD_EXEC (a command prefix that runs a program inside the workload) and
// WORKLOAD_RELOAD (a command that reloads the service). Exit status 0 passes.
type wlManifest struct {
	Builtin     string     `yaml:"builtin"`
	Description string     `yaml:"description"`
	Script      string     `yaml:"script"`
	Files       []wlMount  `yaml:"files"`
	Docker      *wlDocker  `yaml:"docker"`
	Systemd     *wlSystemd `yaml:"systemd"`
	dir         string
}

// loadWorkload reads and checks the manifest of the suite in dir.
func loadWorkload(dir string) (*wlManifest, error) {
	data, err := os.ReadFile(filepath.Join(dir, "workload.yaml"))
	if err != nil {
		return nil, fmt.Errorf("no workload suite: %w", err)
	}

	var m wlManifest

	if err := decodeStrict(data, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}

	m.dir = dir

	if m.Builtin == "" || m.Script == "" || (m.Docker == nil && m.Systemd == nil) {
		return nil, fmt.Errorf("%s: a manifest needs builtin, script and docker or systemd", dir)
	}

	if _, err := os.Stat(filepath.Join(dir, m.Script)); err != nil {
		return nil, err
	}

	for _, f := range m.Files {
		if _, err := os.Stat(filepath.Join(dir, f.Src)); err != nil {
			return nil, err
		}
	}

	if m.Docker != nil && !pinnedRef.MatchString(m.Docker.Image) {
		return nil, fmt.Errorf("%s: image %q is not pinned by digest", dir, m.Docker.Image)
	}

	return &m, nil
}

func decodeStrict(data []byte, v any) error {
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)

	return dec.Decode(v)
}

// parseExit reads the number of an exit expectation.
func parseExit(s string) (int, error) { return strconv.Atoi(s) }
