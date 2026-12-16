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

// wlBuild is a Go program of this module, built for the Linux architecture of
// the container and copied into it before the script runs.
type wlBuild struct {
	// Pkg is the package directory, relative to the policy package.
	Pkg string `yaml:"pkg"`

	// Dst is the path of the binary inside the container.
	Dst string `yaml:"dst"`
}

// wlDocker says how to run the workload as a container.
type wlDocker struct {
	// Image is an image pinned by digest. Dockerfile is the alternative: the
	// path of a Dockerfile, relative to the suite directory, whose FROM lines
	// are pinned by digest as Image is. Its directory is the build context.
	// One of the two is set.
	Image      string `yaml:"image"`
	Dockerfile string `yaml:"dockerfile"`

	// Caps are capabilities added to the container ("BPF").
	Caps []string `yaml:"caps"`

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

	// Unit is the unit of the service. Units overrides it per package family
	// (apt or dnf) for services that the distros name differently.
	Unit  string            `yaml:"unit"`
	Units map[string]string `yaml:"units"`
	Ports []int             `yaml:"ports"`

	// Reset are files emptied before each start.
	Reset []string `yaml:"reset"`
}

// wlManifest is workloads/<builtin>/workload.yaml: a real workload of the
// baseline's users. Script is run on the host after the service is up, with
// the environment docs/policy.md lists: WORKLOAD_MODE,
// WORKLOAD_HTTP (the host:port of the first port), WORKLOAD_HTTPS (the second),
// WORKLOAD_EXEC (a command prefix that runs a program inside the workload) and
// WORKLOAD_RELOAD (a command that reloads the service). SSH names the
// container port of an SSH server: the script then gets WORKLOAD_SSH, its
// published host:port. WORKLOAD_BUILTIN is the baseline's name and
// WORKLOAD_FILTERED is 0 in the control and 1 in the filtered run. Build lists
// Go programs of this module that are built and copied into the workload. The
// script is run with sh and may be shared by suites: it is a path relative to
// the suite directory. Exit status 0 passes.
type wlManifest struct {
	Builtin     string     `yaml:"builtin"`
	Description string     `yaml:"description"`
	Script      string     `yaml:"script"`
	Files       []wlMount  `yaml:"files"`
	Build       []wlBuild  `yaml:"build"`
	SSH         int        `yaml:"ssh"`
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

	if m.Docker != nil {
		if (m.Docker.Image == "") == (m.Docker.Dockerfile == "") {
			return nil, fmt.Errorf("%s: docker needs exactly one of image and dockerfile", dir)
		}

		if m.Docker.Image != "" && !pinnedRef.MatchString(m.Docker.Image) {
			return nil, fmt.Errorf("%s: image %q is not pinned by digest", dir, m.Docker.Image)
		}

		if m.Docker.Dockerfile != "" {
			if err := checkDockerfilePinned(filepath.Join(dir, m.Docker.Dockerfile)); err != nil {
				return nil, fmt.Errorf("%s: %w", dir, err)
			}
		}
	}

	if m.Systemd != nil && m.Systemd.Unit == "" && len(m.Systemd.Units) == 0 {
		return nil, fmt.Errorf("%s: systemd needs unit or units", dir)
	}

	for _, b := range m.Build {
		if _, err := os.Stat(b.Pkg); err != nil {
			return nil, err
		}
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

// checkDockerfilePinned requires every FROM line of a Dockerfile to name an
// image pinned by digest, as a manifest's image is.
func checkDockerfilePinned(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	from := 0

	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || !strings.EqualFold(f[0], "FROM") {
			continue
		}

		from++

		ref := f[1]
		if strings.HasPrefix(ref, "--") && len(f) > 2 {
			ref = f[2]
		}

		if !pinnedRef.MatchString(ref) {
			return fmt.Errorf("%s: base image %q is not pinned by digest", path, ref)
		}
	}

	if from == 0 {
		return fmt.Errorf("%s: no FROM line", path)
	}

	return nil
}
