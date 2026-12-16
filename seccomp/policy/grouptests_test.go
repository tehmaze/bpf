package policy

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// The data of the real-command tests (layer 3 of the builtin filter tests) is
// in testdata/grouptests.yaml and testdata/workloads. This file loads it and,
// as an ordinary test, enforces the coverage rule; the runners that start
// containers are in grouptests_docker_test.go behind the docker build tag.

const (
	groupTestsFile = "testdata/grouptests.yaml"
	workloadsDir   = "testdata/workloads"
)

// gtImage is an image of the group tests: a pinned reference, or a directory
// that holds a Dockerfile to build it from.
type gtImage struct {
	Ref   string `yaml:"ref"`
	Build string `yaml:"build"`
	Tag   string `yaml:"tag"`
}

// gtCase is one command of a group test.
type gtCase struct {
	Name  string   `yaml:"name"`
	Image string   `yaml:"image"`
	Cmd   []string `yaml:"cmd"`

	// Caps are the capabilities added to the container, for the filtered run
	// and for the control alike.
	Caps []string `yaml:"caps"`

	// Arch limits the case to Docker hosts of these architectures (amd64,
	// arm64).
	Arch []string `yaml:"arch"`

	// Exit is the expected exit status of a blocks entry: "nonzero" (the
	// default), "any", or a number.
	Exit string `yaml:"exit"`

	// Output is a substring of the combined output that the run must have.
	Output string `yaml:"output"`

	// Control is "ok" (the default: the run without the filter succeeds),
	// "fails" (it fails, with ControlOutput in its output) or "differs" (it
	// succeeds or fails, but without Output: for calls whose result depends
	// on the kernel's configuration, such as NUMA or userfaultfd).
	Control       string `yaml:"control"`
	ControlOutput string `yaml:"control_output"`

	// SecurityOpt are extra docker --security-opt values for both runs, such
	// as apparmor=unconfined where the host's AppArmor profile would deny the
	// call before seccomp sees it.
	SecurityOpt []string `yaml:"security_opt"`

	// Timeout is how long the command may take, 20s by default.
	Timeout string `yaml:"timeout"`
}

type gtGroup struct {
	// Common is false for the groups whose denial leaves no command that
	// works, so that the common allows are not run.
	Common *bool `yaml:"common"`

	Blocks []gtCase `yaml:"blocks"`
	Allows []gtCase `yaml:"allows"`
}

type gtFile struct {
	Version      int                `yaml:"version"`
	Images       map[string]gtImage `yaml:"images"`
	CommonAllows []gtCase           `yaml:"common_allows"`
	Groups       map[string]gtGroup `yaml:"groups"`
}

var pinnedRef = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

func strictYAML(t testing.TB, data []byte, v any) {
	t.Helper()

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	if err := dec.Decode(v); err != nil {
		t.Fatal(err)
	}
}

func loadGroupTests(t testing.TB) *gtFile {
	t.Helper()

	data, err := os.ReadFile(groupTestsFile)
	if err != nil {
		t.Fatal(err)
	}

	var f gtFile

	strictYAML(t, data, &f)

	return &f
}

// TestGroupTestsCoverage is the coverage rule: every built-in group has a
// blocks entry, every baseline has a workload suite, and the data names
// nothing that does not exist.
func TestGroupTestsCoverage(t *testing.T) {
	f := loadGroupTests(t)

	if f.Version != 1 {
		t.Errorf("version %d", f.Version)
	}

	for name, img := range f.Images {
		switch {
		case (img.Ref == "") == (img.Build == ""):
			t.Errorf("image %s: give exactly one of ref and build", name)
		case img.Ref != "" && !pinnedRef.MatchString(img.Ref):
			t.Errorf("image %s: %q is not pinned by digest", name, img.Ref)
		case img.Build != "":
			if _, err := os.Stat(filepath.Join("testdata", img.Build, "Dockerfile")); err != nil || img.Tag == "" {
				t.Errorf("image %s: needs a Dockerfile in testdata/%s and a tag (%v)", name, img.Build, err)
			}
		}
	}

	groups := map[string]bool{}
	for _, g := range BuiltinGroups() {
		groups[g.Name] = true
	}

	checkCase := func(where string, c gtCase, block bool) {
		if c.Name == "" || len(c.Cmd) == 0 {
			t.Errorf("%s: needs a name and a cmd", where)
		}

		if _, ok := f.Images[c.Image]; !ok {
			t.Errorf("%s: unknown image %q", where, c.Image)
		}

		for _, a := range c.Arch {
			if a != "amd64" && a != "arm64" {
				t.Errorf("%s: arch %q", where, a)
			}
		}

		if !block && (c.Control != "" || c.Exit != "") {
			t.Errorf("%s: an allows entry has neither control nor exit", where)
		}

		if block && c.Control == "fails" && c.ControlOutput == "" {
			t.Errorf("%s: control: fails needs control_output", where)
		}

		if block && c.Control != "" && c.Control != "ok" && c.Control != "fails" && c.Control != "differs" {
			t.Errorf("%s: control %q", where, c.Control)
		}

		if block && c.Exit != "" && !slices.Contains([]string{"nonzero", "any"}, c.Exit) {
			if _, err := parseExit(c.Exit); err != nil {
				t.Errorf("%s: exit %q", where, c.Exit)
			}
		}
	}

	for name, g := range f.Groups {
		if !groups[name] {
			t.Errorf("grouptests.yaml names the unknown group %q", name)
		}

		if len(g.Blocks) == 0 {
			t.Errorf("@%s has no blocks entry", name)
		}

		seen := map[string]bool{}

		for _, c := range g.Blocks {
			checkCase("@"+name+" blocks "+c.Name, c, true)

			if seen[c.Name] {
				t.Errorf("@%s: duplicate entry %q", name, c.Name)
			}

			seen[c.Name] = true
		}

		for _, c := range g.Allows {
			checkCase("@"+name+" allows "+c.Name, c, false)
		}
	}

	for name := range groups {
		if _, ok := f.Groups[name]; !ok {
			t.Errorf("@%s has no entry in grouptests.yaml", name)
		}
	}

	for _, c := range f.CommonAllows {
		checkCase("common allow "+c.Name, c, false)
	}

	// Every baseline has a workload suite: a manifest and its script.
	for _, b := range Builtins() {
		m, err := loadWorkload(filepath.Join(workloadsDir, b))
		if err != nil {
			t.Errorf("baseline %s: %v", b, err)

			continue
		}

		if m.Builtin != b {
			t.Errorf("workloads/%s: manifest names the builtin %q", b, m.Builtin)
		}
	}

	entries, err := os.ReadDir(workloadsDir)
	if err != nil {
		t.Fatal(err)
	}

	for _, e := range entries {
		if e.IsDir() && !slices.Contains(Builtins(), e.Name()) {
			t.Errorf("workloads/%s is not a built-in baseline", e.Name())
		}
	}
}

// TestGroupTestsFormat checks that the data is read strictly.
func TestGroupTestsFormat(t *testing.T) {
	var f gtFile

	dec := yaml.NewDecoder(strings.NewReader("version: 1\nsurprise: true\n"))
	dec.KnownFields(true)

	if err := dec.Decode(&f); err == nil {
		t.Error("an unknown field was accepted")
	}
}
