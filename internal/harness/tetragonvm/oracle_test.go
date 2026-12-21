package tetragonvm

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/tehmaze/bpf/internal/tetragon/scenario"
)

// oracleDirs are the corpora: the amd64 reference set, the arm64 one and the
// one of an EL9 kernel.
var oracleDirs = []string{
	"../../../tetragon/testdata/oracle",
	"../../../tetragon/testdata/oracle-arm64",
	"../../../tetragon/testdata/oracle-el9",
}

// oracleCases lists the case directories <release>/<case> of one corpus.
func oracleCases(t *testing.T, oracleDir string) []string {
	t.Helper()
	dirs, err := filepath.Glob(filepath.Join(oracleDir, "v*", "*", "scenario.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []string
	for _, d := range dirs {
		cases = append(cases, filepath.Dir(d))
	}
	return cases
}

func TestOracleCorpus(t *testing.T) {
	for _, oracleDir := range oracleDirs {
		cases := oracleCases(t, oracleDir)
		if len(cases) == 0 {
			t.Logf("no cases in %s", oracleDir)
			continue
		}
		readme, err := os.ReadFile(filepath.Join(oracleDir, "README.md"))
		if err != nil {
			t.Fatal(err)
		}
		for _, dir := range cases {
			name := filepath.Base(oracleDir) + "/" + filepath.Base(filepath.Dir(dir)) + "/" + filepath.Base(dir)
			t.Run(name, func(t *testing.T) {
				checkOracleCase(t, dir)
				if !strings.Contains(string(readme), "`"+filepath.Base(dir)+"`") {
					t.Errorf("README.md does not list %s", filepath.Base(dir))
				}
			})
		}
	}
}

func checkOracleCase(t *testing.T, dir string) {
	t.Helper()
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pol := read("policy.yaml")
	var policy struct {
		Metadata struct {
			Name string `yaml:"name"`
		} `yaml:"metadata"`
		Spec struct {
			Options []struct {
				Name  string `yaml:"name"`
				Value string `yaml:"value"`
			} `yaml:"options"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(pol, &policy); err != nil {
		t.Fatalf("policy.yaml: %v", err)
	}
	monitor := false
	for _, o := range policy.Spec.Options {
		if o.Name == "policy-mode" && o.Value == "monitor" {
			monitor = true
		}
	}
	sc, err := scenario.Parse(read("scenario.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := scenario.ReadOutcomes(read("outcomes.json"))
	if err != nil {
		t.Fatal(err)
	}
	evs, err := ReadExport(bytes.NewReader(read("export.json")))
	if err != nil {
		t.Fatal(err)
	}

	// A policy the agent refused has the agent's error message and no steps.
	if refusal, err := os.ReadFile(filepath.Join(dir, "refusal.txt")); err == nil {
		if out.Error == "" || !strings.Contains(string(refusal), "level=error") || len(out.Steps) != 0 || len(evs) != 0 {
			t.Errorf("refused case: outcomes error %q, %d steps, %d events, refusal %q", out.Error, len(out.Steps), len(evs), refusal)
		}
		return
	}
	if out.Error != "" || out.Tetragon.Ready.IsZero() || out.Tetragon.KilledByDriver {
		t.Errorf("the recorded run did not complete: error %q, agent %+v", out.Error, out.Tetragon)
	}
	if out.Scenario != sc.Name {
		t.Errorf("outcomes are for scenario %q, scenario.yaml is %q", out.Scenario, sc.Name)
	}
	if len(out.Steps) != len(sc.Steps) {
		t.Fatalf("%d outcomes for %d steps", len(out.Steps), len(sc.Steps))
	}
	byPID := map[uint32]scenario.StepOutcome{}
	early := map[string]bool{}
	for i, st := range sc.Steps {
		o := out.Steps[i]
		if o.Name != st.Name || o.PID == 0 || o.StartError != "" || o.TimedOut {
			t.Errorf("step %q: outcome %+v", st.Name, o)
		}
		byPID[uint32(o.PID)] = o
		early[st.Name] = st.Early
	}

	// The export has been reduced to the step processes and their children.
	exits := map[uint32]string{}
	execd := map[uint32]bool{}
	for i, e := range evs {
		p, err := e.ProcessOf()
		if err != nil {
			t.Fatalf("event %d (%s): %v", i, e.Type, err)
		}
		if e.Type == "process_exec" && p.PID != 0 {
			execd[p.PID] = true
		}
		if e.Type == "process_exit" {
			var b struct {
				Signal string `json:"signal"`
			}
			if err := json.Unmarshal(e.Body, &b); err != nil {
				t.Fatal(err)
			}
			exits[p.PID] = b.Signal
		}
	}
	for pid, o := range byPID {
		// The exec of an early step was before the agent.
		if !execd[pid] && !early[o.Name] {
			t.Errorf("step %q (pid %d) has no process_exec event", o.Name, pid)
		}
	}

	// A step that a signal ended has a process_exit event with that signal.
	for pid, o := range byPID {
		sig, killed := o.Killed()
		if !killed {
			continue
		}
		if got, ok := exits[pid]; !ok || got != sig {
			t.Errorf("step %q was ended by %s, process_exit says %q (present %v)", o.Name, sig, got, ok)
		}
	}

	// An overridden call fails in the helper.
	for i, e := range evs {
		if e.Type != "process_kprobe" {
			continue
		}
		k, err := e.Kprobe()
		if err != nil {
			t.Fatalf("event %d: %v", i, err)
		}
		if k.PolicyName != policy.Metadata.Name {
			t.Errorf("event %d: policy_name %q, policy.yaml is %q", i, k.PolicyName, policy.Metadata.Name)
		}
		o, ok := byPID[k.Process.PID]
		if !ok {
			continue
		}
		if k.Action != "KPROBE_ACTION_OVERRIDE" || monitor {
			continue
		}
		if o.Result == nil || o.Result.Errno == 0 {
			t.Errorf("step %q: override event but the helper reports %+v", o.Name, o.Result)
		}
	}
	if monitor {
		for _, o := range byPID {
			if o.Signal != "" {
				t.Errorf("monitor mode: step %q was ended by %s", o.Name, o.Signal)
			}
			if o.Result != nil && o.Result.Errno != 0 && o.Result.Op == "open" {
				t.Errorf("monitor mode: step %q failed: %+v", o.Name, o.Result)
			}
		}
	}
}
