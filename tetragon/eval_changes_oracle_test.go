package tetragon

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The corpus only holds the events the agent posted, so TestOracleCorpus
// cannot see an evaluator that posts too much. For the change filters each
// step fires one hook, so the test also checks that the hook that posted is
// the one the agent named, and rebuilds the kprobe events of the steps that
// posted nothing from their exec event and the state the helper reported:
// the evaluator must stay silent on them.
func TestOracleChangesFilters(t *testing.T) {
	// The syscall each helper subcommand ends in.
	funcs := map[string]string{
		"unlink": "__x64_sys_unlink", "symlink": "__x64_sys_symlinkat",
		"link": "__x64_sys_linkat", "dup": "__x64_sys_dup",
	}

	dirs, err := filepath.Glob("testdata/oracle*/v*/match*changes")
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no cases: %v", err)
	}

	for _, dir := range dirs {
		rel := Release(filepath.Base(filepath.Dir(dir)))

		t.Run(filepath.Base(filepath.Dir(filepath.Dir(dir)))+"/"+string(rel)+"/"+filepath.Base(dir), func(t *testing.T) {
			ps, err := ParseFile(filepath.Join(dir, "policy.yaml"), ParseOptions{Release: rel})
			if err != nil {
				t.Fatal(err)
			}

			ev, err := NewEvaluator(ps[0])
			if err != nil {
				t.Fatal(err)
			}

			raw, err := os.ReadFile(filepath.Join(dir, "export.json"))
			if err != nil {
				t.Fatal(err)
			}

			var out struct {
				Steps []struct {
					Name   string   `json:"name"`
					Argv   []string `json:"argv"`
					PID    int      `json:"pid"`
					Result *struct {
						State json.RawMessage `json:"state"`
					} `json:"result"`
				} `json:"steps"`
			}

			b, err := os.ReadFile(filepath.Join(dir, "outcomes.json"))
			if err != nil {
				t.Fatal(err)
			}

			if err := json.Unmarshal(b, &out); err != nil {
				t.Fatal(err)
			}

			// Which steps posted, and the exec line of each step.
			posted := map[int]bool{}
			execs := map[int]json.RawMessage{}

			for _, line := range strings.Split(string(raw), "\n") {
				var top map[string]json.RawMessage
				if json.Unmarshal([]byte(line), &top) != nil {
					continue
				}

				var body struct {
					Process struct {
						PID int `json:"pid"`
					} `json:"process"`
				}

				if k, ok := top["process_kprobe"]; ok && json.Unmarshal(k, &body) == nil {
					posted[body.Process.PID] = true
				}

				if k, ok := top["process_exec"]; ok && json.Unmarshal(k, &body) == nil {
					if _, seen := execs[body.Process.PID]; !seen {
						execs[body.Process.PID] = k
					}
				}
			}

			// Silent steps: a kprobe line from the exec's process.
			synth := strings.TrimRight(string(raw), "\n") + "\n"

			// The state at the hook of the recorded events, and of the
			// rebuilt ones below, comes as a sidecar.
			var sidecar bytes.Buffer

			if cur, err := os.ReadFile(filepath.Join(dir, "current.jsonl")); err == nil {
				sidecar.Write(bytes.TrimRight(cur, "\n"))
				sidecar.WriteByte('\n')
			}

			silentN := 0

			for _, s := range out.Steps {
				fn := ""

				for _, a := range s.Argv {
					if f, ok := funcs[a]; ok {
						fn = f

						break
					}
				}

				if posted[s.PID] || fn == "" || execs[s.PID] == nil {
					continue
				}

				var ex struct {
					Process struct {
						ExecID string `json:"exec_id"`
					} `json:"process"`
				}

				var exRaw struct {
					Process json.RawMessage `json:"process"`
				}

				_ = json.Unmarshal(execs[s.PID], &exRaw)

				_ = json.Unmarshal(execs[s.PID], &ex)

				var proc bytes.Buffer

				_ = json.Compact(&proc, exRaw.Process)

				silentN++
				when := fmt.Sprintf("2001-01-01T00:00:%02dZ", silentN)

				line := `{"process_kprobe":{"process":` + proc.String() + `,"function_name":"` + fn +
					`","policy_name":"` + ps[0].Name + `","action":"KPROBE_ACTION_POST","message":"silent:` + s.Name + `"},"time":"` + when + `"}`

				if s.Result != nil && s.Result.State != nil {
					cur := map[string]json.RawMessage{}
					if err := json.Unmarshal(s.Result.State, &cur); err != nil {
						t.Fatal(err)
					}

					cur["exec_id"], _ = json.Marshal(ex.Process.ExecID)
					cur["time"], _ = json.Marshal(when)

					b, err := json.Marshal(cur)
					if err != nil {
						t.Fatal(err)
					}

					sidecar.Write(b)
					sidecar.WriteByte('\n')
				}

				synth += line + "\n"
			}

			set, err := ReadExport(strings.NewReader(synth), "synth")
			if err != nil {
				t.Fatal(err)
			}

			if err := set.ApplyCurrent(&sidecar, "synth-current"); err != nil {
				t.Fatal(err)
			}

			var nPosted, nSilent int

			for _, e := range set.Events {
				vs, err := ev.EvaluateAll(e)
				if err != nil {
					t.Fatal(err)
				}

				silent := strings.HasPrefix(e.Observed.Message, "silent:")

				for _, v := range vs {
					switch {
					case silent && v.Posted:
						t.Errorf("%s: pid %d: the agent stayed silent, the evaluator posts from %q\n%s",
							e.Observed.Message, e.Process.PID, v.Hook.Message, explainString(v))
					case !silent && v.Posted && v.Hook.Message != e.Observed.Message:
						t.Errorf("pid %d: the agent posted from %q, the evaluator also from %q",
							e.Process.PID, e.Observed.Message, v.Hook.Message)
					}
				}

				if silent {
					nSilent++

					continue
				}

				nPosted++

				found := false

				for _, v := range vs {
					found = found || (v.Posted && v.Hook.Message == e.Observed.Message)
				}

				if !found {
					t.Errorf("pid %d: the agent posted from %q, the evaluator does not", e.Process.PID, e.Observed.Message)
				}
			}

			if nPosted == 0 || nSilent == 0 {
				t.Errorf("the case must have posted and silent events, has %d and %d", nPosted, nSilent)
			}
		})
	}
}
