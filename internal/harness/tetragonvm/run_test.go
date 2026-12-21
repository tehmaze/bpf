package tetragonvm

import (
	"os"
	"path"
	"path/filepath"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/tetragonvm/guest"
	"github.com/tehmaze/bpf/internal/tetragon/scenario"
)

// TestStage checks what a run puts into the initramfs: the helper under every
// path a scenario may name, the agent, the policy and the scenario.
func TestStage(t *testing.T) {
	src := t.TempDir()
	write := func(name, data string) string {
		p := filepath.Join(src, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("bpf/bpf_exit.o", "obj")
	in := &Install{Binary: write("tetragon", "agent"), BPFDir: filepath.Join(src, "bpf")}
	b := &Binaries{Helper: write("tvw", "helper")}
	sc := &scenario.Scenario{Name: "s", AgentArgs: []string{"--x"}, Steps: []scenario.Step{{Name: "a", Bin: scenario.HelperPaths[0], Args: []string{"noop"}}}}

	mounts, err := Config{Policy: []byte("policy"), Scenario: sc}.stage(filepath.Join(t.TempDir(), "root"), in, b)
	if err != nil {
		t.Fatal(err)
	}
	data := map[string]string{}
	for _, m := range mounts {
		_ = filepath.WalkDir(m.Host, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				rel, _ := filepath.Rel(m.Host, p)
				raw, _ := os.ReadFile(p)
				data[path.Join(m.Guest, filepath.ToSlash(rel))] = string(raw)
			}
			return nil
		})
	}
	want := map[string]string{
		guest.TetragonPath:                    "agent",
		guest.PolicyPath:                      "policy",
		path.Join(guest.BPFLib, "bpf_exit.o"): "obj",
	}
	for _, p := range scenario.HelperPaths {
		want[p] = "helper"
	}
	for p, content := range want {
		if data[p] != content {
			t.Errorf("guest %s = %q, want %q", p, data[p], content)
		}
	}
	for _, p := range []string{guest.ConfigPath, guest.ScenarioPath} {
		if data[p] == "" {
			t.Errorf("guest %s is missing", p)
		}
	}
	if cfg := data[guest.ConfigPath]; cfg != `{"extra_args":["--x"]}` {
		t.Errorf("guest config = %s, want the scenario's agent args", cfg)
	}
}
