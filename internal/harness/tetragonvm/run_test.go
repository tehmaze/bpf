package tetragonvm

import (
	"encoding/json"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/distro"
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

func TestDistroKernel(t *testing.T) {
	m, err := distro.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	e := m.Profile("centos-stream-9")[0]
	cache := t.TempDir()
	c := Config{Distro: "centos-stream-9", DistroCache: cache}

	if _, err := c.distroKernel("amd64", &Meta{}); err == nil || !strings.Contains(err.Error(), "bpf-distro fetch centos-stream-9") {
		t.Errorf("a kernel that is not in the cache: %v", err)
	}

	dir := distro.KernelDir(cache, e.SHA256)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dir, distro.KernelImageFile)
	if err := os.WriteFile(want, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	var meta Meta
	got, err := c.distroKernel("amd64", &meta)
	if err != nil || got != want {
		t.Errorf("image %q, %v; want %q", got, err, want)
	}
	if meta.KernelProfile != "centos-stream-9" || meta.KernelPackage != e.Package || meta.KernelPackageDigest != "sha256:"+e.SHA256 {
		t.Errorf("meta %+v", meta)
	}

	if _, err := c.distroKernel("arm64", &meta); err == nil {
		t.Error("an amd64 kernel for an arm64 guest")
	}
	c.KernelImage = "x"
	if _, err := c.distroKernel("amd64", &meta); err == nil {
		t.Error("a distro kernel and an image")
	}
	if _, err := (Config{Distro: "none", DistroCache: cache}).distroKernel("amd64", &meta); err == nil {
		t.Error("an unknown profile")
	}
}

func TestAgentFeatures(t *testing.T) {
	log := `level=info msg="Starting tetragon"
level=info msg="BPF detected features: override_return: false, kprobe_multi: true, uprobe_immediate_caller_address_amd64: true"
level=info msg="other: thing"
`
	want := map[string]string{"override_return": "false", "kprobe_multi": "true", "uprobe_immediate_caller_address_amd64": "true"}
	if got := agentFeatures(log); !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := agentFeatures("level=info msg=x"); got != nil {
		t.Errorf("features from a log without them: %v", got)
	}
}

func TestMetaRecording(t *testing.T) {
	m := Meta{Release: "v1.8.0", AgentArgv: []string{"tetragon"}, LSM: "bpf", Accel: "tcg", BootSeconds: 1, TotalSeconds: 2, AgentStartSeconds: 3}
	b, err := json.Marshal(m.Recording())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"seconds", "accel"} {
		if strings.Contains(string(b), s) {
			t.Errorf("%s differs from run to run: %s", s, b)
		}
	}
	if !strings.Contains(string(b), `"lsm":"bpf"`) || !strings.Contains(string(b), `"agent_argv":["tetragon"]`) {
		t.Errorf("the recording lacks its settings: %s", b)
	}
}
