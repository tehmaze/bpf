package tetragonvm

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tehmaze/bpf/internal/tetragon/scenario"
)

const smokeDir = "../../tetragon/testdata/smoke"

func loadSmoke(t *testing.T) (pol []byte, sc *scenario.Scenario) {
	t.Helper()
	pol, err := os.ReadFile(filepath.Join(smokeDir, "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(smokeDir, "scenario.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	sc, err = scenario.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return pol, sc
}

// checkSmoke asserts what the smoke policy must do, on a recorded run or a
// fresh one: which steps are killed or get EPERM, and what the export says
// about each.
func checkSmoke(t *testing.T, sc *scenario.Scenario, out *scenario.Outcomes, evs []Event) {
	t.Helper()
	if len(out.Steps) != len(sc.Steps) {
		t.Fatalf("%d outcomes for %d steps", len(out.Steps), len(sc.Steps))
	}
	for i, st := range sc.Steps {
		if out.Steps[i].Name != st.Name {
			t.Errorf("outcome %d is %q, scenario has %q", i, out.Steps[i].Name, st.Name)
		}
	}
	step := func(name string) scenario.StepOutcome {
		t.Helper()
		s, ok := out.Step(name)
		if !ok {
			t.Fatalf("no outcome for step %q", name)
		}
		return s
	}

	// kprobes by pid
	kprobes := map[int][]Kprobe{}
	exitSignal := map[uint32]string{}
	for _, e := range evs {
		switch e.Type {
		case "process_kprobe":
			k, err := e.Kprobe()
			if err != nil {
				t.Fatal(err)
			}
			kprobes[int(k.Process.PID)] = append(kprobes[int(k.Process.PID)], k)
		case "process_exit":
			var b struct {
				Process Process `json:"process"`
				Signal  string  `json:"signal"`
			}
			if err := json.Unmarshal(e.Body, &b); err != nil {
				t.Fatal(err)
			}
			exitSignal[b.Process.PID] = b.Signal
		}
	}

	killed := step("open-protected-matching-binary")
	if sig, ok := killed.Killed(); !ok || sig != "SIGKILL" {
		t.Errorf("matching binary on the protected path: %+v, want SIGKILL", killed)
	}
	if ks := kprobes[killed.PID]; len(ks) != 1 || ks[0].Action != "KPROBE_ACTION_SIGKILL" ||
		ks[0].PolicyName != "tvm-smoke" || ks[0].FunctionName != "security_file_open" || ks[0].Process.Binary != "/usr/bin/tvw" {
		t.Errorf("kprobe events of the killed process: %+v", ks)
	}
	if exitSignal[uint32(killed.PID)] != "SIGKILL" {
		t.Errorf("process_exit of the killed process carries signal %q", exitSignal[uint32(killed.PID)])
	}

	denied := step("open-denied-matching-binary")
	if denied.Signal != "" || denied.Result == nil || denied.Result.Ret != -1 || denied.Result.ErrName != "EPERM" {
		t.Errorf("matching binary on the denied path: %+v, want EPERM", denied)
	}
	if ks := kprobes[denied.PID]; len(ks) != 1 || ks[0].Action != "KPROBE_ACTION_OVERRIDE" || ks[0].PolicyName != "tvm-smoke" {
		t.Errorf("kprobe events of the overridden process: %+v", ks)
	}

	for _, name := range []string{"open-protected-other-binary", "open-denied-other-binary", "open-unlisted-matching-binary"} {
		s := step(name)
		if s.Signal != "" || s.Result == nil || s.Result.Ret < 0 || s.Result.Errno != 0 {
			t.Errorf("%s: %+v, want a successful open", name, s)
		}
		if ks := kprobes[s.PID]; len(ks) != 0 {
			t.Errorf("%s: unexpected kprobe events %+v", name, ks)
		}
	}
}

func TestSmokeRecorded(t *testing.T) {
	for _, dir := range []string{"recorded", "recorded-arm64"} {
		t.Run(dir, func(t *testing.T) { checkRecordedSmoke(t, dir) })
	}
}

func checkRecordedSmoke(t *testing.T, dir string) {
	t.Helper()
	_, sc := loadSmoke(t)
	rec := filepath.Join(smokeDir, dir)
	rawExport, err := os.ReadFile(filepath.Join(rec, "export.json"))
	if err != nil {
		t.Fatal(err)
	}
	evs, err := ReadExport(bytes.NewReader(rawExport))
	if err != nil {
		t.Fatal(err)
	}
	rawOut, err := os.ReadFile(filepath.Join(rec, "outcomes.json"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := scenario.ReadOutcomes(rawOut)
	if err != nil {
		t.Fatal(err)
	}
	checkSmoke(t, sc, out, evs)

	if out.Error != "" || out.Tetragon.ExitCode != 0 || out.Tetragon.Ready.IsZero() {
		t.Errorf("agent outcome: %+v (error %q)", out.Tetragon, out.Error)
	}
	log, err := os.ReadFile(filepath.Join(rec, "agent.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Added TracingPolicy with success", "Listening for events"} {
		if !strings.Contains(string(log), want) {
			t.Errorf("agent log lacks %q", want)
		}
	}
	// The guest's pid 1 and the driver are exec events from procfs and the
	// kernel; the scenario's helpers follow them.
	var execs []string
	for _, e := range evs {
		if e.Type == "process_exec" {
			p, err := e.ProcessOf()
			if err != nil {
				t.Fatal(err)
			}
			execs = append(execs, p.Binary)
		}
	}
	if !strings.Contains(strings.Join(execs, " "), "/usr/local/bin/tetragon /usr/bin/tvw") {
		t.Errorf("exec events: %v", execs)
	}
}

// TestRecordSmoke runs the smoke policy in a VM, against the real agent. It
// fetches the pinned kernel and Tetragon release on first use, so it runs only
// when TETRAGONVM=1. TETRAGONVM_ARCH selects the guest architecture (amd64,
// the default, or arm64), TETRAGONVM_ACCEL selects kvm, hvf or tcg, TETRAGONVM_KERNEL_CACHE
// and TETRAGONVM_RELEASE_CACHE name existing caches.
func TestRecordSmoke(t *testing.T) {
	if os.Getenv("TETRAGONVM") != "1" {
		t.Skip("set TETRAGONVM=1 to run the VM test (network on first use)")
	}
	pol, sc := loadSmoke(t)
	res, err := Run(context.Background(), Config{
		Arch:         os.Getenv("TETRAGONVM_ARCH"),
		Kernel:       "6.12",
		KernelCache:  os.Getenv("TETRAGONVM_KERNEL_CACHE"),
		ReleaseCache: os.Getenv("TETRAGONVM_RELEASE_CACHE"),
		ModuleDir:    "..",
		Policy:       pol,
		Scenario:     sc,
		Accel:        os.Getenv("TETRAGONVM_ACCEL"),
		Timeout:      15 * time.Minute,
	})
	if err != nil {
		if res != nil {
			t.Logf("agent log:\n%s\nconsole:\n%s", res.AgentLog, res.Console)
		}
		t.Fatal(err)
	}
	checkSmoke(t, sc, res.Outcomes, res.Export)
	t.Logf("%s kernel %s accel %s boot %.1fs agent start %.1fs total %.1fs", res.Meta.Arch, res.Meta.KernelRelease, res.Meta.Accel,
		res.Meta.BootSeconds, res.Meta.AgentStartSeconds, res.Meta.TotalSeconds)
}
