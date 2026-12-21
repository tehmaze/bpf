package guest

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tehmaze/bpf/internal/tetragon/scenario"
)

// fakeAgent writes a script that behaves like the agent as far as the driver
// can tell: it logs a readiness line, writes an export file and stops on
// SIGTERM.
func fakeAgent(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func sh(name string, script string) scenario.Step {
	return scenario.Step{
		Name: name, Bin: "/bin/sh", Args: []string{"-c", script},
		After: scenario.Duration(time.Millisecond), Timeout: scenario.Duration(5 * time.Second),
	}
}

func TestDriverRun(t *testing.T) {
	dir := t.TempDir()
	// The agent gets the export path as the argument after --export-filename.
	agent := fakeAgent(t, `
while [ $# -gt 0 ]; do
  if [ "$1" = --export-filename ]; then exp=$2; fi
  shift
done
echo 'level=info msg="Listening for events..."'
echo '{"process_exec":{}}' > "$exp"
trap 'exit 0' TERM
while :; do sleep 0.05; done
`)
	d := &Driver{
		Config: Config{StartTimeout: scenario.Duration(10 * time.Second), StopTimeout: scenario.Duration(5 * time.Second)},
		Scenario: &scenario.Scenario{
			Name: "t",
			Steps: []scenario.Step{
				sh("exits", `echo '{"op":"open","ret":-1,"errno":1,"errname":"EPERM"}'; exit 3`),
				sh("killed", `kill -KILL $$`),
				sh("hangs", `sleep 30`),
			},
		},
		Dir: dir, Agent: agent, Policy: "/policy.yaml",
	}
	d.Scenario.Steps[2].Timeout = scenario.Duration(200 * time.Millisecond)

	out, err := d.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if out.Tetragon.PID == 0 || out.Tetragon.Ready.IsZero() || out.Tetragon.ExitCode != 0 || out.Tetragon.KilledByDriver {
		t.Errorf("agent outcome: %+v", out.Tetragon)
	}
	if !strings.Contains(strings.Join(out.Tetragon.Argv, " "), "--tracing-policy /policy.yaml") {
		t.Errorf("agent argv does not carry the policy: %v", out.Tetragon.Argv)
	}

	exits, killed, hangs := out.Steps[0], out.Steps[1], out.Steps[2]
	if exits.ExitCode != 3 || exits.Signal != "" || exits.PID == 0 ||
		exits.Result == nil || exits.Result.Errno != 1 || exits.Result.ErrName != "EPERM" {
		t.Errorf("exits: %+v", exits)
	}
	if sig, ok := killed.Killed(); !ok || sig != "SIGKILL" || killed.ExitCode != -1 || killed.Result != nil {
		t.Errorf("killed: %+v", killed)
	}
	if !hangs.TimedOut || hangs.Signal != "SIGKILL" {
		t.Errorf("hangs: %+v", hangs)
	}

	// The files the host collects are in place and the outcomes file reads
	// back the same.
	if b, _ := os.ReadFile(filepath.Join(dir, ExportFile)); !strings.Contains(string(b), "process_exec") {
		t.Errorf("export file = %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, AgentLogFile)); !strings.Contains(string(b), "Listening for events") {
		t.Errorf("agent log = %q", b)
	}
	raw, err := os.ReadFile(filepath.Join(dir, OutcomesFile))
	if err != nil {
		t.Fatal(err)
	}
	back, err := scenario.ReadOutcomes(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(back.Steps) != 3 || back.Steps[1].Signal != "SIGKILL" {
		t.Errorf("outcomes file: %+v", back.Steps)
	}
}

func TestDriverAgentFailures(t *testing.T) {
	for _, tc := range []struct {
		name, script, want string
		timeout            time.Duration
	}{
		{"exits early", "echo boom; exit 255", "ended before it was ready", 5 * time.Second},
		{"never ready", "trap 'exit 0' TERM; while :; do sleep 0.05; done", "not ready", 300 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			d := &Driver{
				Config:   Config{StartTimeout: scenario.Duration(tc.timeout), StopTimeout: scenario.Duration(2 * time.Second)},
				Scenario: &scenario.Scenario{Name: "t", Steps: []scenario.Step{sh("a", "true")}},
				Dir:      dir, Agent: fakeAgent(t, tc.script),
			}
			out, err := d.Run(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
			if out.Error == "" || len(out.Steps) != 0 {
				t.Errorf("outcomes should carry the error and no steps: %+v", out)
			}
			// The failure is also on disk, for the host to read.
			raw, rerr := os.ReadFile(filepath.Join(dir, OutcomesFile))
			if rerr != nil || !strings.Contains(string(raw), `"error"`) {
				t.Errorf("outcomes file: %q, %v", raw, rerr)
			}
		})
	}
}

func TestAgentArgs(t *testing.T) {
	args := strings.Join(AgentArgs(Config{ExtraArgs: []string{"--enable-process-cred"}, LogLevel: "debug"}), " ")
	for _, want := range []string{
		"--bpf-lib " + BPFLib, "--tracing-policy " + PolicyPath, "--export-filename " + OutDir + "/" + ExportFile,
		"--enable-k8s-api=false", "--enable-cri=false", "--log-level debug", "--enable-process-cred",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("args lack %q: %s", want, args)
		}
	}
}

func TestSaveLSM(t *testing.T) {
	dir := t.TempDir()
	d := &Driver{Dir: dir, LSM: filepath.Join(dir, "none")}
	d.saveLSM()
	if _, err := os.Stat(filepath.Join(dir, LSMFile)); err == nil {
		t.Error("a file for a kernel without a list")
	}
	src := filepath.Join(t.TempDir(), "lsm")
	if err := os.WriteFile(src, []byte("lockdown,bpf"), 0o644); err != nil {
		t.Fatal(err)
	}
	d.LSM = src
	d.saveLSM()
	if b, err := os.ReadFile(filepath.Join(dir, LSMFile)); err != nil || string(b) != "lockdown,bpf" {
		t.Errorf("got %q, %v", b, err)
	}
}
