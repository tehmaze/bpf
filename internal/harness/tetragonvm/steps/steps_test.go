package steps

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tehmaze/bpf/internal/tetragon/scenario"
)

// TestMain lets the test binary be a parent: StartHost runs it with the
// subcommand serve.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "serve" {
		if err := Serve(os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// helper is a script that takes the subcommand gate as the helper does, and
// then runs its first argument in the shell.
func helper(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "helper")
	script := "#!/bin/sh\nif [ \"$1\" = gate ]; then cat > /dev/null; shift; fi\neval \"$1\"\n"
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func step(bin, name, script string) scenario.Step {
	return scenario.Step{Name: name, Bin: bin, Args: []string{script}, Timeout: scenario.Duration(10 * time.Second)}
}

func TestStartAndWait(t *testing.T) {
	bin := helper(t)
	for _, c := range []struct {
		name, script string
		timeout      time.Duration
		want         func(scenario.StepOutcome) bool
	}{
		{"exit status", "echo out; echo err >&2; exit 3", 0, func(o scenario.StepOutcome) bool {
			return o.ExitCode == 3 && o.Stdout == "out\n" && o.Stderr == "err\n" && o.PID > 0
		}},
		{"signal", "kill -TERM $$", 0, func(o scenario.StepOutcome) bool { return o.ExitCode == -1 && o.Signal == "SIGTERM" }},
		{"timeout", "exec sleep 30", 100 * time.Millisecond, func(o scenario.StepOutcome) bool { return o.TimedOut && o.Signal == "SIGKILL" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := step(bin, c.name, c.script)
			if c.timeout != 0 {
				st.Timeout = scenario.Duration(c.timeout)
			}
			if o := Start(st, time.Now).Wait(context.Background()); !c.want(o) {
				t.Errorf("outcome %+v", o)
			}
		})
	}
	if o := Start(step("/no/such/helper", "missing", ""), time.Now).Wait(context.Background()); o.StartError == "" || o.ExitCode != -1 {
		t.Errorf("a missing binary: %+v", o)
	}
}

func TestHost(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	h, err := StartHost(scenario.Parent{Name: "p", Bin: self})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Stop()

	// The early step runs, but does nothing before its turn.
	bin, file := helper(t), filepath.Join(t.TempDir(), "done")
	early := step(bin, "early", "echo $PPID; touch "+file)
	early.Early = true
	started, err := h.Start(early)
	if err != nil {
		t.Fatal(err)
	}
	if started.PID == 0 || started.Argv[1] != "gate" {
		t.Fatalf("started %+v", started)
	}

	// Another step runs meanwhile, also as a child of the parent.
	o, err := h.Run(step(bin, "other", "echo $PPID"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(o.Stdout); got != strconv.Itoa(h.PID()) {
		t.Errorf("parent of the step is %s, want %d", got, h.PID())
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("the early step did not wait for its turn")
	}

	o, err = h.Run(early)
	if err != nil {
		t.Fatal(err)
	}
	if o.PID != started.PID || o.ExitCode != 0 || strings.TrimSpace(o.Stdout) != strconv.Itoa(h.PID()) {
		t.Errorf("early step: started as %d, ended as %+v", started.PID, o)
	}
	if _, err := os.Stat(file); err != nil {
		t.Error("the early step did not run")
	}
}
