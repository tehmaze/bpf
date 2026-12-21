package steps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/tehmaze/bpf/internal/tetragon/scenario"
)

// request asks a parent to start a step, or with Wait to let it go on and wait
// for its end. The answer is the outcome so far.
type request struct {
	Step scenario.Step `json:"step"`
	Wait bool          `json:"wait,omitempty"`
}

// Serve starts steps as children of the calling process, as in asks, and
// answers on out. It returns at the end of in.
func Serve(in io.Reader, out io.Writer) error {
	dec, enc := json.NewDecoder(in), json.NewEncoder(out)
	procs := map[string]*Proc{}
	for {
		var r request
		if err := dec.Decode(&r); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		p := procs[r.Step.Name]
		if p == nil {
			p = Start(r.Step, time.Now)
			procs[r.Step.Name] = p
		}
		o := p.Outcome()
		if r.Wait {
			o = p.Wait(context.Background())
		}
		if err := enc.Encode(o); err != nil {
			return err
		}
	}
}

// Host is a running parent.
type Host struct {
	name string
	cmd  *exec.Cmd
	in   io.WriteCloser
	enc  *json.Encoder
	dec  *json.Decoder
}

// StartHost starts the parent, a process of its binary with the subcommand
// serve.
func StartHost(p scenario.Parent) (*Host, error) {
	cmd := exec.Command(p.Bin, "serve")
	cmd.Env, cmd.Dir, cmd.Stderr = environ, "/", os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start parent %s: %w", p.Name, err)
	}
	return &Host{name: p.Name, cmd: cmd, in: in, enc: json.NewEncoder(in), dec: json.NewDecoder(out)}, nil
}

// PID is the process ID of the parent.
func (h *Host) PID() int { return h.cmd.Process.Pid }

// Start starts st as a child of the parent.
func (h *Host) Start(st scenario.Step) (scenario.StepOutcome, error) {
	return h.ask(request{Step: st})
}

// Run lets st go on, after starting it if it was not, and waits for its end.
func (h *Host) Run(st scenario.Step) (scenario.StepOutcome, error) {
	return h.ask(request{Step: st, Wait: true})
}

func (h *Host) ask(r request) (scenario.StepOutcome, error) {
	var o scenario.StepOutcome
	err := h.enc.Encode(r)
	if err == nil {
		err = h.dec.Decode(&o)
	}
	if err != nil {
		return o, fmt.Errorf("parent %s: %w", h.name, err)
	}
	return o, nil
}

// Stop ends the parent.
func (h *Host) Stop() {
	_ = h.in.Close()
	done := make(chan struct{})
	go func() {
		_ = h.cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = h.cmd.Process.Kill()
		<-done
	}
}
