package guest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/internal/tetragon/scenario"
)

// maxCapture bounds the stdout and stderr kept per step.
const maxCapture = 16 << 10

// Driver runs one scenario against one agent. The zero value is not usable;
// fill in the fields.
type Driver struct {
	// Config is the agent configuration.
	Config Config

	// Scenario is what to run.
	Scenario *scenario.Scenario

	// Log receives the driver's own progress lines.
	Log io.Writer

	// Dir is the output directory; empty means [OutDir].
	Dir string

	// Agent is the agent binary; empty means [TetragonPath].
	Agent string

	// Policy is the policy file; empty means [PolicyPath].
	Policy string

	// LSM is the kernel's list of security modules; empty means [LSMPath].
	LSM string

	// Now returns the time; nil means time.Now.
	Now func() time.Time
}

func (d *Driver) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *Driver) logf(format string, a ...any) {
	if d.Log != nil {
		_, _ = fmt.Fprintf(d.Log, "tvm-guest: "+format+"\n", a...)
	}
}

func (d *Driver) dir() string {
	if d.Dir == "" {
		return OutDir
	}
	return d.Dir
}

// Run executes the scenario and writes the outcomes file. The returned
// outcomes are also what was written. An error means the run could not be
// completed; it is also recorded in the outcomes.
func (d *Driver) Run(ctx context.Context) (*scenario.Outcomes, error) {
	out := &scenario.Outcomes{Scenario: d.Scenario.Name}
	err := d.run(ctx, out)
	if err != nil {
		out.Error = err.Error()
	}
	if werr := writeJSON(filepath.Join(d.dir(), OutcomesFile), out); werr != nil && err == nil {
		err = werr
	}
	return out, err
}

func (d *Driver) run(ctx context.Context, out *scenario.Outcomes) error {
	if err := os.MkdirAll(d.dir(), 0o755); err != nil {
		return err
	}
	if d.Config.Help {
		d.saveHelp()
	}
	d.saveLSM()
	agent, err := d.startAgent(&out.Tetragon)
	if err != nil {
		return err
	}
	stopped := false
	defer func() {
		if !stopped {
			d.stopAgent(agent, &out.Tetragon)
		}
	}()

	if err := d.waitReady(ctx, agent, &out.Tetragon); err != nil {
		return err
	}
	d.logf("agent ready after %.1fs", out.Tetragon.StartSeconds)
	sleep(ctx, d.Scenario.Settle.Std())

	for _, st := range d.Scenario.Steps {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		so := d.runStep(ctx, st)
		d.logf("step %s: pid %d exit %d signal %q result %s", st.Name, so.PID, so.ExitCode, so.Signal, resultText(so.Result))
		out.Steps = append(out.Steps, so)
		sleep(ctx, st.After.Std())
	}
	sleep(ctx, d.Scenario.Drain.Std())

	stopped = true
	d.stopAgent(agent, &out.Tetragon)
	return nil
}

func resultText(r *scenario.HelperResult) string {
	if r == nil {
		return "none"
	}
	return fmt.Sprintf("ret=%d errno=%d", r.Ret, r.Errno)
}

func sleep(ctx context.Context, dur time.Duration) {
	t := time.NewTimer(dur)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

func (d *Driver) saveHelp() {
	agent := d.Agent
	if agent == "" {
		agent = TetragonPath
	}
	b, err := exec.Command(agent, "--help").CombinedOutput()
	if err != nil {
		b = append(b, fmt.Sprintf("\n(%v)\n", err)...)
	}
	_ = os.WriteFile(filepath.Join(d.dir(), HelpFile), b, 0o644)
}

// saveLSM copies the kernel's list of active security modules. There is no file
// when the kernel has no list.
func (d *Driver) saveLSM() {
	path := d.LSM
	if path == "" {
		path = LSMPath
	}
	b, err := os.ReadFile(path)
	if err != nil {
		d.logf("no list of security modules: %v", err)
		return
	}
	_ = os.WriteFile(filepath.Join(d.dir(), LSMFile), b, 0o644)
}

// agentProc is a running agent.
type agentProc struct {
	cmd  *exec.Cmd
	done chan struct{}
	log  string
	mu   sync.Mutex
	err  error
}

func (d *Driver) startAgent(o *scenario.AgentOutcome) (*agentProc, error) {
	bin := d.Agent
	if bin == "" {
		bin = TetragonPath
	}
	policy := d.Policy
	if policy == "" {
		policy = PolicyPath
	}
	args := AgentArgs(d.Config)
	for i, a := range args {
		switch {
		case a == PolicyPath:
			args[i] = policy
		case strings.HasPrefix(a, OutDir+"/"):
			args[i] = d.dir() + strings.TrimPrefix(a, OutDir)
		}
	}
	logPath := filepath.Join(d.dir(), AgentLogFile)
	f, err := os.Create(logPath)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdout, cmd.Stderr = f, f
	cmd.Env = []string{"PATH=/usr/local/lib/tetragon:/usr/local/bin:/usr/bin:/bin", "HOME=/tmp", "TMPDIR=/tmp"}
	o.Argv = append([]string{bin}, args...)
	o.Started = d.now()
	if err := cmd.Start(); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("start agent: %w", err)
	}
	_ = f.Close() // the child holds its own descriptor
	o.PID = cmd.Process.Pid
	d.logf("started agent pid %d: %s", o.PID, strings.Join(o.Argv, " "))
	p := &agentProc{cmd: cmd, done: make(chan struct{}), log: logPath}
	go func() {
		err := cmd.Wait()
		p.mu.Lock()
		p.err = err
		p.mu.Unlock()
		close(p.done)
	}()
	return p, nil
}

func (d *Driver) waitReady(ctx context.Context, p *agentProc, o *scenario.AgentOutcome) error {
	marker := []byte(d.Config.readyMarker())
	deadline := time.NewTimer(d.Config.startTimeout())
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if b, err := os.ReadFile(p.log); err == nil && bytes.Contains(b, marker) {
			o.Ready = d.now()
			o.StartSeconds = o.Ready.Sub(o.Started).Seconds()
			return nil
		}
		select {
		case <-p.done:
			if err := p.waitErr(); err != nil {
				return fmt.Errorf("agent ended before it was ready: %w", err)
			}
			return errors.New("agent ended before it was ready")
		case <-deadline.C:
			return fmt.Errorf("agent not ready after %s (no %q in %s)", d.Config.startTimeout(), marker, AgentLogFile)
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func (p *agentProc) waitErr() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}

// stopAgent ends the agent with SIGTERM and falls back to SIGKILL.
func (d *Driver) stopAgent(p *agentProc, o *scenario.AgentOutcome) {
	select {
	case <-p.done:
	default:
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.done:
		case <-time.After(d.Config.stopTimeout()):
			o.KilledByDriver = true
			_ = p.cmd.Process.Kill()
			<-p.done
		}
	}
	o.Stopped = d.now()
	o.ExitCode, o.Signal = exitStatus(p.cmd.ProcessState)
	d.logf("agent stopped: exit %d signal %q", o.ExitCode, o.Signal)
}

// exitStatus returns the exit code, or -1 and the signal name.
func exitStatus(ps *os.ProcessState) (code int, signal string) {
	if ps == nil {
		return -1, ""
	}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return -1, unix.SignalName(ws.Signal())
	}
	return ps.ExitCode(), ""
}

func (d *Driver) runStep(ctx context.Context, st scenario.Step) scenario.StepOutcome {
	so := scenario.StepOutcome{Name: st.Name, Argv: append([]string{st.Bin}, st.Args...)}
	cmd := exec.Command(st.Bin, st.Args...)
	var stdout, stderr limitBuffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// A grandchild that outlives a killed step must not hold the step open
	// through the output pipes.
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/tmp", "TMPDIR=/tmp"}
	cmd.Dir = "/"
	if st.UID != nil || st.GID != nil {
		var uid, gid uint32
		if st.UID != nil {
			uid = *st.UID
		}
		if st.GID != nil {
			gid = *st.GID
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid}}
	}
	so.Start = d.now()
	if err := cmd.Start(); err != nil {
		so.End = d.now()
		so.ExitCode = -1
		so.StartError = err.Error()
		return so
	}
	so.PID = cmd.Process.Pid
	waitDone := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(waitDone)
	}()
	timeout := time.NewTimer(st.Timeout.Std())
	defer timeout.Stop()
	select {
	case <-waitDone:
	case <-timeout.C:
		so.TimedOut = true
		_ = cmd.Process.Kill()
		<-waitDone
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		<-waitDone
	}
	so.End = d.now()
	so.ExitCode, so.Signal = exitStatus(cmd.ProcessState)
	so.Stdout, so.Stderr = stdout.String(), stderr.String()
	so.Result = scenario.ParseHelperResult(so.Stdout)
	return so
}

// limitBuffer keeps the first maxCapture bytes written to it.
type limitBuffer struct{ b bytes.Buffer }

func (l *limitBuffer) Write(p []byte) (int, error) {
	if room := maxCapture - l.b.Len(); room > 0 {
		l.b.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func (l *limitBuffer) String() string { return l.b.String() }

func writeJSON(path string, v *scenario.Outcomes) error {
	b, err := marshalOutcomes(v)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
