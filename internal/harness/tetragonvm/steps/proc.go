package steps

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf/internal/tetragon/scenario"
)

// maxCapture bounds the stdout and stderr kept per step.
const maxCapture = 16 << 10

// environ is the environment of every helper process.
var environ = []string{"PATH=/usr/bin:/bin", "HOME=/tmp", "TMPDIR=/tmp"}

// Proc is the process of a step.
type Proc struct {
	step           scenario.Step
	out            scenario.StepOutcome
	cmd            *exec.Cmd
	gate           io.Closer
	stdout, stderr limitBuffer
	now            func() time.Time
}

// Start starts the process of st. A process that cannot be started has a
// StartError in its outcome. now gives the times of the outcome.
func Start(st scenario.Step, now func() time.Time) *Proc {
	args := st.Args
	if st.Early {
		args = append([]string{"gate"}, args...)
	}
	p := &Proc{step: st, now: now, cmd: exec.Command(st.Bin, args...)}
	p.out = scenario.StepOutcome{Name: st.Name, Argv: append([]string{st.Bin}, args...)}
	p.cmd.Stdout, p.cmd.Stderr = &p.stdout, &p.stderr
	// A grandchild that outlives a killed step must not hold the step open
	// through the output pipes.
	p.cmd.WaitDelay = 2 * time.Second
	p.cmd.Env = environ
	p.cmd.Dir = "/"
	if st.UID != nil || st.GID != nil {
		var uid, gid uint32
		if st.UID != nil {
			uid = *st.UID
		}
		if st.GID != nil {
			gid = *st.GID
		}
		p.cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid}}
	}
	p.out.Start = now()
	err := error(nil)
	if st.Early {
		p.gate, err = p.cmd.StdinPipe()
	}
	if err == nil {
		err = p.cmd.Start()
	}
	if err != nil {
		p.out.End, p.out.ExitCode, p.out.StartError = now(), -1, err.Error()
		return p
	}
	p.out.PID = p.cmd.Process.Pid
	return p
}

// Outcome is what is known of the process so far.
func (p *Proc) Outcome() scenario.StepOutcome { return p.out }

// Wait lets an early process go on and waits for the end of the process, which
// it kills after the timeout of the step or when ctx is done.
func (p *Proc) Wait(ctx context.Context) scenario.StepOutcome {
	if p.out.StartError != "" {
		return p.out
	}
	if p.gate != nil {
		_ = p.gate.Close()
	}
	done := make(chan struct{})
	go func() {
		_ = p.cmd.Wait()
		close(done)
	}()
	timeout := time.NewTimer(p.step.Timeout.Std())
	defer timeout.Stop()
	select {
	case <-done:
	case <-timeout.C:
		p.out.TimedOut = true
		_ = p.cmd.Process.Kill()
		<-done
	case <-ctx.Done():
		_ = p.cmd.Process.Kill()
		<-done
	}
	p.out.End = p.now()
	p.out.ExitCode, p.out.Signal = ExitStatus(p.cmd.ProcessState)
	p.out.Stdout, p.out.Stderr = p.stdout.String(), p.stderr.String()
	p.out.Result = scenario.ParseHelperResult(p.out.Stdout)
	return p.out
}

// ExitStatus returns the exit code, or -1 and the signal name.
func ExitStatus(ps *os.ProcessState) (code int, signal string) {
	if ps == nil {
		return -1, ""
	}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return -1, unix.SignalName(ws.Signal())
	}
	return ps.ExitCode(), ""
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
