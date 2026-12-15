//go:build linux

package loadcheck

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"time"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/features"
	"github.com/tehmaze/bpf/internal/since"
)

// Probe measures the running kernel and returns what it found as a
// [features.Set], with the evidence behind it. The eBPF part loads small
// programs and creates small maps, and closes them again: nothing is
// attached and nothing runs. It needs the privileges of [LoadEBPF]; without
// them it returns an error and no set.
//
// A probe that cannot decide leaves its feature [features.Unknown] and says
// why in the report. Every program-type probe has a control: a rejection is
// taken as absence only when the control program loads. A probe that takes
// longer than [ProbeOptions.Timeout] is given up.
//
// Probe is not cached: it takes seconds (about 6,000 program loads), and
// callers keep the set or marshal it.
func Probe(ctx context.Context, opts ProbeOptions) (*features.Set, *ProbeReport, error) {
	if err := availableEBPF(); err != nil {
		return nil, nil, err
	}
	p := newProber(ctx, opts)
	return p.run()
}

// defaultProbeTimeout is [ProbeOptions.Timeout] when it is zero.
const defaultProbeTimeout = 30 * time.Second

// prober holds the state of one [Probe] run.
type prober struct {
	ctx     context.Context
	opts    ProbeOptions
	timeout time.Duration
	b       *features.Builder
	report  *ProbeReport

	// record, when set, sees every probe with its evidence: the recordings of
	// testdata/probe and the offline tests of the classifier.
	record func(probeRecord)

	// timeouts counts the probes in a row that timed out.
	timeouts int

	// state remembers the result of the probes by key, for the probes that
	// depend on another (an attach type on its program type).
	state map[string]features.State
}

func newProber(ctx context.Context, opts ProbeOptions) *prober {
	p := &prober{
		ctx: ctx, opts: opts, timeout: opts.Timeout,
		b:     features.NewBuilder("probe"),
		state: map[string]features.State{},
	}
	if p.timeout <= 0 {
		p.timeout = defaultProbeTimeout
	}
	rel, k, _ := release()
	p.report = &ProbeReport{Release: rel, Kernel: k}
	p.b.SetKernel(k)
	p.b.SetRelease(rel)
	p.b.SetArch(goArchName())
	return p
}

// goArchName names the architecture the way the system call tables do.
func goArchName() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64"
	case "386":
		return "i386"
	case "arm64":
		return "aarch64"
	}
	return runtime.GOARCH
}

// errProbeStuck is returned when probes keep timing out.
var errProbeStuck = errors.New("loadcheck: the kernel does not answer: three probes in a row timed out")

func (p *prober) logf(format string, args ...any) {
	if p.opts.Log != nil {
		_, _ = fmt.Fprintf(p.opts.Log, format+"\n", args...)
	}
}

// run runs the categories that are not skipped.
func (p *prober) run() (*features.Set, *ProbeReport, error) {
	steps := []struct {
		cat  ProbeCategory
		name string
		fn   func() error
	}{
		{ProbeProgramTypes, "program types", p.probeProgramTypes},
		{ProbeAttachTypes, "attach types", p.probeAttachTypes},
		{ProbeMapTypes, "map types", p.probeMapTypes},
		{ProbeMapFlags, "map flags", p.probeMapFlags},
		{ProbeBTF, "BTF kinds", p.probeBTFKinds},
		{ProbeISA, "instruction set", p.probeISA},
		{ProbeLimits, "limits", p.probeLimits},
		{ProbeHelpers, "helpers", p.probeHelpers},
		{ProbeSeccomp, "seccomp", p.probeSeccompPart},
		{ProbeSyscalls, "system calls", p.probeSyscallsPart},
	}
	for _, s := range steps {
		if p.opts.Skip&s.cat != 0 {
			continue
		}
		if err := p.ctx.Err(); err != nil {
			return nil, nil, err
		}
		start := time.Now()
		if err := s.fn(); err != nil {
			return nil, nil, fmt.Errorf("loadcheck: probing %s: %w", s.name, err)
		}
		p.logf("probe %s: %d results, %v", s.name, len(p.report.Results), time.Since(start).Round(time.Millisecond))
	}
	return p.b.Set(), p.report, nil
}

// probeSeccompPart and probeSyscallsPart call the hooks of
// probe_hooks_linux.go and take their results.
func (p *prober) probeSeccompPart() error {
	for _, r := range probeSeccomp(p.ctx, p.b, p.logf) {
		p.addResult(r)
	}
	return nil
}

func (p *prober) probeSyscallsPart() error {
	for _, r := range probeSyscalls(p.ctx, p.b, p.opts.Syscalls, p.logf) {
		p.addResult(r)
	}
	return nil
}

// addResult appends a result to the report and notes why a feature is
// Unknown.
func (p *prober) addResult(r ProbeResult) {
	p.report.Results = append(p.report.Results, r)
	p.state[r.Key] = r.State
	if r.State == features.Unknown {
		p.b.Note(r.Key, r.Detail)
	}
}

// decide classifies a probe, tells the recorder and reports the result. The
// obs named "probe" gives the errno and the log line of the result.
func (p *prober) decide(rec probeRecord) verdict {
	v := classify(rec)
	rec.State, rec.Value, rec.Why = v.State.String(), v.Value, v.Why
	if p.record != nil {
		p.record(rec)
	}
	return v
}

// finish decides a probe and reports it.
func (p *prober) finish(rec probeRecord) verdict {
	v := p.decide(rec)
	res := ProbeResult{Key: rec.Key, State: v.State, Detail: v.Why}
	if o, ok := rec.obs("probe"); ok {
		res.Errno = o.Errno
		if v.State != features.Unknown && !o.Loaded && o.Log != "" {
			res.Detail = lastLine(o.Log)
		}
	}
	p.addResult(res)
	return v
}

// guarded runs f in a goroutine and waits for it at most the timeout of the
// prober: a kernel that hangs in the system call keeps its thread, but the
// probe is given up and the run goes on. It reports false on a timeout, and
// an error when probes keep timing out or the context is done.
func guarded[T any](p *prober, f func() T) (T, bool, error) {
	var zero T
	if err := p.ctx.Err(); err != nil {
		return zero, false, err
	}
	done := make(chan T, 1)
	go func() { done <- f() }()
	timer := time.NewTimer(p.timeout)
	defer timer.Stop()
	select {
	case v := <-done:
		p.timeouts = 0
		return v, true, nil
	case <-timer.C:
		p.timeouts++
		if p.timeouts >= 3 {
			return zero, false, errProbeStuck
		}
		return zero, false, nil
	case <-p.ctx.Done():
		return zero, false, p.ctx.Err()
	}
}

// retryable are the errnos of attempts that are worth repeating: the kernel
// could not get a resource at that moment.
func retryable(e syscall.Errno) bool {
	return e == syscall.ENOMEM || e == syscall.EAGAIN || e == syscall.EINTR
}

// attempt runs one attempt, which returns the observation, up to three times
// when the kernel is short of memory. A non-nil error is a failure of the
// harness that stops the probe.
func (p *prober) attempt(f func() (probeObs, error)) (probeObs, error) {
	type out struct {
		obs probeObs
		err error
	}
	var o probeObs
	for try := 0; try < 3; try++ {
		r, ok, err := guarded(p, func() out {
			obs, err := f()
			return out{obs, err}
		})
		switch {
		case err != nil:
			return o, err
		case !ok:
			return probeObs{TimedOut: true, Errno: syscall.ETIMEDOUT}, nil
		case r.err != nil:
			return r.obs, r.err
		}
		o = r.obs
		if o.Loaded || !retryable(o.Errno) {
			return o, nil
		}
		time.Sleep(time.Duration(try+1) * 5 * time.Millisecond)
	}
	return o, nil
}

// loadObs loads a program and says what the kernel answered.
func (p *prober) loadObs(spec ProgramSpec) (probeObs, error) {
	return p.attempt(func() (probeObs, error) {
		res, err := LoadEBPF(spec, WithLogBuffer(4096, 1<<20))
		var me *MapError
		switch {
		case errors.As(err, &me):
			return probeObs{Errno: me.Errno, Log: mapFailed + ": " + me.Errno.Error()}, nil
		case err != nil:
			return probeObs{}, err
		}
		return probeObs{Loaded: res.Loaded, Errno: res.Errno, Log: logTail(res.Log)}, nil
	})
}

// kernelName returns the name that the since tables give an ID, or the
// number.
func tableKey(prefix string, table []since.Enum, id int64) string {
	if e, ok := since.ByID(table, id); ok {
		return prefix + ":" + e.Name
	}
	return fmt.Sprintf("%s:%d", prefix, id)
}

func progKey(t bpf.ProgType) string { return tableKey("prog", since.ProgTypes, int64(t)) }
