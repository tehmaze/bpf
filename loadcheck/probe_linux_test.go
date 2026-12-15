//go:build linux

package loadcheck

import (
	"context"
	"errors"
	"syscall"
	"testing"
	"time"
)

// TestProbeTimeout checks that a probe that hangs in the kernel fails that
// probe, and only after three in a row the run.
func TestProbeTimeout(t *testing.T) {
	p := newProber(context.Background(), ProbeOptions{Timeout: 10 * time.Millisecond})
	block := make(chan struct{})
	defer close(block)
	hang := func() int { <-block; return 1 }

	for i := range 2 {
		if _, ok, err := guarded(p, hang); ok || err != nil {
			t.Fatalf("timeout %d: ok %v, err %v", i+1, ok, err)
		}
	}
	// An answer in time resets the count.
	if v, ok, err := guarded(p, func() int { return 7 }); !ok || err != nil || v != 7 {
		t.Fatalf("answer: %v %v %v", v, ok, err)
	}
	for i := range 2 {
		if _, ok, err := guarded(p, hang); ok || err != nil {
			t.Fatalf("second round, timeout %d: ok %v, err %v", i+1, ok, err)
		}
	}
	if _, _, err := guarded(p, hang); !errors.Is(err, errProbeStuck) {
		t.Fatalf("third timeout in a row: %v", err)
	}
}

// TestProbeAttempt checks the retries and the timeout of an attempt.
func TestProbeAttempt(t *testing.T) {
	p := newProber(context.Background(), ProbeOptions{Timeout: 20 * time.Millisecond})
	calls := 0
	obs, err := p.attempt(func() (probeObs, error) {
		calls++
		if calls < 3 {
			return probeObs{Errno: syscall.ENOMEM}, nil
		}
		return probeObs{Loaded: true}, nil
	})
	if err != nil || !obs.Loaded || calls != 3 {
		t.Errorf("retries: %v, %v after %d calls", obs, err, calls)
	}
	calls = 0
	obs, _ = p.attempt(func() (probeObs, error) { calls++; return probeObs{Errno: syscall.ENOMEM}, nil })
	if obs.Loaded || obs.Errno != syscall.ENOMEM || calls != 3 {
		t.Errorf("a kernel that stays short of memory: %v after %d calls", obs, calls)
	}
	block := make(chan struct{})
	defer close(block)
	obs, err = p.attempt(func() (probeObs, error) { <-block; return probeObs{Loaded: true}, nil })
	if err != nil || !obs.TimedOut {
		t.Errorf("a hang: %v, %v", obs, err)
	}
	want := errors.New("harness")
	if _, err = p.attempt(func() (probeObs, error) { return probeObs{}, want }); !errors.Is(err, want) {
		t.Errorf("harness error: %v", err)
	}
}

// TestProbeCanceled checks that a canceled context stops the run before the
// next probe.
func TestProbeCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := newProber(ctx, ProbeOptions{})
	if _, _, err := p.run(); !errors.Is(err, context.Canceled) {
		t.Errorf("run: %v", err)
	}
}
