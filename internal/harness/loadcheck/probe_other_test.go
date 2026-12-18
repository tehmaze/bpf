//go:build !linux

package loadcheck_test

import (
	"context"
	"errors"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

func TestProbeUnsupportedOS(t *testing.T) {
	set, report, err := loadcheck.Probe(context.Background(), loadcheck.ProbeOptions{})
	if !errors.Is(err, loadcheck.ErrUnsupportedOS) || set != nil || report != nil {
		t.Errorf("Probe: %v, %v, %v", set, report, err)
	}
}
