//go:build !linux

package loadcheck_test

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

func TestUnsupportedOS(t *testing.T) {
	if _, err := loadcheck.LoadEBPF(loadcheck.ProgramSpec{}); !errors.Is(err, loadcheck.ErrUnsupportedOS) {
		t.Errorf("LoadEBPF: %v", err)
	}
	if _, err := loadcheck.LoadSocketFilter(nil); !errors.Is(err, loadcheck.ErrUnsupportedOS) {
		t.Errorf("LoadSocketFilter: %v", err)
	}
	if _, err := loadcheck.LoadSeccomp(nil, 0); !errors.Is(err, loadcheck.ErrUnsupportedOS) {
		t.Errorf("LoadSeccomp: %v", err)
	}
	if err := loadcheck.Available(); !errors.Is(err, loadcheck.ErrUnsupportedOS) {
		t.Errorf("Available: %v", err)
	}
}
