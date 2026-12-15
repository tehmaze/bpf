//go:build !linux

package loadcheck

import (
	"context"

	"github.com/tehmaze/bpf/features"
)

// Probe always returns [ErrUnsupportedOS] on this operating system.
func Probe(ctx context.Context, opts ProbeOptions) (*features.Set, *ProbeReport, error) {
	return nil, nil, ErrUnsupportedOS
}
