//go:build !linux

package loadcheck

import (
	"context"

	"github.com/tehmaze/bpf/support/kernel"
)

// Probe always returns [ErrUnsupportedOS] on this operating system.
func Probe(ctx context.Context, opts ProbeOptions) (*kernel.Set, *ProbeReport, error) {
	return nil, nil, ErrUnsupportedOS
}
