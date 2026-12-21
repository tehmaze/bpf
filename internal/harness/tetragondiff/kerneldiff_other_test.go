//go:build !linux

package tetragondiff

import "testing"

// TestKernelDiff needs a Linux kernel.
func TestKernelDiff(t *testing.T) {
	t.Skip("the kernel differential runs on Linux only")
}
