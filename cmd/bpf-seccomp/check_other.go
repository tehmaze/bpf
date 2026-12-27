//go:build !linux

package main

import (
	"runtime"
	"syscall"
)

// machineName is the architecture this program is built for.
func machineName() string { return runtime.GOARCH }

func probeSeccompFlag(uintptr) syscall.Errno { return syscall.EINVAL }
