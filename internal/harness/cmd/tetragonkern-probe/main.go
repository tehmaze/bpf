//go:build !linux

// Command tetragonkern-probe reads the kernel facts of a lint profile. It runs
// in a booted linux guest, started by tetragonkern-record, and exits with an
// error elsewhere.
package main

import (
	"fmt"
	"os"
)

func main() {
	_, _ = fmt.Fprintln(os.Stderr, "tetragonkern-probe: only runs on linux")
	os.Exit(1)
}
