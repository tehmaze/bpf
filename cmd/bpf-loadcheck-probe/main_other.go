//go:build !linux

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "bpf-loadcheck-probe runs only on linux")
	os.Exit(2)
}
