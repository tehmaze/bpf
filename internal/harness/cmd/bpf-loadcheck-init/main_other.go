//go:build !linux

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "bpf-loadcheck-init runs only on linux")
	os.Exit(2)
}
