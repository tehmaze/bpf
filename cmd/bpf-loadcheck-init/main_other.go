//go:build !linux

// Command bpf-loadcheck-init is the guest init of bpf-loadcheck's VMs; it
// only runs on linux.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "bpf-loadcheck-init runs only on linux")
	os.Exit(2)
}
