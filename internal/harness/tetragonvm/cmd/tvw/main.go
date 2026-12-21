// Command tvw is the workload helper that the Tetragon VM harness runs in the
// guest. See package workload for the subcommands.
package main

import (
	"os"

	"github.com/tehmaze/bpf/internal/harness/tetragonvm/workload"
)

func main() { os.Exit(workload.Main(os.Args[1:], os.Stdout, os.Stderr)) }
