// Command bpf-loadcheck boots pinned Linux kernels in qemu and runs a test
// binary in each, to find out what the real kernel thinks of programs this
// library produces.
//
//	bpf-loadcheck run -kernel 6.1 -test-binary loadcheck.test -- -test.v
//	bpf-loadcheck run -all -test-binary loadcheck.test
//	bpf-loadcheck matrix -results build/loadcheck
//	bpf-loadcheck list
//	bpf-loadcheck refresh
//
// See the "Checking against real kernels" section of the README.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(realMain(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// Exit codes.
const (
	exitOK       = 0
	exitFindings = 1 // a test binary failed or the matrix disagrees
	exitUsage    = 2 // bad flags or an environment problem
)

const usage = `usage: bpf-loadcheck <command> [flags]

commands:
  run      boot kernels and run a test binary in each
  matrix   aggregate the results of many kernels and flag disagreements
  list     list the pinned kernels
  refresh  re-resolve the pinned kernel digests (needs network)

Run "bpf-loadcheck <command> -h" for the flags of a command.
`

func realMain(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "run":
		return cmdRun(ctx, args[1:], stdout, stderr)
	case "matrix":
		return cmdMatrix(args[1:], stdout, stderr)
	case "list":
		return cmdList(args[1:], stdout, stderr)
	case "refresh":
		return cmdRefresh(ctx, args[1:], stdout, stderr)
	case "-h", "-help", "--help", "help":
		_, _ = fmt.Fprint(stdout, usage)
		return exitOK
	}
	_, _ = fmt.Fprintf(stderr, "bpf-loadcheck: unknown command %q\n\n%s", args[0], usage)
	return exitUsage
}
