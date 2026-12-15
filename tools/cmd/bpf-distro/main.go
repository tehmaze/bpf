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
	exitFindings = 1 // a kernel cannot boot, a refresh found a problem
	exitUsage    = 2 // bad flags or an environment problem
)

const usage = `usage: bpf-distro <command> [flags] [profile ...]

commands:
  list       list the manifest's profiles and whether their kernels are cached
  fetch      download and verify packages, then extract kernel and config
  extract    extract kernel and config from packages in the cache (offline)
  refresh    resolve the newest kernel of profiles and rewrite the manifest
  userspace  print the userspace versions of profiles as JSON
  boot       boot the extracted kernels in qemu

Run "bpf-distro <command> -h" for the flags of a command.
`

// env is what the commands share; tests replace the fetcher and the clock.
type env struct {
	stdout, stderr io.Writer

	// newFetcher builds the transport for a cache directory.
	newFetcher func(cache string, log io.Writer) fetcher
}

func realMain(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	e := &env{stdout: stdout, stderr: stderr, newFetcher: func(cache string, log io.Writer) fetcher {
		return newHTTPFetcher(cache, log)
	}}
	return e.run(ctx, args)
}

func (e *env) run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(e.stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "list":
		return e.cmdList(args[1:])
	case "fetch":
		return e.cmdFetch(ctx, args[1:], true)
	case "extract":
		return e.cmdFetch(ctx, args[1:], false)
	case "refresh":
		return e.cmdRefresh(ctx, args[1:])
	case "userspace":
		return e.cmdUserspace(ctx, args[1:])
	case "boot":
		return e.cmdBoot(ctx, args[1:])
	case "-h", "-help", "--help", "help":
		_, _ = fmt.Fprint(e.stdout, usage)
		return exitOK
	}
	_, _ = fmt.Fprintf(e.stderr, "bpf-distro: unknown command %q\n\n%s", args[0], usage)
	return exitUsage
}
