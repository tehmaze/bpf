//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// categories names the probe categories of -skip.
var categories = map[string]loadcheck.ProbeCategory{
	"programs": loadcheck.ProbeProgramTypes,
	"attach":   loadcheck.ProbeAttachTypes,
	"maps":     loadcheck.ProbeMapTypes,
	"mapflags": loadcheck.ProbeMapFlags,
	"helpers":  loadcheck.ProbeHelpers,
	"isa":      loadcheck.ProbeISA,
	"btf":      loadcheck.ProbeBTF,
	"limits":   loadcheck.ProbeLimits,
	"seccomp":  loadcheck.ProbeSeccomp,
	"syscalls": loadcheck.ProbeSyscalls,
	"features": loadcheck.ProbeFeatures,
}

// methods names the system call methods of -syscalls.
var methods = map[string]loadcheck.SyscallMethod{
	"tracefs":  loadcheck.SyscallTracefs,
	"kallsyms": loadcheck.SyscallKallsyms,
	"execute":  loadcheck.SyscallExecute,
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bpf-loadcheck-probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		out      = fs.String("o", "", "write the set to `file` (default: standard output)")
		report   = fs.String("report", "", "also write the evidence of every probe to `file`")
		skip     = fs.String("skip", "", "comma separated `categories` not to probe: programs, attach, maps, mapflags, helpers, isa, btf, limits, seccomp, syscalls, features")
		syscalls = fs.String("syscalls", "tracefs", "how to probe system calls: tracefs, kallsyms or execute")
		timeout  = fs.Duration("timeout", 0, "how long one probe may take (default 30s)")
		verbose  = fs.Bool("v", false, "print the progress to standard error")
	)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	opts := loadcheck.ProbeOptions{Timeout: *timeout}
	for name := range strings.SplitSeq(*skip, ",") {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		c, ok := categories[name]
		if !ok {
			_, _ = fmt.Fprintf(stderr, "bpf-loadcheck-probe: unknown category %q in -skip\n", name)
			return 2
		}
		opts.Skip |= c
	}
	m, ok := methods[*syscalls]
	if !ok {
		_, _ = fmt.Fprintf(stderr, "bpf-loadcheck-probe: unknown -syscalls method %q\n", *syscalls)
		return 2
	}
	opts.Syscalls = m
	if *verbose {
		opts.Log = stderr
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	start := time.Now()
	set, rep, err := loadcheck.Probe(ctx, opts)
	if errors.Is(err, loadcheck.ErrNotDisposableKernel) {
		_, _ = fmt.Fprintf(stderr, "bpf-loadcheck-probe: %v\n", err)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "bpf-loadcheck-probe: %v\n", err)
		return 1
	}
	if *verbose {
		_, _ = fmt.Fprintf(stderr, "probed %d features of %s in %v\n", len(rep.Results), rep.Release, time.Since(start).Round(time.Millisecond))
	}

	raw, err := json.MarshalIndent(set, "", "  ")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "bpf-loadcheck-probe: %v\n", err)
		return 1
	}
	raw = append(raw, '\n')
	if *out == "" {
		_, err = stdout.Write(raw)
	} else {
		err = os.WriteFile(*out, raw, 0o644)
	}
	if err == nil && *report != "" {
		var rr []byte
		if rr, err = json.MarshalIndent(rep, "", "  "); err == nil {
			err = os.WriteFile(*report, append(rr, '\n'), 0o644)
		}
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "bpf-loadcheck-probe: %v\n", err)
		return 1
	}
	return 0
}
