package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/tehmaze/bpf/internal/harness/distro"
	"github.com/tehmaze/bpf/internal/harness/vmrun"
)

// distroManifest returns the manifest of distro kernels; tests replace it.
var distroManifest = distro.Embedded

// runProfiles handles "bpf-loadcheck run -profile NAME": it boots the distro
// kernel of a profile, from the cache "bpf-distro fetch" filled, instead of a
// pinned mainline kernel. It reports handled false, and does nothing, when
// args have no -profile, so cmdRun carries on as before.
//
// The flag may repeat and takes comma separated names. Every other flag is the
// one "run" takes; -kernel and -all are replaced by -profile. bpf-loadcheck
// never downloads or unpacks a package itself: a kernel that is not in the
// cache is an error that names the command to run.
func runProfiles(ctx context.Context, args []string, stdout, stderr io.Writer) (code int, handled bool) {
	names, rest, help := splitProfileFlag(args)
	if help {
		// Show the flags of run, then the one this file adds.
		_, _ = parseRun([]string{"-h"}, stderr)
		_, _ = fmt.Fprintln(stderr, "  -profile name\n    \tdistro kernel profile to boot, e.g. rhel-9.4, from the bpf-distro cache (repeatable or comma separated; replaces -kernel and -all)")
		return exitOK, true
	}
	if len(names) == 0 {
		return exitOK, false
	}
	// parseRun insists on -kernel or -all: -all stands in for "a kernel was
	// chosen", and a -kernel or -all of the user's would be a contradiction.
	for _, a := range rest {
		if flagName(a) == "kernel" || flagName(a) == "all" {
			_, _ = fmt.Fprintln(stderr, "bpf-loadcheck run: -profile replaces -kernel and -all; give one kind")
			return exitUsage, true
		}
	}
	o, code := parseRun(append([]string{"-all"}, rest...), stderr)
	if o == nil {
		return code, true
	}
	m, err := distroManifest()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage, true
	}
	todo, err := profileKernels(m, names, o.cache)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage, true
	}
	if err := os.MkdirAll(o.out, 0o755); err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage, true
	}
	if o.initBinary == "" {
		dir, err := os.MkdirTemp("", "bpf-loadcheck-init-")
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
			return exitUsage, true
		}
		defer func() { _ = os.RemoveAll(dir) }()
		o.initBinary = filepath.Join(dir, "init")
		if err := buildInit(ctx, o.initBinary); err != nil {
			_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
			return exitUsage, true
		}
	}

	var (
		mu     sync.Mutex // guards failed and the writes to stdout
		failed int
		wg     sync.WaitGroup
		sem    = make(chan struct{}, o.jobs)
	)
	for _, p := range todo {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			var progress *progressWriter
			if !o.quiet && !o.verbose {
				progress = &progressWriter{mu: &mu, w: stdout, prefix: p.kernel.Version + "| "}
			}
			sum := runOne(ctx, o, p.kernel, p.vmlinuz, stderr, progress)
			writeSummary(o.out, sum)
			mu.Lock()
			defer mu.Unlock()
			printSummary(stdout, sum)
			if sum.Failed() {
				failed++
			}
		}()
	}
	wg.Wait()
	if failed > 0 {
		_, _ = fmt.Fprintf(stderr, "bpf-loadcheck: test binary failed on %d of %d profile(s)\n", failed, len(todo))
		return exitFindings, true
	}
	return exitOK, true
}

// profileKernel is one profile ready to boot.
type profileKernel struct {
	kernel  vmrun.Kernel
	vmlinuz string
}

// profileKernels finds the extracted kernel of each profile in the cache.
// The run's series is the profile name (a "/" becomes "-", it names files) and
// its tag the kernel release.
func profileKernels(m *distro.Manifest, names []string, cache string) ([]profileKernel, error) {
	var out []profileKernel
	for _, name := range names {
		es := m.Profile(name)
		if len(es) == 0 {
			return nil, fmt.Errorf("no profile %q (have %s)", name, strings.Join(m.Profiles(), ", "))
		}
		dir := distro.KernelDir(cache, es[0].SHA256)
		release, err := os.ReadFile(filepath.Join(dir, distro.KernelReleaseFile))
		if err != nil {
			return nil, fmt.Errorf("profile %s: kernel not in the cache %s: run \"go run -C internal/harness ./cmd/bpf-distro fetch %s\"", name, cache, name)
		}
		vmlinuz := filepath.Join(dir, distro.KernelImageFile)
		if _, err := os.Stat(vmlinuz); err != nil {
			return nil, fmt.Errorf("profile %s: %s is missing: run \"go run -C internal/harness ./cmd/bpf-distro fetch %s\"", name, vmlinuz, name)
		}
		out = append(out, profileKernel{
			kernel:  vmrun.Kernel{Version: strings.ReplaceAll(name, "/", "-"), Tag: strings.TrimSpace(string(release))},
			vmlinuz: vmlinuz,
		})
	}
	return out, nil
}

// splitProfileFlag takes -profile out of the flags of "run" (those before
// "--"). It returns the profile names, the remaining arguments, and whether
// the help flag was among them.
func splitProfileFlag(args []string) (names, rest []string, help bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		switch flagName(a) {
		case "profile":
			val := ""
			if _, v, ok := strings.Cut(a, "="); ok {
				val = v
			} else if i+1 < len(args) {
				i++
				val = args[i]
			}
			for _, p := range strings.Split(val, ",") {
				if p != "" {
					names = append(names, p)
				}
			}
		case "h", "help":
			help = true
		default:
			rest = append(rest, a)
		}
	}
	return names, rest, help
}

// flagName returns the name of a "-name" or "--name=value" argument, "" for
// anything else.
func flagName(a string) string {
	n := strings.TrimLeft(a, "-")
	if n == a || n == "" {
		return ""
	}
	n, _, _ = strings.Cut(n, "=")
	return n
}
