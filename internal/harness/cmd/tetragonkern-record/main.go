// Command tetragonkern-record boots a pinned kernel in qemu, reads the facts
// of a lint profile there and writes them as a gzip-compressed profile for
// kernel/symbols/profiles.
//
// It fetches the pinned kernel into the kernel cache on first use, so it needs
// the network then. Run it from the repository root:
//
//	go run ./internal/harness/cmd/tetragonkern-record \
//	    -kernel 6.12 -name mainline-6.12 -release 6.12.121 \
//	    -out kernel/symbols/profiles/mainline-6.12.json.gz
//
// The guest loads no modules, so the profile lists what is built into the kernel
// and its list of modules is empty. The functions of the modules could be read
// from the .ko files of the kernel's package instead, without loading them; that
// is not implemented.
//
// With -distro it boots the kernel of a distribution instead, which
// "bpf-distro fetch" has to have put in the cache:
//
//	go run ./internal/harness/cmd/tetragonkern-record \
//	    -distro centos-stream-9 -name centos-stream-9 \
//	    -out kernel/symbols/profiles/centos-stream-9.json.gz
//
// The name must match a profile of the kernel package. The release is the
// kernel release string the pinned kernel reports; the guest console shows it.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/tehmaze/bpf/internal/harness/distro"
	"github.com/tehmaze/bpf/internal/harness/vmrun"
	"github.com/tehmaze/bpf/kernel/symbols"
)

const (
	pkgInit  = "github.com/tehmaze/bpf/internal/harness/cmd/bpf-loadcheck-init"
	pkgProbe = "github.com/tehmaze/bpf/internal/harness/cmd/tetragonkern-probe"

	guestDir = "/tmp/kern"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)

	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tetragonkern-record", flag.ContinueOnError)
	fs.SetOutput(stderr)

	kernel := fs.String("kernel", "6.12", "pinned kernel series")
	distroName := fs.String("distro", "", "boot this kernel of the distro manifest, such as centos-stream-9, instead of a pinned kernel; \"bpf-distro fetch\" gets it")
	distroCache := fs.String("distro-cache", "", "cache directory of bpf-distro (default $LOADCHECK_CACHE, else <user cache>/bpf-loadcheck)")
	arch := fs.String("arch", "amd64", "guest architecture: amd64 or arm64")
	name := fs.String("name", "", "profile name, a profile of the kernel package (required)")
	release := fs.String("release", "", "kernel release string to record (default: what the guest reports)")
	out := fs.String("out", "", "output file, NAME.json.gz (required)")
	cache := fs.String("kernel-cache", "", "kernel cache directory (default <user cache>/bpf/vmrun)")
	module := fs.String("module", "", "repository root for building the guest programs (default: current directory)")
	timeout := fs.Duration("timeout", 10*time.Minute, "bound for the whole VM run, boot included")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *name == "" || *out == "" {
		_, _ = fmt.Fprintln(stderr, "tetragonkern-record: -name and -out are required")

		return 2
	}

	p, err := record(ctx, recordConfig{
		kernel: *kernel, distro: *distroName, distroCache: *distroCache, arch: *arch, name: *name, release: *release,
		cache: *cache, module: *module, timeout: *timeout, console: stderr,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "tetragonkern-record:", err)

		return 1
	}

	var buf bytes.Buffer
	if err := symbols.WriteProfile(&buf, p); err != nil {
		_, _ = fmt.Fprintln(stderr, "tetragonkern-record:", err)

		return 1
	}

	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		_, _ = fmt.Fprintln(stderr, "tetragonkern-record:", err)

		return 1
	}

	if err := os.WriteFile(*out, buf.Bytes(), 0o644); err != nil {
		_, _ = fmt.Fprintln(stderr, "tetragonkern-record:", err)

		return 1
	}

	_, _ = fmt.Fprintf(stdout, "%s: %s kernel %s, %d functions, %d tracepoints, %d error-injection functions\n",
		*out, p.Arch, p.Release, len(p.Functions), len(p.Tracepoints), len(p.ErrorInjection))

	return 0
}

type recordConfig struct {
	kernel, distro, distroCache, arch, name, release, cache, module string

	timeout time.Duration
	console io.Writer
}

// profileArch maps a GOARCH value to the kernel's architecture name.
func profileArch(goarch string) (string, error) {
	switch goarch {
	case "amd64":
		return "x86_64", nil
	case "arm64":
		return "arm64", nil
	}

	return "", fmt.Errorf("unknown architecture %q (want amd64 or arm64)", goarch)
}

func record(ctx context.Context, c recordConfig) (*symbols.Profile, error) {
	karch, err := profileArch(c.arch)
	if err != nil {
		return nil, err
	}

	image, err := c.image(ctx)
	if err != nil {
		return nil, err
	}

	stage, err := os.MkdirTemp("", "tetragonkern-")
	if err != nil {
		return nil, err
	}

	defer func() { _ = os.RemoveAll(stage) }()

	initBin, probeBin := filepath.Join(stage, "bpf-loadcheck-init"), filepath.Join(stage, "tetragonkern-probe")
	for _, b := range []struct{ out, pkg string }{{initBin, pkgInit}, {probeBin, pkgProbe}} {
		if err := build(ctx, c.arch, c.module, b.out, b.pkg); err != nil {
			return nil, err
		}
	}

	files := []string{guestDir + "/functions", guestDir + "/events", guestDir + "/errinj", guestDir + "/blacklist"}

	res, err := vmrun.Run(ctx, vmrun.Config{
		Arch:       c.arch,
		Kernel:     image,
		InitBinary: initBin,
		TestBinary: probeBin,
		Files:      files,
		Timeout:    c.timeout,
		Console:    c.console,
	})
	if err != nil {
		return nil, err
	}

	if res.TimedOut {
		return nil, fmt.Errorf("VM run timed out after %s", c.timeout)
	}

	cons := res.Console
	if !cons.Exited {
		return nil, fmt.Errorf("guest never reported an exit (started=%v): %s", cons.Started, res.QEMUStderr)
	}

	if cons.ExitCode != 0 {
		return nil, fmt.Errorf("probe exited %d: %s", cons.ExitCode, cons.ExitMessage)
	}

	// The blacklist is optional; the others must arrive.
	raw := make([][]byte, len(files))

	for i, f := range files {
		b, ok := cons.Files[f]
		if !ok && f != guestDir+"/blacklist" {
			return nil, fmt.Errorf("guest did not send %s (%s)", f, cons.FileErrors[f])
		}

		raw[i] = b
	}

	rel := c.release
	if rel == "" {
		rel = cons.Release
	}

	return symbols.BuildProfile(symbols.ProfileInput{
		Name: c.name, Arch: karch, Release: rel,
		Functions: raw[0], Tracepoints: raw[1], ErrorInjection: raw[2], Blacklist: raw[3],
	})
}

// image returns the path of the kernel image to boot.
func (c recordConfig) image(ctx context.Context) (string, error) {
	if c.distro == "" {
		return fetchKernel(ctx, c.kernel, c.arch, c.cache)
	}

	if want := distro.ProfileArch(c.distro); c.arch != want {
		return "", fmt.Errorf("the distro kernel %s is for %s, not %s", c.distro, want, c.arch)
	}

	m, err := distro.Embedded()
	if err != nil {
		return "", err
	}

	img, _, err := m.CachedKernel(c.distro, c.distroCache)

	return img, err
}

// build compiles pkg as a static linux program for the guest architecture.
func build(ctx context.Context, arch, moduleDir, out, pkg string) error {
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", out, pkg)
	cmd.Dir = moduleDir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")

	if b, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go build %s: %w\n%s", pkg, err, b)
	}

	return nil
}

// fetchKernel returns the path of the pinned kernel image, fetching it into
// the cache when it is not there.
func fetchKernel(ctx context.Context, series, arch, cache string) (string, error) {
	ks, err := vmrun.Kernels()
	if err != nil {
		return "", err
	}

	k, err := vmrun.Find(ks, series)
	if err != nil {
		return "", err
	}

	if cache == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return "", errors.Join(errors.New("no kernel cache; give -kernel-cache"), err)
		}

		cache = filepath.Join(base, "bpf", "vmrun")
	}

	return vmrun.NewRegistry().FetchKernel(ctx, k, arch, cache)
}
