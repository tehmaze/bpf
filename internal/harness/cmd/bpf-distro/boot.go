package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/tehmaze/bpf/internal/harness/distro"
	"github.com/tehmaze/bpf/internal/harness/rootdir"
	"github.com/tehmaze/bpf/internal/harness/vmrun"
)

const (
	initPackage  = "github.com/tehmaze/bpf/internal/harness/cmd/bpf-loadcheck-init"
	guestPackage = "github.com/tehmaze/bpf/internal/harness/cmd/bpf-distro/guest"
)

// cmdBoot boots the extracted kernels in qemu. It is the boot smoke test of a
// profile: the guest init has to come up, mount, run the guest program and
// report. It never loads BPF on the host.
func (e *env) cmdBoot(ctx context.Context, args []string) int {
	fs, c := e.flags("boot")
	qemu := fs.String("qemu", "", "qemu-system-x86_64 or qemu-system-aarch64 binary (default: the one for the kernel, from PATH)")
	accel := fs.String("accel", "auto", "accelerator: auto, kvm, hvf or tcg")
	mem := fs.String("mem", "1G", "guest memory")
	cpus := fs.Int("cpus", 2, "guest CPUs")
	timeout := fs.Duration("timeout", 5*time.Minute, "limit per kernel, boot included: a kernel that hangs fails after this long")
	out := fs.String("out", "build/distro-boot", "directory for console logs")
	initBin := fs.String("init-binary", "", "static guest init for the architecture of the kernels (default: built from the library module)")
	guestBin := fs.String("test-binary", "", "static guest program for the architecture of the kernels (default: built from this module)")
	verbose := fs.Bool("v", false, "stream the guest console")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	m, _, err := c.loadManifest()
	if err != nil {
		return e.fail(err)
	}
	profiles, err := pick(m, fs.Args())
	if err != nil {
		return e.fail(err)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return e.fail(err)
	}
	dir, err := os.MkdirTemp("", "bpf-distro-boot-")
	if err != nil {
		return e.fail(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	code := exitOK
	for _, p := range profiles {
		es := m.Profile(p)
		kdir := distro.KernelDir(c.cache, es[0].SHA256)
		vmlinuz := filepath.Join(kdir, distro.KernelImageFile)
		want, err := os.ReadFile(filepath.Join(kdir, distro.KernelReleaseFile))
		if err != nil {
			_, _ = fmt.Fprintf(e.stderr, "bpf-distro: %s: kernel not extracted: run \"bpf-distro fetch %s\"\n", p, p)
			code = exitFindings
			continue
		}
		arch := distro.ProfileArch(p)
		initPath, guestPath := *initBin, *guestBin
		for _, b := range []struct {
			dest *string
			pkg  string
		}{{&initPath, initPackage}, {&guestPath, guestPackage}} {
			if *b.dest != "" {
				continue
			}
			*b.dest = filepath.Join(dir, filepath.Base(b.pkg)+"-"+arch)
			if _, err := os.Stat(*b.dest); err == nil {
				continue // built for an earlier profile
			}
			if err := goBuildGuest(ctx, arch, *b.dest, b.pkg); err != nil {
				return e.fail(err)
			}
		}
		cfg := vmrun.Config{
			Arch:       arch,
			QEMU:       *qemu,
			Kernel:     vmlinuz,
			InitBinary: initPath,
			TestBinary: guestPath,
			Memory:     *mem,
			CPUs:       *cpus,
			Accel:      *accel,
			Timeout:    *timeout,
			LogPath:    filepath.Join(*out, strings.ReplaceAll(p, "/", "-")+".console.log"),
		}
		if *verbose {
			cfg.Console = e.stderr
		}
		if err := e.bootOne(ctx, cfg, p, strings.TrimSpace(string(want))); err != nil {
			_, _ = fmt.Fprintf(e.stderr, "bpf-distro: %s: %v\n", p, err)
			code = exitFindings
		}
	}
	return code
}

// bootOne boots one kernel and checks that the guest init reported the
// release the package says.
func (e *env) bootOne(ctx context.Context, cfg vmrun.Config, profile, release string) error {
	res, err := vmrun.Run(ctx, cfg)
	if err != nil {
		return err
	}
	con := res.Console
	status := "ok"
	var problem error
	switch {
	case res.TimedOut:
		problem = fmt.Errorf("timed out after %s", cfg.Timeout)
	case !con.Started:
		problem = fmt.Errorf("the guest init never reported (see %s)", cfg.LogPath)
	case con.Release != release:
		problem = fmt.Errorf("guest runs %q, the package says %q", con.Release, release)
	case !con.Exited || con.ExitCode != 0:
		problem = fmt.Errorf("guest program exited with %d %s", con.ExitCode, con.ExitMessage)
	}
	if problem != nil {
		status = "FAIL"
	}
	_, _ = fmt.Fprintf(e.stdout, "%-20s %-34s %-3s boot %6.1fs  total %6.1fs  %s\n",
		profile, con.Release, res.Accel, res.Boot.Seconds(), res.Total.Seconds(), status)
	return problem
}

// goBuildGuest cross-compiles a package of the harness module for the guest,
// in the harness module found from the working directory (see
// [rootdir.Harness]).
func goBuildGuest(ctx context.Context, arch, dest, pkg string) error {
	if abs, err := filepath.Abs(dest); err == nil {
		dest = abs
	}
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", dest, pkg)
	cmd.Dir = rootdir.Harness("")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("build %s (run from the repository or the harness module, or pass -init-binary and -test-binary): %w\n%s", pkg, err, out)
	}
	return nil
}
