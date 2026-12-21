package tetragonvm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tehmaze/bpf/internal/harness/distro"
	"github.com/tehmaze/bpf/internal/harness/tetragonvm/guest"
	"github.com/tehmaze/bpf/internal/harness/vmrun"
	"github.com/tehmaze/bpf/internal/tetragon/scenario"
)

// Binaries are the static linux programs a run copies into the guest, built
// for the guest architecture.
type Binaries struct {
	// Init is the guest PID 1 (cmd/bpf-loadcheck-init).
	Init string

	// Driver is the guest driver (cmd/tetragonvm-guest).
	Driver string

	// Helper is the workload helper (cmd/tvw).
	Helper string
}

// packages maps a Binaries field to its main package.
const (
	pkgInit   = "github.com/tehmaze/bpf/internal/harness/cmd/bpf-loadcheck-init"
	pkgDriver = "github.com/tehmaze/bpf/internal/harness/tetragonvm/cmd/tetragonvm-guest"
	pkgHelper = "github.com/tehmaze/bpf/internal/harness/tetragonvm/cmd/tvw"
)

// Build compiles the guest programs for linux/amd64 into dir. moduleDir is
// the repository root; empty means the current directory.
func Build(ctx context.Context, moduleDir, dir string) (*Binaries, error) {
	return BuildFor(ctx, "amd64", moduleDir, dir)
}

// BuildFor compiles the guest programs for linux and the GOARCH value arch
// ("" means amd64) into dir.
func BuildFor(ctx context.Context, arch, moduleDir, dir string) (*Binaries, error) {
	if arch == "" {
		arch = "amd64"
	}
	b := &Binaries{
		Init:   filepath.Join(dir, "bpf-loadcheck-init"),
		Driver: filepath.Join(dir, "tetragonvm-guest"),
		Helper: filepath.Join(dir, "tvw"),
	}
	for _, p := range []struct{ out, pkg string }{{b.Init, pkgInit}, {b.Driver, pkgDriver}, {b.Helper, pkgHelper}} {
		cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", p.out, p.pkg)
		cmd.Dir = moduleDir
		cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("go build %s: %w\n%s", p.pkg, err, out)
		}
	}
	return b, nil
}

// Config describes one recorded run.
type Config struct {
	// Arch is the guest architecture, a GOARCH value: "amd64" (the default
	// when empty) or "arm64". It selects the kernel image, the Tetragon
	// tarball and the architecture the guest programs are built for.
	Arch string

	// Kernel is the pinned kernel series from vmrun's kernels.txt, such as
	// "6.12". Ignored if KernelImage is set.
	Kernel string

	// Distro is a profile of the distro kernel manifest, such as
	// "centos-stream-9", to boot the kernel of instead of a pinned one. The
	// command bpf-distro fetch has to have put it in DistroCache. The kernels
	// are for amd64. It cannot be combined with KernelImage.
	Distro string

	// DistroCache is the cache directory of bpf-distro; empty means
	// $LOADCHECK_CACHE or <user cache dir>/bpf-loadcheck, as for that command.
	DistroCache string

	// KernelImage is the path of a kernel image to boot instead of a pinned
	// one: a bzImage for amd64, an uncompressed Image for arm64.
	KernelImage string

	// KernelCache is where pinned kernels are kept; empty means
	// <user cache dir>/bpf/vmrun.
	KernelCache string

	// Release is the Tetragon tag, "" for [DefaultRelease].
	Release string

	// Install is a fetched release. If nil, Run fetches Release into
	// ReleaseCache, which needs the network the first time.
	Install *Install

	// ReleaseCache is where releases are kept; empty means [CacheDir].
	ReleaseCache string

	// Binaries are the guest programs. If nil, Run builds them with the Go
	// toolchain in ModuleDir.
	Binaries *Binaries

	// ModuleDir is the directory of the harness module, where the guest
	// programs are built; empty means the current directory.
	ModuleDir string

	// Policy is the TracingPolicy YAML to load.
	Policy []byte

	// Scenario is what to run once the policy is loaded.
	Scenario *scenario.Scenario

	// Agent holds the agent settings: extra flags, readiness marker, log
	// level, timeouts.
	Agent guest.Config

	// Timeout bounds the whole VM run, boot included; zero means ten
	// minutes.
	Timeout time.Duration

	// Accel is "auto", "kvm", "hvf" (arm64 guests on an arm64 Mac) or
	// "tcg".
	Accel string

	// Memory is the guest RAM; empty means 3G (the initramfs alone holds
	// about 250 MB).
	Memory string

	// CPUs is the guest CPU count; zero means 2.
	CPUs int

	// QEMU is the qemu binary; empty means qemu-system-x86_64 or
	// qemu-system-aarch64 from PATH, by Arch.
	QEMU string

	// Console, if set, receives the guest console live.
	Console io.Writer
}

// Result is what a run recorded.
type Result struct {
	// Export is the agent's export file, parsed.
	Export []Event

	// ExportRaw is the export file as the agent wrote it.
	ExportRaw []byte

	// Outcomes is what the driver recorded per step.
	Outcomes *scenario.Outcomes

	// AgentLog is the agent's own log.
	AgentLog string

	// Help is the agent's --help text, if requested.
	Help string

	// Console is the guest console log, without the file frames.
	Console string

	// Meta describes the run.
	Meta Meta
}

// Meta describes how a run was made.
type Meta struct {
	// Arch is the guest architecture, "amd64" or "arm64".
	Arch string `json:"arch"`

	// Release is the Tetragon tag.
	Release string `json:"release"`

	// ReleaseDigest is the pinned tarball digest.
	ReleaseDigest string `json:"release_digest"`

	// KernelSeries and KernelTag name the pinned kernel; KernelRelease is
	// what the guest reported (uname -r). Empty for an unpinned image.
	KernelSeries  string `json:"kernel_series,omitempty"`
	KernelTag     string `json:"kernel_tag,omitempty"`
	KernelRelease string `json:"kernel_release,omitempty"`

	// KernelProfile, KernelPackage and KernelPackageDigest name the distro
	// kernel: its profile, and the package it is from with its digest.
	KernelProfile       string `json:"kernel_profile,omitempty"`
	KernelPackage       string `json:"kernel_package,omitempty"`
	KernelPackageDigest string `json:"kernel_package_digest,omitempty"`

	// LSM is the kernel's list of active security modules, as in
	// /sys/kernel/security/lsm; empty when the kernel has none.
	LSM string `json:"lsm,omitempty"`

	// AgentFeatures are the features of the kernel that the agent detected and
	// logged at its start, such as "kprobe_multi", with "true" or "false".
	AgentFeatures map[string]string `json:"agent_features,omitempty"`

	// Accel is the accelerator qemu used.
	Accel string `json:"accel,omitempty"`

	// BootSeconds is the time from qemu start to the guest init's first
	// message; TotalSeconds is the whole VM run; AgentStartSeconds is the
	// time from starting the agent to its readiness marker.
	BootSeconds       float64 `json:"boot_seconds,omitempty"`
	TotalSeconds      float64 `json:"total_seconds,omitempty"`
	AgentStartSeconds float64 `json:"agent_start_seconds,omitempty"`

	// AgentArgv is the agent's command line in the guest.
	AgentArgv []string `json:"agent_argv"`

	// GuestExit is the driver's exit status.
	GuestExit int `json:"guest_exit"`
}

// Guest paths of the staged files.
func stagedFiles() []string {
	var fs []string
	for _, f := range []string{guest.ExportFile, guest.AgentLogFile, guest.OutcomesFile, guest.HelpFile, guest.LSMFile} {
		fs = append(fs, guest.OutDir+"/"+f)
	}
	return fs
}

// Run boots a guest, runs the agent with the policy there, plays the
// scenario and returns what was recorded. A returned Result may be non-nil
// together with an error, so the console and logs of a failed run are
// available.
func Run(ctx context.Context, c Config) (*Result, error) {
	if c.Scenario == nil {
		return nil, errors.New("tetragonvm: no scenario")
	}
	if len(c.Policy) == 0 {
		return nil, errors.New("tetragonvm: no policy")
	}
	if err := c.Scenario.Validate(); err != nil {
		return nil, err
	}
	if c.Arch != "" && c.Arch != "amd64" && c.Arch != "arm64" {
		return nil, fmt.Errorf("tetragonvm: unknown architecture %q (want amd64 or arm64)", c.Arch)
	}
	arch := c.Arch
	if arch == "" {
		arch = "amd64"
	}
	rel, err := FindReleaseFor(c.Release, arch)
	if err != nil {
		return nil, err
	}
	install := c.Install
	if install == nil {
		cache := c.ReleaseCache
		if cache == "" {
			if cache, err = CacheDir(); err != nil {
				return nil, err
			}
		}
		if install, err = (&Fetcher{}).Fetch(ctx, rel, cache); err != nil {
			return nil, err
		}
	}
	meta := Meta{Arch: arch, Release: rel.Tag, ReleaseDigest: rel.Digest}
	vmlinuz := c.KernelImage
	if c.Distro != "" {
		if vmlinuz, err = c.distroKernel(arch, &meta); err != nil {
			return nil, err
		}
	}
	if vmlinuz == "" {
		if vmlinuz, err = c.fetchKernel(ctx, arch, &meta); err != nil {
			return nil, err
		}
	}

	stage, err := os.MkdirTemp("", "tetragonvm-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	bins := c.Binaries
	if bins == nil {
		if bins, err = BuildFor(ctx, arch, c.ModuleDir, filepath.Join(stage, "bin")); err != nil {
			return nil, err
		}
	}
	mounts, err := c.stage(filepath.Join(stage, "root"), install, bins)
	if err != nil {
		return nil, err
	}

	timeout := c.Timeout
	if timeout == 0 {
		timeout = 10 * time.Minute
	}
	mem := c.Memory
	if mem == "" {
		mem = "3G"
	}
	var console bytes.Buffer
	var live io.Writer = &console
	if c.Console != nil {
		live = io.MultiWriter(&console, c.Console)
	}
	out, err := vmrun.Run(ctx, vmrun.Config{
		Arch:       arch,
		QEMU:       c.QEMU,
		Kernel:     vmlinuz,
		InitBinary: bins.Init,
		TestBinary: bins.Driver,
		Data:       mounts,
		Files:      stagedFiles(),
		Memory:     mem,
		CPUs:       c.CPUs,
		Accel:      c.Accel,
		Timeout:    timeout,
		Console:    live,
	})
	res := &Result{Console: console.String(), Meta: meta}
	if out != nil {
		res.Meta.Accel = out.Accel
		res.Meta.BootSeconds = out.Boot.Seconds()
		res.Meta.TotalSeconds = out.Total.Seconds()
	}
	if err != nil {
		return res, err
	}
	if out.TimedOut {
		return res, fmt.Errorf("tetragonvm: VM run timed out after %s", timeout)
	}
	cons := out.Console
	if !cons.Exited {
		return res, fmt.Errorf("tetragonvm: guest never reported an exit (started=%v): %s", cons.Started, out.QEMUStderr)
	}
	res.Meta.KernelRelease = cons.Release
	res.Meta.GuestExit = cons.ExitCode
	file := func(name string) []byte { return cons.Files[guest.OutDir+"/"+name] }
	res.ExportRaw = file(guest.ExportFile)
	res.AgentLog = string(file(guest.AgentLogFile))
	res.Help = string(file(guest.HelpFile))
	res.Meta.LSM = strings.TrimSpace(string(file(guest.LSMFile)))
	res.Meta.AgentFeatures = agentFeatures(res.AgentLog)
	if raw := file(guest.OutcomesFile); raw != nil {
		if res.Outcomes, err = scenario.ReadOutcomes(raw); err != nil {
			return res, err
		}
		res.Meta.AgentArgv = res.Outcomes.Tetragon.Argv
		res.Meta.AgentStartSeconds = res.Outcomes.Tetragon.StartSeconds
	}
	if res.Export, err = ReadExport(bytes.NewReader(res.ExportRaw)); err != nil {
		return res, fmt.Errorf("tetragonvm: export: %w", err)
	}
	switch {
	case res.Outcomes == nil:
		return res, fmt.Errorf("tetragonvm: guest wrote no outcomes (exit %d %s)", cons.ExitCode, cons.ExitMessage)
	case res.Outcomes.Error != "":
		return res, fmt.Errorf("tetragonvm: guest driver: %s", res.Outcomes.Error)
	}
	return res, nil
}

// distroKernel returns the image of the distro kernel c names.
func (c Config) distroKernel(arch string, meta *Meta) (string, error) {
	switch {
	case c.KernelImage != "":
		return "", errors.New("tetragonvm: Distro and KernelImage are both set")
	case arch != "amd64":
		return "", fmt.Errorf("tetragonvm: the distro kernels are for amd64, not %s", arch)
	}
	m, err := distro.Embedded()
	if err != nil {
		return "", err
	}
	es := m.Profile(c.Distro)
	if len(es) == 0 {
		return "", fmt.Errorf("tetragonvm: no distro kernel %q in the manifest", c.Distro)
	}
	cache := c.DistroCache
	if cache == "" {
		cache = os.Getenv("LOADCHECK_CACHE")
	}
	if cache == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return "", err
		}
		cache = filepath.Join(base, "bpf-loadcheck")
	}
	img := filepath.Join(distro.KernelDir(cache, es[0].SHA256), distro.KernelImageFile)
	if _, err := os.Stat(img); err != nil {
		return "", fmt.Errorf("tetragonvm: %w: run \"bpf-distro fetch %s\"", err, c.Distro)
	}
	meta.KernelProfile, meta.KernelPackage, meta.KernelPackageDigest = c.Distro, es[0].Package, "sha256:"+es[0].SHA256
	return img, nil
}

var (
	featuresRE = regexp.MustCompile(`BPF detected features: ([^"\n]*)`)
	featureRE  = regexp.MustCompile(`([a-z0-9_]+): ([a-z0-9]+)`)
)

// agentFeatures reads the line in the agent's log with the features it
// detected; nil when there is none.
func agentFeatures(log string) map[string]string {
	line := featuresRE.FindStringSubmatch(log)
	if line == nil {
		return nil
	}
	fs := map[string]string{}
	for _, f := range featureRE.FindAllStringSubmatch(line[1], -1) {
		fs[f[1]] = f[2]
	}
	return fs
}

// Recording returns the part of m that says what was recorded, without what
// differs from run to run: the timings and the accelerator.
func (m Meta) Recording() Meta {
	m.Accel, m.BootSeconds, m.TotalSeconds, m.AgentStartSeconds = "", 0, 0, 0
	return m
}

func (c Config) fetchKernel(ctx context.Context, arch string, meta *Meta) (string, error) {
	ks, err := vmrun.Kernels()
	if err != nil {
		return "", err
	}
	series := c.Kernel
	if series == "" {
		series = "6.12"
	}
	k, err := vmrun.Find(ks, series)
	if err != nil {
		return "", err
	}
	meta.KernelSeries, meta.KernelTag = k.Version, k.Tag
	cache := c.KernelCache
	if cache == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return "", err
		}
		cache = filepath.Join(base, "bpf", "vmrun")
	}
	return vmrun.NewRegistry().FetchKernel(ctx, k, arch, cache)
}

// stage lays out the guest files under root and returns the initramfs mounts.
func (c Config) stage(root string, in *Install, b *Binaries) ([]vmrun.Mount, error) {
	for _, p := range scenario.HelperPaths {
		if err := place(b.Helper, filepath.Join(root, filepath.FromSlash(p)), 0o755); err != nil {
			return nil, err
		}
	}
	if err := place(in.Binary, filepath.Join(root, filepath.FromSlash(guest.TetragonPath)), 0o755); err != nil {
		return nil, err
	}
	cfg := c.Agent
	cfg.ExtraArgs = append(slices.Clone(cfg.ExtraArgs), c.Scenario.AgentArgs...)
	cfgJSON, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	scJSON, err := c.Scenario.JSON()
	if err != nil {
		return nil, err
	}
	for p, data := range map[string][]byte{
		guest.ConfigPath:   cfgJSON,
		guest.ScenarioPath: scJSON,
		guest.PolicyPath:   c.Policy,
	} {
		dst := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			return nil, err
		}
	}
	// One mount per top-level directory; the BPF objects come straight from
	// the cache.
	var mounts []vmrun.Mount
	for _, top := range topDirs(append(slices.Clone(scenario.HelperPaths), guest.TetragonPath, guest.ConfigPath)) {
		mounts = append(mounts, vmrun.Mount{Host: filepath.Join(root, top), Guest: "/" + top})
	}
	mounts = append(mounts, vmrun.Mount{Host: in.BPFDir, Guest: strings.TrimSuffix(guest.BPFLib, "/")})
	return mounts, nil
}

// topDirs returns the distinct first path elements of the guest paths, in
// order.
func topDirs(paths []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range paths {
		top, _, _ := strings.Cut(strings.TrimPrefix(path.Clean(p), "/"), "/")
		if !seen[top] {
			seen[top] = true
			out = append(out, top)
		}
	}
	return out
}

// place hard-links src to dst, or copies it where that fails.
func place(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	_ = os.Remove(dst)
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	return writeFile(dst, in, mode)
}
