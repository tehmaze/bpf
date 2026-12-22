package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/harness/distro"
	"github.com/tehmaze/bpf/internal/harness/profilediff"
	"github.com/tehmaze/bpf/internal/harness/rootdir"
	"github.com/tehmaze/bpf/internal/harness/vmrun"
	"github.com/tehmaze/bpf/kernel"
)

// Where the guest program writes what it finds.
const (
	guestProbeSet    = "/tmp/probe.json"
	guestProbeReport = "/tmp/probe-report.json"
)

// runVM and fetchMainline are replaced by tests.
var (
	runVM = vmrun.Run

	fetchMainline = func(ctx context.Context, k vmrun.Kernel, arch, cache string) (string, error) {
		return newRegistry().FetchKernel(ctx, k, arch, cache)
	}
)

const profileUsage = `usage: bpf-loadcheck profile <command> [flags]

commands:
  generate  boot the kernel of each profile, probe it and write the profile JSON
  show      print a profile: its identity, userspace and how it differs from its mainline base
  diff      print what two profiles, or two directories of profiles, answer differently
  aliases   make the aliases of the profile files in a directory follow the manifest
  table     print the Markdown table of the profiles, from the backports list

Run "bpf-loadcheck profile <command> -h" for the flags of a command.
`

// cmdProfile is "bpf-loadcheck profile".
func cmdProfile(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, profileUsage)
		return exitUsage
	}
	switch args[0] {
	case "generate":
		return cmdProfileGenerate(ctx, args[1:], stdout, stderr)
	case "show":
		return cmdProfileShow(args[1:], stdout, stderr)
	case "diff":
		return cmdProfileDiff(args[1:], stdout, stderr)
	case "aliases":
		return cmdProfileAliases(args[1:], stdout, stderr)
	case "table":
		return cmdProfileTable(args[1:], stdout, stderr)
	case "-h", "-help", "--help", "help":
		_, _ = fmt.Fprint(stdout, profileUsage)
		return exitOK
	}
	_, _ = fmt.Fprintf(stderr, "bpf-loadcheck profile: unknown command %q\n\n%s", args[0], profileUsage)
	return exitUsage
}

// --- generate ---------------------------------------------------------------

type genOpts struct {
	cache      string
	out        string
	cross      string
	work       string
	manifest   string
	kernelFile string
	userspace  string
	mainline   bool
	initBinary string
	probeBin   string
	qemu       string
	mem        string
	cpus       int
	accel      string
	syscalls   string
	timeout    time.Duration
	jobs       int
	names      []string

	// guests are the guest programs by architecture.
	guests map[string]guestPrograms
}

// guestPrograms are the paths of the guest init and of the probe.
type guestPrograms struct{ init, probe string }

// buildGuests fills in guests for the architectures of the targets: the
// binaries the flags name, else ones built in dir from the harness module at
// harness.
func (o *genOpts) buildGuests(ctx context.Context, harness, dir string, targets []target) error {
	o.guests = map[string]guestPrograms{}
	for _, t := range targets {
		if _, ok := o.guests[t.arch]; ok {
			continue
		}
		g := guestPrograms{init: o.initBinary, probe: o.probeBin}
		for _, b := range []struct {
			dest *string
			pkg  string
		}{{&g.init, "github.com/tehmaze/bpf/internal/harness/cmd/bpf-loadcheck-init"}, {&g.probe, "github.com/tehmaze/bpf/internal/harness/cmd/bpf-loadcheck-probe"}} {
			if *b.dest != "" {
				continue
			}
			*b.dest = filepath.Join(dir, filepath.Base(b.pkg)+"-"+t.arch)
			if err := buildGuest(ctx, harness, t.arch, *b.dest, b.pkg); err != nil {
				return err
			}
		}
		o.guests[t.arch] = g
	}
	return nil
}

func cmdProfileGenerate(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	o := &genOpts{}
	fs := newFlagSet("profile generate", stderr)
	cache, _ := os.UserCacheDir()
	fs.StringVar(&o.cache, "cache", filepath.Join(cache, "bpf-loadcheck"), "cache directory of bpf-distro (distro kernels) and of bpf-loadcheck run (mainline kernels)")
	fs.StringVar(&o.out, "out", "kernel/profiles", "directory the profiles are written to")
	fs.StringVar(&o.cross, "cross-out", "kernel/testdata/crosscheck", "directory the cross-check builds (a profile with a /suffix, such as rhel-9.4/rocky) are written to")
	fs.StringVar(&o.work, "work", "build/profiles", "directory for console logs and probe reports")
	fs.StringVar(&o.manifest, "manifest", "", "kernels.txt of distro kernels (default: the one compiled in)")
	fs.StringVar(&o.kernelFile, "kernels", "", "kernels file of the mainline kernels (default: the one compiled in)")
	fs.StringVar(&o.userspace, "userspace", "", "JSON from \"bpf-distro userspace\" with the userspace versions of the profiles")
	fs.BoolVar(&o.mainline, "mainline", false, "generate the mainline-<series> and mainline-<series>-arm64 profiles of the pinned mainline kernels instead of the distro profiles")
	fs.StringVar(&o.initBinary, "init-binary", "", "guest init binary (default: built from cmd/bpf-loadcheck-init)")
	fs.StringVar(&o.probeBin, "probe-binary", "", "guest probe binary (default: built from cmd/bpf-loadcheck-probe)")
	fs.StringVar(&o.qemu, "qemu", "", "qemu-system-x86_64 or qemu-system-aarch64 binary (default: the one for the kernel, from PATH)")
	fs.StringVar(&o.mem, "mem", "2G", "guest memory")
	fs.IntVar(&o.cpus, "cpus", 2, "guest CPUs")
	fs.StringVar(&o.accel, "accel", "auto", "accelerator: auto, kvm, hvf or tcg")
	fs.StringVar(&o.syscalls, "syscalls", "tracefs", "how the probe tells system calls: tracefs, kallsyms or execute (the VM is disposable)")
	fs.DurationVar(&o.timeout, "timeout", 45*time.Minute, "limit per kernel, boot included")
	fs.IntVar(&o.jobs, "j", 1, "kernels to run at once")
	root := rootdir.Flag(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if err := rootdir.Check(*root); err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	for _, p := range []*string{&o.out, &o.cross, &o.manifest, &o.kernelFile} {
		*p = rootdir.Join(*root, *p)
	}
	o.names = fs.Args()
	if o.jobs < 1 {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck profile generate: -j must be at least 1")
		return exitUsage
	}
	targets, err := o.targets()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	if err := os.MkdirAll(o.work, 0o755); err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	dir, err := os.MkdirTemp("", "bpf-loadcheck-profile-")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := o.buildGuests(ctx, rootdir.Harness(*root), dir, targets); err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}

	var (
		mu     sync.Mutex
		wg     sync.WaitGroup
		failed int
		sem    = make(chan struct{}, o.jobs)
	)
	for _, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			path, err := o.generate(ctx, t)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed++
				_, _ = fmt.Fprintf(stderr, "bpf-loadcheck: %s: %v\n", t.name, err)
				return
			}
			_, _ = fmt.Fprintf(stdout, "%-20s %s\n", t.name, path)
		}()
	}
	wg.Wait()
	if failed > 0 {
		_, _ = fmt.Fprintf(stderr, "bpf-loadcheck: %d of %d profile(s) failed\n", failed, len(targets))
		return exitFindings
	}
	if !o.mainline {
		// A new newest minor release takes the alias of the one before it.
		if m, err := loadManifest(o.manifest); err == nil {
			if _, err := reconcileAliases(o.out, m.Profiles()); err != nil {
				_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
				return exitFindings
			}
		}
	}
	return exitOK
}

// buildGuest cross-compiles a guest program of the harness module. The go
// command runs in dir, the harness module's directory (see [rootdir.Harness]).
func buildGuest(ctx context.Context, dir, arch, dest, pkg string) error {
	if abs, err := filepath.Abs(dest); err == nil {
		dest = abs
	}
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", dest, pkg)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("build %s (run from the repository or the harness module, or pass -init-binary and -probe-binary): %w\n%s", pkg, err, out)
	}
	return nil
}

// target is one kernel to probe and what the profile is made of.
type target struct {
	name    string
	arch    string // a GOARCH value
	vmlinuz string
	release string // from the cache, "" for a mainline kernel
	out     string // directory

	// For a distro profile.
	entry   *distro.Entry
	config  distro.Config
	aliases []string
	us      distro.Userspace

	// For a mainline profile.
	kernel *vmrun.Kernel
}

// targets resolves the names to kernels in the cache.
func (o *genOpts) targets() ([]target, error) {
	if o.mainline {
		return o.mainlineTargets()
	}
	m, err := loadManifest(o.manifest)
	if err != nil {
		return nil, err
	}
	names := o.names
	if len(names) == 0 {
		names = m.Profiles()
	}
	var us map[string]distro.Userspace
	if o.userspace == "" {
		return nil, errors.New("-userspace is required: run \"go run -C internal/harness ./cmd/bpf-distro userspace > userspace.json\"")
	}
	raw, err := os.ReadFile(o.userspace)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &us); err != nil {
		return nil, fmt.Errorf("%s: %w", o.userspace, err)
	}
	var out []target
	for _, name := range names {
		es := m.Profile(name)
		if len(es) == 0 {
			return nil, fmt.Errorf("no profile %q (have %s)", name, strings.Join(m.Profiles(), ", "))
		}
		u, ok := us[name]
		if !ok {
			return nil, fmt.Errorf("profile %s: %s has no userspace versions for it", name, o.userspace)
		}
		dir := distro.KernelDir(o.cache, es[0].SHA256)
		release, err := os.ReadFile(filepath.Join(dir, distro.KernelReleaseFile))
		if err != nil {
			return nil, fmt.Errorf("profile %s: kernel not in the cache %s: run \"go run -C internal/harness ./cmd/bpf-distro fetch %s\"", name, o.cache, name)
		}
		cfgRaw, err := os.ReadFile(filepath.Join(dir, distro.KernelConfigFile))
		if err != nil {
			return nil, fmt.Errorf("profile %s: %w", name, err)
		}
		cfg, err := distro.ParseConfig(bytes.NewReader(cfgRaw))
		if err != nil {
			return nil, fmt.Errorf("profile %s: config: %w", name, err)
		}
		t := target{
			name:    name,
			arch:    distro.ProfileArch(name),
			vmlinuz: filepath.Join(dir, distro.KernelImageFile),
			release: strings.TrimSpace(string(release)),
			out:     o.out,
			entry:   &es[0],
			config:  cfg,
			aliases: aliasesFor(name, m.Profiles()),
			us:      u,
		}
		if strings.Contains(name, "/") {
			t.out = o.cross
		}
		out = append(out, t)
	}
	return out, nil
}

func (o *genOpts) mainlineTargets() ([]target, error) {
	ks, err := loadKernels(o.kernelFile)
	if err != nil {
		return nil, err
	}
	names := o.names
	if len(names) == 0 {
		names = vmrun.ProfileNames(ks)
	}
	var out []target
	for _, n := range names {
		series := strings.TrimPrefix(n, "mainline-")
		name, arch := "mainline-"+series, distro.ProfileArch(series)
		k, err := vmrun.Find(ks, distro.TrimArch(series))
		if err != nil {
			return nil, err
		}
		vmlinuz, err := fetchMainline(context.Background(), k, arch, o.cache)
		if err != nil {
			return nil, fmt.Errorf("%s: fetch kernel: %w", name, err)
		}
		out = append(out, target{name: name, arch: arch, vmlinuz: vmlinuz, out: o.out, kernel: &k})
	}
	return out, nil
}

// loadManifest reads a kernels.txt, or the compiled-in manifest for "".
func loadManifest(file string) (*distro.Manifest, error) {
	if file == "" {
		return distroManifest()
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return distro.ParseManifest(string(raw))
}

// generate probes one kernel and writes its profile; it returns the path.
func (o *genOpts) generate(ctx context.Context, t target) (string, error) {
	logName := strings.ReplaceAll(t.name, "/", "-")
	cfg := vmrun.Config{
		Arch:       t.arch,
		QEMU:       o.qemu,
		Kernel:     t.vmlinuz,
		InitBinary: o.guests[t.arch].init,
		TestBinary: o.guests[t.arch].probe,
		Args:       []string{"-o", guestProbeSet, "-report", guestProbeReport, "-syscalls", o.syscalls, "-v"},
		Env:        guestEnv(nil),
		Files:      []string{guestProbeSet, guestProbeReport},
		Memory:     o.mem,
		CPUs:       o.cpus,
		Accel:      o.accel,
		Timeout:    o.timeout,
		LogPath:    filepath.Join(o.work, logName+".console.log"),
	}
	res, err := runVM(ctx, cfg)
	if err != nil {
		return "", err
	}
	con := res.Console
	switch {
	case res.TimedOut:
		return "", fmt.Errorf("timed out after %s (see %s)", o.timeout, cfg.LogPath)
	case con == nil || !con.Started:
		return "", fmt.Errorf("the guest init never reported (see %s)", cfg.LogPath)
	case !con.Exited || con.ExitCode != 0:
		return "", fmt.Errorf("the probe exited with %d %s (see %s)", con.ExitCode, con.ExitMessage, cfg.LogPath)
	case con.FileErrors[guestProbeSet] != "":
		return "", fmt.Errorf("probe set damaged: %s", con.FileErrors[guestProbeSet])
	case len(con.Files[guestProbeSet]) == 0:
		return "", errors.New("the probe wrote no set")
	}
	if t.release != "" && con.Release != t.release {
		return "", fmt.Errorf("the guest runs %q, the package says %q", con.Release, t.release)
	}
	if rep := con.Files[guestProbeReport]; len(rep) > 0 {
		_ = os.WriteFile(filepath.Join(o.work, logName+".report.json"), rep, 0o644)
	}
	raw, err := assemble(t, con.Files[guestProbeSet], con.Release)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(t.out, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(t.out, logName+".json")
	return path, os.WriteFile(path, raw, 0o644)
}

// assemble puts the identity of the profile on what the probe measured: its
// name, distribution, kernel package, userspace and configuration. It returns
// the canonical JSON of the result.
func assemble(t target, probed []byte, release string) ([]byte, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(probed, &doc); err != nil {
		return nil, fmt.Errorf("probe set: %w", err)
	}
	put := func(k string, v any) error {
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		doc[k] = raw
		return nil
	}
	base, err := baseVersion(release)
	if err != nil {
		return nil, err
	}
	type kernel struct {
		Version  string `json:"version"`
		Mainline bool   `json:"mainline"`
		Release  string `json:"release"`
		Package  string `json:"package"`
		SHA256   string `json:"sha256"`
		URL      string `json:"url"`
	}
	type dist struct {
		ID      string `json:"id"`
		Version string `json:"version"`
		Flavor  string `json:"flavor"`
		Build   string `json:"build"`
	}
	var (
		d    dist
		k    = kernel{Version: base.String(), Release: release}
		cfg  = map[string]string{}
		us   = distro.Userspace{}
		alis = t.aliases
	)
	if t.kernel != nil {
		d = dist{ID: "mainline", Version: t.kernel.Version}
		k.Package = "ci-kernels:" + t.kernel.Tag
		k.SHA256 = strings.TrimPrefix(t.kernel.Digest, "sha256:")
		k.URL = "oci://" + vmrun.Image + "@" + t.kernel.Digest
	} else {
		dd := describe(t.name, t.entry.Source)
		d = dist(dd)
		k.Package = distro.PackageFile(t.entry.URL)
		k.SHA256 = t.entry.SHA256
		k.URL = t.entry.URL
		cfg = distro.Facts(t.config)
		us = t.us
	}
	if alis == nil {
		alis = []string{}
	}
	for key, v := range map[string]any{
		"name":      t.name,
		"aliases":   alis,
		"distro":    d,
		"kernel":    k,
		"userspace": us,
		"config":    cfg,
	} {
		if err := put(key, v); err != nil {
			return nil, err
		}
	}
	out, err := canonical(doc)
	if err != nil {
		return nil, fmt.Errorf("assembled set: %w", err)
	}
	return out, nil
}

var releaseBase = regexp.MustCompile(`^(\d+)\.(\d+)`)

// baseVersion returns the mainline release a kernel release string starts
// with: 5.14 for 5.14.0-427.42.1.el9_4.x86_64.
func baseVersion(release string) (bpf.KernelVersion, error) {
	m := releaseBase.FindStringSubmatch(release)
	if m == nil {
		return bpf.KernelVersion{}, fmt.Errorf("cannot read a kernel version from release %q", release)
	}
	maj, _ := strconv.ParseUint(m[1], 10, 16)
	minor, _ := strconv.ParseUint(m[2], 10, 16)
	return bpf.KernelVersion{Major: uint16(maj), Minor: uint16(minor)}, nil
}

// describe derives the distribution of a profile from its name and the
// source of its kernel package: "rhel-9.4", "oracle-9-uek8", "ubuntu-24.04-hwe".
func describe(name, source string) kernel.Distro {
	base, suffix, _ := strings.Cut(distro.TrimArch(name), "/")
	var d kernel.Distro
	switch {
	case strings.HasPrefix(base, "centos-stream-"):
		d = kernel.Distro{ID: "centos-stream", Version: strings.TrimPrefix(base, "centos-stream-")}
	case strings.HasPrefix(base, "oracle-"):
		d = kernel.Distro{ID: "oracle"}
		d.Version, d.Flavor, _ = strings.Cut(strings.TrimPrefix(base, "oracle-"), "-")
	default:
		id, rest, _ := strings.Cut(base, "-")
		d = kernel.Distro{ID: id}
		d.Version, d.Flavor, _ = strings.Cut(rest, "-")
	}
	switch {
	case suffix != "":
		d.Build = suffix
	case source == "almalinux":
		d.Build = source
	}
	return d
}

// aliasesFor returns the other names of a profile: the newest minor release of
// each RHEL major has the major's name ("rhel-9").
func aliasesFor(name string, all []string) []string {
	major, minor, ok := rhelVersion(name)
	if !ok {
		return nil
	}
	for _, other := range all {
		if m, n, ok := rhelVersion(other); ok && m == major && n > minor {
			return nil
		}
	}
	return []string{"rhel-" + strconv.Itoa(major)}
}

// rhelVersion parses "rhel-9.4", not a cross-check build.
func rhelVersion(name string) (major, minor int, ok bool) {
	rest, found := strings.CutPrefix(name, "rhel-")
	if !found || strings.Contains(rest, "/") {
		return 0, 0, false
	}
	a, b, found := strings.Cut(rest, ".")
	if !found {
		return 0, 0, false
	}
	major, err1 := strconv.Atoi(a)
	minor, err2 := strconv.Atoi(b)
	return major, minor, err1 == nil && err2 == nil
}

// --- aliases ----------------------------------------------------------------

func cmdProfileAliases(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("profile aliases", stderr)
	root := rootdir.Flag(fs)
	dir := fs.String("dir", "kernel/profiles", "directory of profile files")
	manifest := fs.String("manifest", "", "kernels.txt (default: the one compiled in)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if err := rootdir.Check(*root); err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	*dir, *manifest = rootdir.Join(*root, *dir), rootdir.Join(*root, *manifest)
	m, err := loadManifest(*manifest)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	changed, err := reconcileAliases(*dir, m.Profiles())
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitFindings
	}
	for _, f := range changed {
		_, _ = fmt.Fprintln(stdout, f)
	}
	return exitOK
}

// reconcileAliases rewrites the profile files of dir whose aliases differ from
// what aliasesFor says for the manifest's profiles. It returns the files it
// rewrote.
func reconcileAliases(dir string, all []string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	var changed []string
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		var name string
		var have []string
		if err := json.Unmarshal(doc["name"], &name); err != nil {
			return nil, fmt.Errorf("%s: name: %w", f, err)
		}
		if err := json.Unmarshal(doc["aliases"], &have); err != nil {
			return nil, fmt.Errorf("%s: aliases: %w", f, err)
		}
		want := aliasesFor(name, all)
		if slices.Equal(have, want) || len(have) == 0 && len(want) == 0 {
			continue
		}
		if want == nil {
			want = []string{}
		}
		list, _ := json.Marshal(want)
		doc["aliases"] = list
		out, err := canonical(doc)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if err := os.WriteFile(f, out, 0o644); err != nil {
			return nil, err
		}
		changed = append(changed, f)
	}
	return changed, nil
}

// canonical decodes a profile document into a set and encodes it again in the
// form the profile files have.
func canonical(doc map[string]json.RawMessage) ([]byte, error) {
	norm, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var s kernel.Set
	if err := s.UnmarshalJSON(norm); err != nil {
		return nil, err
	}
	out, err := s.MarshalJSON()
	if err != nil {
		return nil, err
	}
	return append(bytes.TrimRight(out, "\n"), '\n'), nil
}

// --- show -------------------------------------------------------------------

func cmdProfileShow(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("profile show", stderr)
	asJSON := fs.Bool("json", false, "print the profile JSON as committed")
	dir := fs.String("dir", "", "read profiles from this directory instead of the compiled-in ones")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: bpf-loadcheck profile show [-json] [-dir dir] NAME")
		return exitUsage
	}
	s, err := loadProfile(fs.Arg(0), *dir)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	if *asJSON {
		raw, err := s.MarshalJSON()
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
			return exitUsage
		}
		_, _ = fmt.Fprintf(stdout, "%s\n", bytes.TrimRight(raw, "\n"))
		return exitOK
	}
	writeProfileSummary(stdout, s)
	return exitOK
}

// loadProfile reads a profile by name, from dir when given, else from the
// compiled-in profiles; a name ending in .json is a file.
func loadProfile(name, dir string) (*kernel.Set, error) {
	var raw []byte
	var err error
	switch {
	case strings.HasSuffix(name, ".json"):
		raw, err = os.ReadFile(name)
	case dir != "":
		raw, err = os.ReadFile(filepath.Join(dir, strings.ReplaceAll(name, "/", "-")+".json"))
	default:
		return kernel.Profile(name)
	}
	if err != nil {
		return nil, err
	}
	s := new(kernel.Set)
	if err := s.UnmarshalJSON(raw); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return s, nil
}

func writeProfileSummary(w io.Writer, s *kernel.Set) {
	d, p, u := s.Distro(), s.Package(), s.Userspace()
	_, _ = fmt.Fprintf(w, "profile   %s", s.Name())
	if a := s.Aliases(); len(a) > 0 {
		_, _ = fmt.Fprintf(w, " (also %s)", strings.Join(a, ", "))
	}
	_, _ = fmt.Fprintf(w, "\ndistro    %s %s %s %s\n", d.ID, d.Version, d.Flavor, d.Build)
	_, _ = fmt.Fprintf(w, "kernel    %s (mainline base %s)\npackage   %s\nsha256    %s\n", s.Release(), s.Kernel(), p.Name, p.SHA256)
	_, _ = fmt.Fprintf(w, "userspace systemd %s, libseccomp %s, runc %s, crun %s, default runtime %s\n", dash(u.Systemd), dash(u.Libseccomp), dash(u.Runc), dash(u.Crun), dash(u.DefaultRuntime))
	if base := kernel.Mainline(s.Kernel()); base != nil {
		_, _ = fmt.Fprintf(w, "\nagainst %s, on what both know:\n", base.Name())
		undecided := 0
		n := 0
		for _, c := range profilediff.Group(base.Diff(s)) {
			switch {
			case !c.Decided():
				undecided++
			case c.Backported():
				n++
				_, _ = fmt.Fprintf(w, "  + %s\n", c.Format(8))
			default:
				n++
				_, _ = fmt.Fprintf(w, "  - %s\n", c.Format(8))
			}
		}
		if n == 0 {
			_, _ = fmt.Fprintln(w, "  no difference")
		}
		if undecided > 0 {
			_, _ = fmt.Fprintf(w, "  (%d more features that one of the two does not know)\n", undecided)
		}
	}
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// --- diff -------------------------------------------------------------------

func cmdProfileDiff(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("profile diff", stderr)
	markdown := fs.Bool("markdown", false, "print Markdown, for the body of a pull request")
	limit := fs.Int("max", 0, "cut the output after this many bytes, at the end of a line (0: no limit); a pull request body may have 65,536 characters")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 2 {
		_, _ = fmt.Fprintln(stderr, "usage: bpf-loadcheck profile diff [-markdown] [-max n] A B\n  A and B are profile names, JSON files or directories of profile JSON files")
		return exitUsage
	}
	a, err := loadSide(fs.Arg(0))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	b, err := loadSide(fs.Arg(1))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	rep := diffSides(a, b)
	text := rep.text()
	if *markdown {
		text = rep.markdown()
	}
	if *limit > 0 {
		text = cutAtBoundary(text, *limit)
	}
	_, _ = io.WriteString(stdout, text)
	return exitOK
}

// side is one side of a diff: profiles by name.
type side map[string]*kernel.Set

// loadSide reads a directory of profiles, a file, or a compiled-in profile.
func loadSide(arg string) (side, error) {
	st, err := os.Stat(arg)
	switch {
	case err == nil && st.IsDir():
		files, err := filepath.Glob(filepath.Join(arg, "*.json"))
		if err != nil {
			return nil, err
		}
		out := side{}
		for _, f := range files {
			s, err := loadProfile(f, "")
			if err != nil {
				return nil, err
			}
			out[s.Name()] = s
		}
		return out, nil
	case err == nil:
		s, err := loadProfile(arg, "")
		if err != nil {
			return nil, err
		}
		return side{s.Name(): s}, nil
	}
	s, err := loadProfile(arg, "")
	if err != nil {
		return nil, err
	}
	return side{s.Name(): s}, nil
}

// profileChange is what changed in one profile.
type profileChange struct {
	name     string
	added    bool
	removed  bool
	meta     []string
	features []profilediff.Change
}

type diffReport struct {
	changes []profileChange
}

// diffSides compares two sets of profiles by name.
func diffSides(a, b side) diffReport {
	names := map[string]bool{}
	for n := range a {
		names[n] = true
	}
	for n := range b {
		names[n] = true
	}
	var sorted []string
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	var rep diffReport
	// With one profile on each side, they are compared whatever their names.
	if len(a) == 1 && len(b) == 1 {
		for _, x := range a {
			for _, y := range b {
				if x.Name() != y.Name() {
					if c := compareSets(x.Name()+" -> "+y.Name(), x, y); c != nil {
						rep.changes = append(rep.changes, *c)
					}
					return rep
				}
			}
		}
	}
	for _, n := range sorted {
		x, y := a[n], b[n]
		switch {
		case x == nil:
			rep.changes = append(rep.changes, profileChange{name: n, added: true, meta: []string{"kernel " + y.Release()}})
		case y == nil:
			rep.changes = append(rep.changes, profileChange{name: n, removed: true})
		default:
			if c := compareSets(n, x, y); c != nil {
				rep.changes = append(rep.changes, *c)
			}
		}
	}
	return rep
}

// compareSets returns nil for two sets that are the same.
func compareSets(name string, x, y *kernel.Set) *profileChange {
	c := profileChange{name: name}
	if x.Release() != y.Release() {
		c.meta = append(c.meta, fmt.Sprintf("kernel %s -> %s", dash(x.Release()), dash(y.Release())))
	}
	if x.Package().Name != y.Package().Name {
		c.meta = append(c.meta, fmt.Sprintf("package %s -> %s", dash(x.Package().Name), dash(y.Package().Name)))
	}
	xu, yu := x.Userspace(), y.Userspace()
	for _, p := range []struct{ what, a, b string }{
		{"systemd", xu.Systemd, yu.Systemd},
		{"libseccomp", xu.Libseccomp, yu.Libseccomp},
		{"runc", xu.Runc, yu.Runc},
		{"crun", xu.Crun, yu.Crun},
		{"default runtime", xu.DefaultRuntime, yu.DefaultRuntime},
	} {
		if p.a != p.b {
			c.meta = append(c.meta, fmt.Sprintf("%s %s -> %s", p.what, dash(p.a), dash(p.b)))
		}
	}
	for _, opt := range distro.FactOptions() {
		xv, _ := x.Config(opt)
		yv, _ := y.Config(opt)
		if xv != yv {
			c.meta = append(c.meta, fmt.Sprintf("config %s: %s -> %s", opt, dash(xv), dash(yv)))
		}
	}
	c.features = profilediff.Group(x.Diff(y))
	if len(c.meta) == 0 && len(c.features) == 0 {
		return nil
	}
	return &c
}

func (r diffReport) empty() bool { return len(r.changes) == 0 }

func (r diffReport) text() string {
	if r.empty() {
		return "no differences\n"
	}
	var b strings.Builder
	for _, c := range r.changes {
		switch {
		case c.added:
			fmt.Fprintf(&b, "%s: new profile (%s)\n", c.name, strings.Join(c.meta, ", "))
		case c.removed:
			fmt.Fprintf(&b, "%s: profile removed\n", c.name)
		default:
			fmt.Fprintf(&b, "%s:\n", c.name)
			for _, m := range c.meta {
				fmt.Fprintf(&b, "  %s\n", m)
			}
			for _, f := range c.features {
				fmt.Fprintf(&b, "  %s\n", f.Format(8))
			}
		}
	}
	return b.String()
}

// markdown renders the report as a table of the changed profiles followed by
// one section per profile.
func (r diffReport) markdown() string {
	if r.empty() {
		return "No profile changed.\n"
	}
	var b strings.Builder
	b.WriteString("| Profile | Kernel package | Changes |\n|---|---|---|\n")
	for _, c := range r.changes {
		pkg := "unchanged"
		for _, m := range c.meta {
			if rest, ok := strings.CutPrefix(m, "package "); ok {
				pkg = "`" + rest + "`"
			}
		}
		switch {
		case c.added:
			pkg = "new"
		case c.removed:
			pkg = "removed"
		}
		fmt.Fprintf(&b, "| `%s` | %s | %d |\n", c.name, strings.ReplaceAll(pkg, "->", "to"), len(c.meta)+len(c.features))
	}
	for _, c := range r.changes {
		fmt.Fprintf(&b, "\n### `%s`\n\n", c.name)
		switch {
		case c.added:
			fmt.Fprintf(&b, "New profile: %s.\n", strings.Join(c.meta, ", "))
			continue
		case c.removed:
			b.WriteString("Profile removed.\n")
			continue
		}
		for _, m := range c.meta {
			fmt.Fprintf(&b, "- %s\n", m)
		}
		for _, f := range c.features {
			fmt.Fprintf(&b, "- %s\n", f.Format(8))
		}
	}
	return b.String()
}

// cutAtBoundary cuts text to at most n bytes at the end of a line and says so.
func cutAtBoundary(text string, n int) string {
	if len(text) <= n {
		return text
	}
	const note = "\n\n_The diff is cut here; the full diff is attached to the workflow run._\n"
	cut := text[:max(0, n-len(note))]
	if i := strings.LastIndexByte(cut, '\n'); i >= 0 {
		cut = cut[:i]
	}
	return cut + note
}

// --- table ------------------------------------------------------------------

func cmdProfileTable(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("profile table", stderr)
	root := rootdir.Flag(fs)
	backports := fs.String("backports", "kernel/testdata/backports.txt", "the backports list written by the profile test")
	write := fs.String("write", "", "rewrite the table between the "+tableBegin+" and "+tableEnd+" markers of this Markdown file instead of printing it")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if err := rootdir.Check(*root); err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	*backports, *write = rootdir.Join(*root, *backports), rootdir.Join(*root, *write)
	raw, err := os.ReadFile(*backports)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	counts, err := parseBackports(string(raw))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	table := profileTable(kernel.Profiles(), counts)
	if *write == "" {
		_, _ = io.WriteString(stdout, table)
		return exitOK
	}
	doc, err := os.ReadFile(*write)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
		return exitUsage
	}
	out, err := replaceTable(string(doc), table)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "bpf-loadcheck: %s: %v\n", *write, err)
		return exitUsage
	}
	if out != string(doc) {
		if err := os.WriteFile(*write, []byte(out), 0o644); err != nil {
			_, _ = fmt.Fprintln(stderr, "bpf-loadcheck:", err)
			return exitUsage
		}
	}
	return exitOK
}

// The markers of the generated table in docs/profiles.md.
const (
	tableBegin = "<!-- profiles:begin -->"
	tableEnd   = "<!-- profiles:end -->"
)

// replaceTable puts the table between the markers of a document.
func replaceTable(doc, table string) (string, error) {
	i := strings.Index(doc, tableBegin)
	j := strings.Index(doc, tableEnd)
	if i < 0 || j < i {
		return "", fmt.Errorf("needs %s and then %s", tableBegin, tableEnd)
	}
	return doc[:i+len(tableBegin)] + "\n\n" + table + "\n" + doc[j:], nil
}

// backportCount is the summary line of a profile in backports.txt.
type backportCount struct {
	Base      string
	Backports int
	Missing   int
}

// parseBackports reads the "# profile: base, N backported, M missing" lines
// of backports.txt.
func parseBackports(text string) (map[string]backportCount, error) {
	out := map[string]backportCount{}
	for line := range strings.SplitSeq(text, "\n") {
		rest, ok := strings.CutPrefix(line, "## ")
		if !ok {
			continue
		}
		var name, base string
		var bp, miss int
		if _, err := fmt.Sscanf(strings.ReplaceAll(rest, ",", ""), "%s base %s backported %d missing %d", &name, &base, &bp, &miss); err != nil {
			return nil, fmt.Errorf("backports.txt: %q: %w", line, err)
		}
		out[name] = backportCount{Base: base, Backports: bp, Missing: miss}
	}
	if len(out) == 0 {
		return nil, errors.New("backports.txt has no profile summary")
	}
	return out, nil
}

// profileTable renders the Markdown table of docs/profiles.md.
func profileTable(infos []kernel.ProfileInfo, counts map[string]backportCount) string {
	var b strings.Builder
	b.WriteString("| Profile | Aliases | Kernel | Base | Backported | Missing |\n|---|---|---|---|---|---|\n")
	for _, p := range infos {
		if p.Distro == "mainline" {
			continue // the baseline of the other rows
		}
		c, ok := counts[p.Name]
		base, bp, miss := "", "", ""
		if ok {
			base, bp, miss = c.Base, strconv.Itoa(c.Backports), strconv.Itoa(c.Missing)
		}
		alias := ""
		if len(p.Aliases) > 0 {
			alias = "`" + strings.Join(p.Aliases, "`, `") + "`"
		}
		fmt.Fprintf(&b, "| `%s` | %s | `%s` | %s | %s | %s |\n", p.Name, alias, p.Release, base, bp, miss)
	}
	return b.String()
}
