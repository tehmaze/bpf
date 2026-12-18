package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/tehmaze/bpf/internal/harness/distro"
)

// common holds the flags every command takes.
type common struct {
	cache    string
	manifest string
}

func (e *env) flags(name string) (*flag.FlagSet, *common) {
	fs := flag.NewFlagSet("bpf-distro "+name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	c := &common{}
	fs.StringVar(&c.cache, "cache", defaultCache(), "cache directory ($LOADCHECK_CACHE)")
	fs.StringVar(&c.manifest, "manifest", "", "kernels.txt to use (default: internal/harness/distro/kernels.txt if found, else the compiled-in one)")
	return fs, c
}

func defaultCache() string {
	if d := os.Getenv("LOADCHECK_CACHE"); d != "" {
		return d
	}
	d, err := os.UserCacheDir()
	if err != nil {
		d = os.TempDir()
	}
	return filepath.Join(d, "bpf-loadcheck")
}

// loadManifest reads the manifest file, found from the repository root or from
// internal/harness (where go run -C internal/harness runs), or the compiled-in
// one. path is "" for the compiled-in one.
func (c *common) loadManifest() (m *distro.Manifest, path string, err error) {
	paths := []string{c.manifest}
	if c.manifest == "" {
		paths = []string{"internal/harness/distro/kernels.txt", "distro/kernels.txt"}
	}
	for _, p := range paths {
		raw, rerr := os.ReadFile(p)
		if rerr == nil {
			m, err = distro.ParseManifest(string(raw))
			return m, p, err
		}
		if c.manifest != "" {
			return nil, "", rerr
		}
	}
	m, err = distro.Embedded()
	return m, "", err
}

// pick returns the profiles to act on: the arguments, or all of them.
func pick(m *distro.Manifest, args []string) ([]string, error) {
	if len(args) == 0 {
		return m.Profiles(), nil
	}
	have := map[string]bool{}
	for _, p := range m.Profiles() {
		have[p] = true
	}
	for _, a := range args {
		if !have[a] {
			return nil, fmt.Errorf("no profile %q in the manifest", a)
		}
	}
	return args, nil
}

func (e *env) fail(err error) int {
	_, _ = fmt.Fprintln(e.stderr, "bpf-distro:", err)
	return exitUsage
}

func (e *env) cmdList(args []string) int {
	fs, c := e.flags("list")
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
	for _, p := range profiles {
		es := m.Profile(p)
		state := "not extracted"
		if rel, err := os.ReadFile(filepath.Join(distro.KernelDir(c.cache, es[0].SHA256), distro.KernelReleaseFile)); err == nil {
			state = "extracted " + strings.TrimSpace(string(rel))
		}
		_, _ = fmt.Fprintf(e.stdout, "%-20s %-10s %s  %s\n", p, es[0].Source, es[0].Package, state)
	}
	return exitOK
}

// cacheOnly is a [fetcher] that never goes to the network.
type cacheOnly struct{ cache string }

func (c cacheOnly) Fetch(_ context.Context, url, want string) (io.ReadCloser, error) {
	if want == "" {
		return nil, fmt.Errorf("%s: no hash to look up in the cache", url)
	}
	f, err := os.Open(distro.PackageFilePath(c.cache, want))
	if err != nil {
		return nil, fmt.Errorf("%s is not in the cache (run \"bpf-distro fetch\"): %w", url, err)
	}
	return f, nil
}

// cmdFetch downloads (when download is set), verifies and extracts profiles.
func (e *env) cmdFetch(ctx context.Context, args []string, download bool) int {
	name := "extract"
	if download {
		name = "fetch"
	}
	fs, c := e.flags(name)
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
	var f fetcher = cacheOnly{c.cache}
	if download {
		f = e.newFetcher(c.cache, e.stderr)
	}
	code := exitOK
	for _, p := range profiles {
		if err := e.extractProfile(ctx, f, c.cache, m.Profile(p)); err != nil {
			_, _ = fmt.Fprintf(e.stderr, "bpf-distro: %s: %v\n", p, err)
			code = exitFindings
		}
	}
	return code
}

// extractProfile extracts one profile into the cache and reports what the
// config says about booting it. A config that rules out booting is an error.
func (e *env) extractProfile(ctx context.Context, f fetcher, cache string, entries []distro.Entry) error {
	k, err := extract(ctx, f, entries)
	if err != nil {
		return err
	}
	dir := distro.KernelDir(cache, entries[0].SHA256)
	if err := writeKernelDir(dir, k); err != nil {
		return err
	}
	line := fmt.Sprintf("%-20s %s  vmlinuz %.1f MiB", entries[0].Profile, k.Release, float64(len(k.Image))/(1<<20))
	if k.Config == nil {
		_, _ = fmt.Fprintf(e.stdout, "%s  no config\n", line)
		return nil
	}
	cfg, err := distro.ParseConfig(strings.NewReader(string(k.Config)))
	if err != nil {
		return err
	}
	findings := distro.CheckBoot(cfg)
	if len(findings) == 0 {
		_, _ = fmt.Fprintf(e.stdout, "%s  config ok\n", line)
		return nil
	}
	_, _ = fmt.Fprintf(e.stdout, "%s  config findings:\n", line)
	var crit []string
	for _, fnd := range findings {
		_, _ = fmt.Fprintf(e.stdout, "    %s\n", fnd)
		if fnd.Critical {
			crit = append(crit, "CONFIG_"+fnd.Option)
		}
	}
	if len(crit) > 0 {
		return fmt.Errorf("the kernel cannot boot to our init, missing %s", strings.Join(crit, ", "))
	}
	return nil
}

// writeKernelDir writes the extracted files atomically.
func writeKernelDir(dir string, k *distro.Kernel) error {
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".extract-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	files := map[string][]byte{
		distro.KernelImageFile:   k.Image,
		distro.KernelReleaseFile: []byte(k.Release + "\n"),
	}
	if k.Config != nil {
		files[distro.KernelConfigFile] = k.Config
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(tmp, name), data, 0o644); err != nil {
			return err
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return os.Rename(tmp, dir)
}

func (e *env) cmdUserspace(ctx context.Context, args []string) int {
	fs, c := e.flags("userspace")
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
	f := e.newFetcher(c.cache, e.stderr)
	out := map[string]distro.Userspace{}
	code := exitOK
	for _, p := range profiles {
		u, err := e.userspace(ctx, f, m, p)
		if err != nil {
			_, _ = fmt.Fprintf(e.stderr, "bpf-distro: %s: %v\n", p, err)
			code = exitFindings
			continue
		}
		out[p] = u
	}
	enc := json.NewEncoder(e.stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return e.fail(err)
	}
	return code
}

func (e *env) userspace(ctx context.Context, f fetcher, m *distro.Manifest, profile string) (distro.Userspace, error) {
	pins := m.PinsOf(profile)
	if len(pins) == 0 {
		return distro.Userspace{}, errors.New("no userspace line in the manifest")
	}
	r, err := resolverFor(pins[0].Source, f)
	if err != nil {
		return distro.Userspace{}, err
	}
	return r.Userspace(ctx, pins)
}

func (e *env) cmdRefresh(ctx context.Context, args []string) int {
	fs, c := e.flags("refresh")
	repin := fs.Bool("userspace", false, "re-pin the userspace indexes even when the kernel did not change")
	dry := fs.Bool("n", false, "report what would change, write nothing")
	add := fs.String("add", "", "add a profile `name` (with -source) instead of refreshing the existing ones")
	source := fs.String("source", "", "source of the profile given to -add")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	m, path, err := c.loadManifest()
	if err != nil {
		return e.fail(err)
	}
	if path == "" && !*dry {
		return e.fail(errors.New("no kernels.txt found to rewrite; run from the repository root or the tools directory, or pass -manifest"))
	}
	var profiles []string
	cur := map[string]distro.Entry{}
	if *add != "" {
		if *source == "" || len(fs.Args()) > 0 || len(m.Profile(*add)) > 0 {
			return e.fail(errors.New("-add NAME -source SRC adds a profile that is not in the manifest yet, and takes no other arguments"))
		}
		profiles = []string{*add}
		cur[*add] = distro.Entry{Profile: *add, Source: *source}
	} else {
		if profiles, err = pick(m, fs.Args()); err != nil {
			return e.fail(err)
		}
		for _, p := range profiles {
			cur[p] = m.Profile(p)[0]
		}
	}
	f := e.newFetcher(c.cache, e.stderr)
	code := exitOK
	changedAny := false
	for _, p := range profiles {
		changed, err := e.refreshProfile(ctx, f, m, p, cur[p], *repin)
		if err != nil {
			_, _ = fmt.Fprintf(e.stderr, "bpf-distro: %s: %v\n", p, err)
			code = exitFindings
			continue
		}
		changedAny = changedAny || changed
	}
	if changedAny && !*dry {
		if err := os.WriteFile(path, []byte(m.Format()), 0o644); err != nil {
			return e.fail(err)
		}
		_, _ = fmt.Fprintf(e.stdout, "wrote %s\n", path)
	}
	return code
}

// refreshProfile resolves the newest kernel of one profile and updates the
// manifest in memory. A package whose name is unchanged but whose hash is not
// is an error, and nothing is re-pinned.
func (e *env) refreshProfile(ctx context.Context, f fetcher, m *distro.Manifest, profile string, cur distro.Entry, repin bool) (bool, error) {
	r, err := resolverFor(cur.Source, f)
	if err != nil {
		return false, err
	}
	if base, _, cross := strings.Cut(profile, "/"); cross {
		// Cross-check builds follow the base profile's kernel when they can.
		if be := m.Profile(base); len(be) > 0 {
			cur.Package = be[0].Package
		}
	}
	fresh, err := r.Resolve(ctx, cur)
	if err != nil {
		return false, err
	}
	old := m.Profile(profile)
	isNew := len(old) == 0
	changed := isNew || len(old) != len(fresh)
	for i := range fresh {
		if i >= len(old) {
			break
		}
		switch {
		case old[i].Package == fresh[i].Package && old[i].SHA256 != fresh[i].SHA256:
			return false, fmt.Errorf("%s changed hash upstream: pinned %s, index says %s", old[i].Package, old[i].SHA256, fresh[i].SHA256)
		case old[i] != fresh[i]:
			changed = true
		}
	}
	pins := m.PinsOf(profile)
	if changed || repin || len(pins) == 0 {
		fresher, err := r.Pins(ctx, fresh[0])
		if err != nil {
			return false, err
		}
		changed = changed || !samePins(fresher, pins)
		pins = fresher
	}
	if !changed {
		_, _ = fmt.Fprintf(e.stdout, "%-20s unchanged  %s\n", profile, fresh[0].Package)
		return false, nil
	}
	switch {
	case isNew:
		_, _ = fmt.Fprintf(e.stdout, "%-20s new        %s\n", profile, fresh[0].Package)
	case old[0].Package == fresh[0].Package:
		_, _ = fmt.Fprintf(e.stdout, "%-20s %s (url or userspace pins changed)\n", profile, fresh[0].Package)
	default:
		_, _ = fmt.Fprintf(e.stdout, "%-20s %s -> %s\n", profile, old[0].Package, fresh[0].Package)
	}
	m.Replace(profile, fresh, pins)
	return true, nil
}

func samePins(a, b []distro.Pin) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
