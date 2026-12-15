package distro

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
)

// debUserspaceNames are the binary packages whose versions a profile
// records; libseccomp is libseccomp2 in the deb world.
var debUserspaceNames = map[string]bool{
	"systemd": true, "libseccomp2": true, "runc": true, "crun": true, "containers-common": true,
	"golang-github-containers-common": true,
}

// debUserspaceKey maps a package name to the key its version is recorded
// under. Debian ships containers-common as golang-github-containers-common;
// Ubuntu 22.04 does the same and later releases rename it.
func debUserspaceKey(name string) string {
	if name == "golang-github-containers-common" {
		return "containers-common"
	}
	return name
}

// debContainersConfs are where containers-common ships the container tools'
// defaults, in the order they are looked for.
var debContainersConfs = []string{containersConf, "etc/containers/containers.conf"}

// debArches are the architectures whose indexes pin userspace: amd64 packages
// and the architecture-independent ones, which Debian keeps in binary-all.
var debArches = []string{"amd64", "all"}

// debReleases caches the Release files one resolver run reads, so the pins of
// several components cost one request per release.
type debReleases struct {
	f     Fetcher
	cache map[string]*DebRelease
}

func newDebReleases(f Fetcher) *debReleases {
	return &debReleases{f: f, cache: map[string]*DebRelease{}}
}

// get returns the Release file at url. It is read unverified: it is what
// states the hashes the pins then fix.
func (c *debReleases) get(ctx context.Context, url string) (*DebRelease, error) {
	if r, ok := c.cache[url]; ok {
		return r, nil
	}
	body, err := c.f.Fetch(ctx, url, "")
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	rel, err := ParseDebRelease(io.LimitReader(body, 16<<20))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	c.cache[url] = rel
	return rel, nil
}

// packagesPins returns the pins of the Packages.xz indexes of one release
// dist (".../dists/<dist>/") for the given components: one per component and
// architecture the release lists with a non-empty index.
func (c *debReleases) packagesPins(ctx context.Context, profile, source, distURL string, comps []string) ([]Pin, error) {
	rel, err := c.get(ctx, distURL+"Release")
	if err != nil {
		return nil, err
	}
	var pins []Pin
	seen := map[string]bool{}
	for _, comp := range comps {
		for _, arch := range debArches {
			rpath := comp + "/binary-" + arch + "/Packages"
			plain, ok := rel.Files[rpath]
			if !ok || plain.Size == 0 {
				continue
			}
			xz, ok := rel.Files[rpath+".xz"]
			if !ok {
				return nil, fmt.Errorf("%sRelease lists %s but not %s.xz", distURL, rpath, rpath)
			}
			// Some mirrors repeat one index under several architectures.
			if seen[xz.SHA256] {
				continue
			}
			seen[xz.SHA256] = true
			pins = append(pins, Pin{Profile: profile, Source: source, URL: distURL + rpath + ".xz", SHA256: xz.SHA256})
		}
	}
	return pins, nil
}

// debPoolURL turns a Packages entry into the permanent URL of its .deb, given
// the pin of the index it came from.
type debPoolURL func(pin Pin, pkg DebPackage) string

// debUserspace reads the userspace versions from pinned Packages indexes. Every
// index is verified against its pin; the newest version of each package across
// the indexes wins (a security pocket beats the release it patches).
func debUserspace(ctx context.Context, f Fetcher, dec Decompress, pins []Pin, poolURL debPoolURL) (Userspace, error) {
	if len(pins) == 0 {
		return Userspace{}, errors.New("distro: no userspace indexes pinned")
	}
	type found struct {
		pkg DebPackage
		pin Pin
	}
	best := map[string]found{}
	for _, pin := range pins {
		pkgs, err := readPackages(ctx, f, dec, pin, func(name, arch string) bool {
			return debUserspaceNames[name] && (arch == "amd64" || arch == "all")
		})
		if err != nil {
			return Userspace{}, err
		}
		for name := range debUserspaceNames {
			if p, ok := NewestDeb(pkgs, name); ok {
				key := debUserspaceKey(name)
				if old, have := best[key]; !have || CompareDeb(p.Version, old.pkg.Version) > 0 {
					best[key] = found{p, pin}
				}
			}
		}
	}
	ver := func(name string) string {
		if b, ok := best[name]; ok {
			return StripEpoch(b.pkg.Version)
		}
		return ""
	}
	u := Userspace{Systemd: ver("systemd"), Libseccomp: ver("libseccomp2"), Runc: ver("runc"), Crun: ver("crun")}
	if cc, ok := best["containers-common"]; ok {
		conf, err := readDebFiles(ctx, f, dec, poolURL(cc.pin, cc.pkg), cc.pkg, debContainersConfs)
		if err != nil {
			return Userspace{}, err
		}
		u.DefaultRuntime = DefaultRuntime(conf)
	}
	return u, nil
}

// readPackages fetches the index at pin (checked against its hash), decompresses
// and parses it.
func readPackages(ctx context.Context, f Fetcher, dec Decompress, pin Pin, keep func(name, arch string) bool) ([]DebPackage, error) {
	body, err := f.Fetch(ctx, pin.URL, pin.SHA256)
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	plain, err := dec(FormatOf(pin.URL), body)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", pin.URL, err)
	}
	if c, ok := plain.(io.Closer); ok {
		defer func() { _ = c.Close() }()
	}
	pkgs, err := ParsePackages(plain, keep)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", pin.URL, err)
	}
	return pkgs, nil
}

// readDebFiles fetches a .deb, checked against the hash its index states, and
// returns the first of files it holds.
func readDebFiles(ctx context.Context, f Fetcher, dec Decompress, url string, pkg DebPackage, files []string) ([]byte, error) {
	if !sha256RE.MatchString(pkg.SHA256) {
		return nil, fmt.Errorf("%s: the index states no sha256", pkg.Name)
	}
	body, err := f.Fetch(ctx, url, pkg.SHA256)
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(body)
	_ = body.Close()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	var firstErr error
	for _, file := range files {
		data, err := ReadDebFile(bytes.NewReader(raw), dec, file)
		if err == nil {
			return data, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, fmt.Errorf("%s: %w", pkg.Name, firstErr)
}
