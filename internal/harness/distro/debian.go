package distro

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

const (
	// debianMR is the machine-readable API of snapshot.debian.org.
	debianMR = "https://snapshot.debian.org/mr"

	// debianArchive is the root of its archive snapshots; a timestamp URL
	// (".../archive/debian/20261207T121001Z/dists/...") is permanent.
	debianArchive = "https://snapshot.debian.org/archive"

	// debianFile serves any file ever archived by its sha1.
	debianFile = "https://snapshot.debian.org/file"

	// debianSourcePackage is the source package of every Debian kernel.
	debianSourcePackage = "linux"

	// maxDebianVersions is how many of the newest kernel versions Resolve
	// tries before it gives up: the newest may exist in the archive before
	// its amd64 build does.
	maxDebianVersions = 8
)

// debianSuite is a Debian release and the kernel series it ships.
type debianSuite struct {
	codename string

	// series is the upstream kernel series ("6.1") whose point releases
	// ("6.1.194-1") are the release's kernel versions.
	series string
}

// debianSuites maps the major version of a profile (debian-12) to its suite.
var debianSuites = map[string]debianSuite{
	"12": {"bookworm", "6.1"},
	"13": {"trixie", "6.12"},
}

var (
	debianProfileRE = regexp.MustCompile(`^debian-(\d+)$`)

	// debianKernelRE matches the unsigned amd64 image of the default flavor:
	// 6.1.0-58 on Debian 12, 6.12.121+deb13 on Debian 13. The cloud, rt and
	// debug variants do not match.
	debianKernelRE = regexp.MustCompile(`^linux-image-\d+\.\d+\.\d+(?:-\d+|\+deb\d+)-amd64-unsigned$`)
)

// DebianResolver is a [Resolver] for Debian 12 and 13, over snapshot.debian.org.
// It finds the newest kernel of a release's series through the snapshot's
// machine-readable API, takes the package's sha256 from the Packages index of
// the archive as it was when the package first appeared, and pins that
// moment's indexes for the userspace versions.
type DebianResolver struct {
	f   Fetcher
	dec Decompress
}

var _ Resolver = (*DebianResolver)(nil)

// NewDebianResolver returns the resolver for source "debian". dec decompresses
// the xz package indexes.
func NewDebianResolver(f Fetcher, dec Decompress) *DebianResolver {
	return &DebianResolver{f: f, dec: dec}
}

func debianSuiteOf(profile string) (debianSuite, error) {
	m := debianProfileRE.FindStringSubmatch(profile)
	if m == nil {
		return debianSuite{}, fmt.Errorf("debian: profile %q is not debian-<major>", profile)
	}
	s, ok := debianSuites[m[1]]
	if !ok {
		return debianSuite{}, fmt.Errorf("debian: no suite known for Debian %s", m[1])
	}
	return s, nil
}

// getJSON reads one JSON document through the fetcher, unverified: the
// snapshot service is the authority here, and everything it names is pinned by
// a hash afterwards.
func getJSON(ctx context.Context, f Fetcher, u string, v any) error {
	body, err := f.Fetch(ctx, u, "")
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()
	if err := json.NewDecoder(io.LimitReader(body, 64<<20)).Decode(v); err != nil {
		return fmt.Errorf("%s: %w", u, err)
	}
	return nil
}

// snapshotFile is one record of a binfiles?fileinfo=1 answer.
type snapshotFile struct {
	Archive   string `json:"archive_name"`
	FirstSeen string `json:"first_seen"`
	Name      string `json:"name"`
	Path      string `json:"path"`
	Size      int64  `json:"size"`
}

// snapshotBinFiles asks which files the binary package at a version has, and
// returns the amd64 one: its sha1 and where and when the snapshot first saw it.
func snapshotBinFiles(ctx context.Context, f Fetcher, name, version string) (sha1 string, file snapshotFile, err error) {
	var ans struct {
		Result []struct {
			Architecture string `json:"architecture"`
			Hash         string `json:"hash"`
		} `json:"result"`
		FileInfo map[string][]snapshotFile `json:"fileinfo"`
	}
	u := fmt.Sprintf("%s/binary/%s/%s/binfiles?fileinfo=1", debianMR, url.PathEscape(name), url.PathEscape(version))
	if err := getJSON(ctx, f, u, &ans); err != nil {
		return "", snapshotFile{}, err
	}
	for _, r := range ans.Result {
		if r.Architecture != "amd64" {
			continue
		}
		recs := ans.FileInfo[r.Hash]
		if len(recs) == 0 {
			return "", snapshotFile{}, fmt.Errorf("%s: no file info for %s", u, r.Hash)
		}
		// The first sighting wins: it fixes the moment the package is pinned
		// at, so the pin does not move when a later crawl sees it again.
		sort.SliceStable(recs, func(i, j int) bool { return recs[i].FirstSeen < recs[j].FirstSeen })
		return r.Hash, recs[0], nil
	}
	return "", snapshotFile{}, fmt.Errorf("%s_%s has no amd64 file", name, version)
}

// debianDists are the distributions of an archive that can hold a suite's
// kernel and userspace updates.
func debianDists(archive string, s debianSuite) []string {
	if archive == "debian-security" {
		return []string{s.codename + "-security"}
	}
	return []string{s.codename, s.codename + "-updates"}
}

// debianArchives lists the archives whose indexes a profile pins.
var debianArchives = []string{"debian", "debian-security"}

// Resolve implements [Resolver].
func (r *DebianResolver) Resolve(ctx context.Context, cur Entry) ([]Entry, error) {
	s, err := debianSuiteOf(cur.Profile)
	if err != nil {
		return nil, err
	}
	var versions struct {
		Result []struct {
			Version string `json:"version"`
		} `json:"result"`
	}
	if err := getJSON(ctx, r.f, fmt.Sprintf("%s/package/%s/", debianMR, debianSourcePackage), &versions); err != nil {
		return nil, err
	}
	// Versions of the series, no experimental or backport ones (they carry
	// a tilde: 6.12.74-1~bpo12+1, 7.4~rc6+1~exp1), newest first.
	var cands []string
	for _, v := range versions.Result {
		if strings.HasPrefix(v.Version, s.series+".") && !strings.Contains(v.Version, "~") {
			cands = append(cands, v.Version)
		}
	}
	sort.Slice(cands, func(i, j int) bool { return CompareDeb(cands[i], cands[j]) > 0 })
	if len(cands) == 0 {
		return nil, fmt.Errorf("%s: no %s.y version of the %s source package", cur.Profile, s.series, debianSourcePackage)
	}
	var lastErr error
	for _, v := range cands[:min(len(cands), maxDebianVersions)] {
		e, err := r.entryFor(ctx, cur.Profile, s, v)
		if err == nil {
			return []Entry{e}, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("%s: no usable kernel among the newest %s.y versions: %w", cur.Profile, s.series, lastErr)
}

// entryFor builds the manifest line of the kernel image of a source version.
func (r *DebianResolver) entryFor(ctx context.Context, profile string, s debianSuite, version string) (Entry, error) {
	var bins struct {
		Result []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"result"`
	}
	u := fmt.Sprintf("%s/package/%s/%s/binpackages", debianMR, debianSourcePackage, url.PathEscape(version))
	if err := getJSON(ctx, r.f, u, &bins); err != nil {
		return Entry{}, err
	}
	var name, binVersion string
	for _, b := range bins.Result {
		if debianKernelRE.MatchString(b.Name) {
			name, binVersion = b.Name, b.Version
		}
	}
	if name == "" {
		return Entry{}, fmt.Errorf("%s: no unsigned amd64 kernel image", version)
	}
	sha1, file, err := snapshotBinFiles(ctx, r.f, name, binVersion)
	if err != nil {
		return Entry{}, err
	}
	sum, err := r.sha256Of(ctx, s, file, name, binVersion)
	if err != nil {
		return Entry{}, err
	}
	return Entry{
		Profile: profile,
		Source:  "debian",
		Package: DebFileStem(name, binVersion, "amd64"),
		SHA256:  sum,
		URL:     debianFile + "/" + sha1,
	}, nil
}

// sha256Of finds the sha256 of a package in the Packages index of the archive
// and distribution it was first seen in, at the moment it was first seen.
func (r *DebianResolver) sha256Of(ctx context.Context, s debianSuite, file snapshotFile, name, version string) (string, error) {
	rels := newDebReleases(r.f)
	for _, dist := range debianDists(file.Archive, s) {
		distURL := fmt.Sprintf("%s/%s/%s/dists/%s/", debianArchive, file.Archive, file.FirstSeen, dist)
		pins, err := rels.packagesPins(ctx, "", "debian", distURL, []string{"main"})
		if err != nil {
			return "", err
		}
		for _, pin := range pins {
			if !strings.Contains(pin.URL, "binary-amd64") {
				continue
			}
			pkgs, err := readPackages(ctx, r.f, r.dec, pin, func(n, arch string) bool { return n == name && arch == "amd64" })
			if err != nil {
				return "", err
			}
			for _, p := range pkgs {
				if p.Version == version && sha256RE.MatchString(p.SHA256) {
					return p.SHA256, nil
				}
			}
		}
	}
	return "", fmt.Errorf("%s_%s is in no Packages index of %s at %s", name, version, file.Archive, file.FirstSeen)
}

// Pins implements [Resolver]. The indexes are those of the archive at the
// moment cur's kernel package first appeared: the release, its updates and its
// security pocket, for the amd64 and the architecture-independent packages.
func (r *DebianResolver) Pins(ctx context.Context, cur Entry) ([]Pin, error) {
	s, err := debianSuiteOf(cur.Profile)
	if err != nil {
		return nil, err
	}
	name, version, _, err := SplitDebStem(cur.Package)
	if err != nil {
		return nil, err
	}
	_, file, err := snapshotBinFiles(ctx, r.f, name, version)
	if err != nil {
		return nil, err
	}
	rels := newDebReleases(r.f)
	var pins []Pin
	for _, archive := range debianArchives {
		for _, dist := range debianDists(archive, s) {
			distURL := fmt.Sprintf("%s/%s/%s/dists/%s/", debianArchive, archive, file.FirstSeen, dist)
			ps, err := rels.packagesPins(ctx, cur.Profile, "debian", distURL, []string{"main"})
			if err != nil {
				return nil, err
			}
			pins = append(pins, ps...)
		}
	}
	if len(pins) == 0 {
		return nil, errors.New("debian: no package indexes found to pin")
	}
	return pins, nil
}

// Userspace implements [Resolver].
func (r *DebianResolver) Userspace(ctx context.Context, pins []Pin) (Userspace, error) {
	return debUserspace(ctx, r.f, r.dec, pins, func(pin Pin, pkg DebPackage) string {
		// The pin URL is .../archive/<archive>/<timestamp>/dists/...; the pool
		// of the same snapshot sits next to dists.
		root, _, _ := strings.Cut(pin.URL, "dists/")
		return root + pkg.Filename
	})
}
