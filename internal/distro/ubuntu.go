package distro

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// launchpadAPI is the Launchpad web service, version "devel" as
	// launchpadlib uses it.
	launchpadAPI = "https://api.launchpad.net/devel"

	// launchpadFiles serves every file ever published in Ubuntu's primary
	// archive by name.
	launchpadFiles = "https://launchpad.net/ubuntu/+archive/primary/+files"

	// ubuntuSnapshot is Canonical's snapshot service of the Ubuntu archive;
	// ".../ubuntu/<timestamp>/dists/..." is the archive at that moment.
	ubuntuSnapshot = "https://snapshot.ubuntu.com/ubuntu"

	// maxLaunchpadPublications is how many publications of one package a
	// query asks for, newest first: a package is published once per pocket
	// and version, and only the newest matter.
	maxLaunchpadPublications = 30
)

// ubuntuSeries maps the version of a profile (ubuntu-24.04) to the series
// name Launchpad and the archive use.
var ubuntuSeries = map[string]string{
	"22.04": "jammy",
	"24.04": "noble",
	"26.04": "resolute",
}

var (
	ubuntuProfileRE = regexp.MustCompile(`^ubuntu-(\d+\.\d+)(-hwe)?$`)

	// ubuntuMetaImageRE finds the concrete kernel a meta package depends on:
	// linux-image-6.8.0-155-generic.
	ubuntuMetaImageRE = regexp.MustCompile(`(?:^|[\s,|])linux-image-(\d[^\s,|()]*-generic)(?:[\s,|(]|$)`)
)

// ubuntuPockets are the pockets whose publications count: what a release ships
// and its updates. Proposed and Backports hold kernels not yet, or never,
// meant for the release's users.
var ubuntuPockets = map[string]bool{"Release": true, "Security": true, "Updates": true}

// ubuntuComponents are the archive components whose indexes pin userspace:
// systemd and libseccomp2 are in main, crun and containers-common in universe.
var ubuntuComponents = []string{"main", "universe"}

// UbuntuResolver is a [Resolver] for Ubuntu 22.04, 24.04 and 26.04, GA and
// HWE, over Launchpad. The meta package of the profile (linux-image-generic,
// or linux-image-generic-hwe-24.04) names the kernel ABI it depends on; the
// kernel is the unsigned image and the modules package of that ABI, the first
// holding vmlinuz and the second the config. Userspace is read from the
// archive snapshot of the day the kernel was published.
type UbuntuResolver struct {
	f   Fetcher
	dec Decompress
}

var _ Resolver = (*UbuntuResolver)(nil)

// NewUbuntuResolver returns the resolver for source "launchpad". dec
// decompresses the packages' control archives and the xz package indexes.
func NewUbuntuResolver(f Fetcher, dec Decompress) *UbuntuResolver {
	return &UbuntuResolver{f: f, dec: dec}
}

// ubuntuTarget is the series and meta package a profile resolves through.
type ubuntuTarget struct {
	series string
	meta   string
}

func ubuntuTargetOf(profile string) (ubuntuTarget, error) {
	m := ubuntuProfileRE.FindStringSubmatch(profile)
	if m == nil {
		return ubuntuTarget{}, fmt.Errorf("launchpad: profile %q is not ubuntu-<YY.MM>[-hwe]", profile)
	}
	series, ok := ubuntuSeries[m[1]]
	if !ok {
		return ubuntuTarget{}, fmt.Errorf("launchpad: no series known for Ubuntu %s", m[1])
	}
	t := ubuntuTarget{series: series, meta: "linux-image-generic"}
	if m[2] != "" {
		t.meta += "-hwe-" + m[1]
	}
	return t, nil
}

// lpBinary is the part of a Launchpad binary publication the resolver reads.
type lpBinary struct {
	Name          string `json:"binary_package_name"`
	Version       string `json:"binary_package_version"`
	Pocket        string `json:"pocket"`
	Status        string `json:"status"`
	SelfLink      string `json:"self_link"`
	DatePublished string `json:"date_published"`
}

// lpFile is one file of a publication, as binaryFileUrls(include_meta=true)
// lists it.
type lpFile struct {
	URL    string `json:"url"`
	Size   int64  `json:"size"`
	SHA1   string `json:"sha1"`
	SHA256 string `json:"sha256"`
}

// published returns the publication of the binary package name in a series,
// amd64: the newest version in the shipped pockets, as first published. A
// version, when not empty, restricts the query to it.
func (r *UbuntuResolver) published(ctx context.Context, series, name, version string) (lpBinary, error) {
	q := url.Values{}
	q.Set("ws.op", "getPublishedBinaries")
	q.Set("binary_name", name)
	q.Set("exact_match", "true")
	q.Set("distro_arch_series", launchpadAPI+"/ubuntu/"+series+"/amd64")
	q.Set("status", "Published")
	q.Set("order_by_date", "true")
	q.Set("ws.size", fmt.Sprint(maxLaunchpadPublications))
	if version != "" {
		q.Set("version", version)
	}
	var ans struct {
		Entries []lpBinary `json:"entries"`
	}
	if err := getJSON(ctx, r.f, launchpadAPI+"/ubuntu/+archive/primary?"+q.Encode(), &ans); err != nil {
		return lpBinary{}, err
	}
	var cands []lpBinary
	for _, e := range ans.Entries {
		if e.Name == name && e.Status == "Published" && ubuntuPockets[e.Pocket] && (version == "" || e.Version == version) {
			cands = append(cands, e)
		}
	}
	if len(cands) == 0 {
		return lpBinary{}, fmt.Errorf("launchpad: %s is not published in %s (amd64, Release, Security or Updates)", name, series)
	}
	// Newest version; the first time it was published among its pockets, so
	// that the moment a profile pins does not move when a copy lands in
	// another pocket later.
	sort.SliceStable(cands, func(i, j int) bool {
		if c := CompareDeb(cands[i].Version, cands[j].Version); c != 0 {
			return c > 0
		}
		return cands[i].DatePublished < cands[j].DatePublished
	})
	return cands[0], nil
}

// file returns the amd64 .deb of a publication, with its hashes.
func (r *UbuntuResolver) file(ctx context.Context, b lpBinary) (lpFile, error) {
	var files []lpFile
	if err := getJSON(ctx, r.f, b.SelfLink+"?ws.op=binaryFileUrls&include_meta=true", &files); err != nil {
		return lpFile{}, err
	}
	for _, f := range files {
		if strings.HasSuffix(f.URL, "_amd64.deb") {
			if !sha256RE.MatchString(f.SHA256) {
				return lpFile{}, fmt.Errorf("launchpad: %s has no sha256 for %s", b.SelfLink, f.URL)
			}
			return f, nil
		}
	}
	return lpFile{}, fmt.Errorf("launchpad: %s_%s has no amd64 .deb", b.Name, b.Version)
}

// Resolve implements [Resolver]: the unsigned image first, then the modules
// package.
func (r *UbuntuResolver) Resolve(ctx context.Context, cur Entry) ([]Entry, error) {
	t, err := ubuntuTargetOf(cur.Profile)
	if err != nil {
		return nil, err
	}
	meta, err := r.published(ctx, t.series, t.meta, "")
	if err != nil {
		return nil, err
	}
	abi, err := r.metaABI(ctx, meta)
	if err != nil {
		return nil, err
	}
	var out []Entry
	var version string
	for _, name := range []string{"linux-image-unsigned-" + abi, "linux-modules-" + abi} {
		b, err := r.published(ctx, t.series, name, "")
		if err != nil {
			return nil, err
		}
		if version != "" && b.Version != version {
			return nil, fmt.Errorf("%s: %s is version %s but the image is %s", cur.Profile, name, b.Version, version)
		}
		version = b.Version
		f, err := r.file(ctx, b)
		if err != nil {
			return nil, err
		}
		stem := strings.TrimSuffix(path.Base(f.URL), ".deb")
		if want := DebFileStem(name, b.Version, "amd64"); stem != want {
			return nil, fmt.Errorf("launchpad: %s is %s, expected %s", b.SelfLink, stem, want)
		}
		out = append(out, Entry{Profile: cur.Profile, Source: "launchpad", Package: stem, SHA256: f.SHA256, URL: f.URL})
	}
	return out, nil
}

// metaABI reads the control file of a meta package, verified by the sha256
// Launchpad states, and returns the kernel ABI its Depends names
// ("6.8.0-155-generic").
func (r *UbuntuResolver) metaABI(ctx context.Context, meta lpBinary) (string, error) {
	f, err := r.file(ctx, meta)
	if err != nil {
		return "", err
	}
	body, err := r.f.Fetch(ctx, f.URL, f.SHA256)
	if err != nil {
		return "", err
	}
	defer func() { _ = body.Close() }()
	ctl, err := ReadDebControl(body, r.dec)
	if err != nil {
		return "", fmt.Errorf("%s: %w", f.URL, err)
	}
	m := ubuntuMetaImageRE.FindStringSubmatch(ctl.Get("Depends"))
	if m == nil {
		return "", fmt.Errorf("%s: Depends %q names no linux-image-<abi>-generic", meta.Name, ctl.Get("Depends"))
	}
	return m[1], nil
}

// Pins implements [Resolver]. The indexes are those of the archive snapshot at
// the moment cur's kernel image was first published: the release, updates and
// security pockets, main and universe.
func (r *UbuntuResolver) Pins(ctx context.Context, cur Entry) ([]Pin, error) {
	t, err := ubuntuTargetOf(cur.Profile)
	if err != nil {
		return nil, err
	}
	name, version, _, err := SplitDebStem(cur.Package)
	if err != nil {
		return nil, err
	}
	b, err := r.published(ctx, t.series, name, version)
	if err != nil {
		return nil, err
	}
	when, err := time.Parse(time.RFC3339Nano, b.DatePublished)
	if err != nil {
		return nil, fmt.Errorf("launchpad: %s: date_published %q: %w", b.SelfLink, b.DatePublished, err)
	}
	ts := when.UTC().Format("20060102T150405Z")
	rels := newDebReleases(r.f)
	var pins []Pin
	for _, dist := range []string{t.series, t.series + "-updates", t.series + "-security"} {
		distURL := fmt.Sprintf("%s/%s/dists/%s/", ubuntuSnapshot, ts, dist)
		ps, err := rels.packagesPins(ctx, cur.Profile, "launchpad", distURL, ubuntuComponents)
		if err != nil {
			return nil, err
		}
		pins = append(pins, ps...)
	}
	if len(pins) == 0 {
		return nil, errors.New("launchpad: no package indexes found to pin")
	}
	return pins, nil
}

// Userspace implements [Resolver].
func (r *UbuntuResolver) Userspace(ctx context.Context, pins []Pin) (Userspace, error) {
	return debUserspace(ctx, r.f, r.dec, pins, func(_ Pin, pkg DebPackage) string {
		return launchpadFiles + "/" + path.Base(pkg.Filename)
	})
}
