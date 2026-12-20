package tetragonvm

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

//go:embed releases.txt
var releasesTxt string

// DefaultRelease is the release used when a run names none.
const DefaultRelease = "v1.8.0"

// DownloadBase is where release tarballs come from.
const DownloadBase = "https://github.com/cilium/tetragon/releases/download"

// Release is one pinned Tetragon release.
type Release struct {
	// Tag is the release tag, such as "v1.8.0".
	Tag string

	// Arch is the tarball's architecture, a GOARCH value: "amd64" or
	// "arm64".
	Arch string

	// Digest is the sha256 of the tarball, as "sha256:<hex>".
	Digest string
}

var (
	tagRE    = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ParseReleases parses the releases.txt format: one "tag arch digest" per
// line, with "#" comments and blank lines ignored. A tag may appear once per
// architecture.
func ParseReleases(text string) ([]Release, error) {
	var rs []Release
	seen := map[string]bool{}
	for i, line := range strings.Split(text, "\n") {
		if before, _, ok := strings.Cut(line, "#"); ok {
			line = before
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 {
			return nil, fmt.Errorf("releases.txt:%d: want \"tag arch digest\", got %d fields", i+1, len(f))
		}
		r := Release{Tag: f[0], Arch: f[1], Digest: f[2]}
		switch {
		case !tagRE.MatchString(r.Tag):
			return nil, fmt.Errorf("releases.txt:%d: bad tag %q", i+1, r.Tag)
		case r.Arch != "amd64" && r.Arch != "arm64":
			return nil, fmt.Errorf("releases.txt:%d: bad architecture %q (want amd64 or arm64)", i+1, r.Arch)
		case !digestRE.MatchString(r.Digest):
			return nil, fmt.Errorf("releases.txt:%d: bad digest %q", i+1, r.Digest)
		case seen[r.Tag+"/"+r.Arch]:
			return nil, fmt.Errorf("releases.txt:%d: duplicate %s %s", i+1, r.Tag, r.Arch)
		}
		seen[r.Tag+"/"+r.Arch] = true
		rs = append(rs, r)
	}
	return rs, nil
}

// Releases returns the pinned releases (one per tag and architecture)
// compiled into the binary, newest first as listed.
func Releases() ([]Release, error) { return ParseReleases(releasesTxt) }

// FindRelease returns the pinned amd64 release with the given tag; an empty
// tag means [DefaultRelease].
func FindRelease(tag string) (Release, error) { return FindReleaseFor(tag, "amd64") }

// FindReleaseFor returns the pinned release with the given tag and
// architecture ("" means amd64); an empty tag means [DefaultRelease].
func FindReleaseFor(tag, arch string) (Release, error) {
	if tag == "" {
		tag = DefaultRelease
	}
	if arch == "" {
		arch = "amd64"
	}
	rs, err := Releases()
	if err != nil {
		return Release{}, err
	}
	var have []string
	for _, r := range rs {
		if r.Arch != arch {
			continue
		}
		if r.Tag == tag {
			return r, nil
		}
		have = append(have, r.Tag)
	}
	return Release{}, fmt.Errorf("no pinned Tetragon release %q for %s (have %s)", tag, arch, strings.Join(have, ", "))
}

// Install is a fetched release in the cache.
type Install struct {
	// Dir is the cache directory of the release.
	Dir string

	// Binary is the path of the tetragon executable.
	Binary string

	// BPFDir is the directory with the BPF objects.
	BPFDir string
}

// Fetcher downloads and unpacks releases.
type Fetcher struct {
	// Base is the download base URL; empty means [DownloadBase].
	Base string

	// Client is the HTTP client; nil means http.DefaultClient.
	Client *http.Client
}

// CacheDir returns the default cache directory for Tetragon releases,
// <user cache dir>/bpf/tetragon.
func CacheDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "bpf", "tetragon"), nil
}

const okMarker = ".fetched"

// Fetch makes sure the release is unpacked in cacheDir and returns where. The
// download is checked against the pinned digest before anything is extracted;
// only the tetragon binary and the BPF objects are kept.
func (f *Fetcher) Fetch(ctx context.Context, r Release, cacheDir string) (*Install, error) {
	// amd64 directories keep their original names, so existing caches stay valid.
	name := r.Tag + "-" + strings.TrimPrefix(r.Digest, "sha256:")[:12]
	if r.Arch != "" && r.Arch != "amd64" {
		name = r.Tag + "-" + r.Arch + "-" + strings.TrimPrefix(r.Digest, "sha256:")[:12]
	}
	dir := filepath.Join(cacheDir, name)
	in := &Install{Dir: dir, Binary: filepath.Join(dir, "tetragon"), BPFDir: filepath.Join(dir, "bpf")}
	if _, err := os.Stat(filepath.Join(dir, okMarker)); err == nil {
		return in, nil
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(cacheDir, ".fetch-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	tgz := filepath.Join(tmp, "release.tar.gz")
	if err := f.download(ctx, r, tgz); err != nil {
		return nil, err
	}
	stage := filepath.Join(tmp, "stage")
	if err := extract(tgz, stage); err != nil {
		return nil, fmt.Errorf("%s: %w", r.Tag, err)
	}
	if err := os.WriteFile(filepath.Join(stage, okMarker), []byte(r.Digest+"\n"), 0o644); err != nil {
		return nil, err
	}
	_ = os.RemoveAll(dir)
	if err := os.Rename(stage, dir); err != nil {
		return nil, err
	}
	return in, nil
}

// URL returns the tarball URL of a release.
func (f *Fetcher) URL(r Release) string {
	base := f.Base
	if base == "" {
		base = DownloadBase
	}
	arch := r.Arch
	if arch == "" {
		arch = "amd64"
	}
	return fmt.Sprintf("%s/%s/tetragon-%s-%s.tar.gz", strings.TrimSuffix(base, "/"), r.Tag, r.Tag, arch)
}

func (f *Fetcher) download(ctx context.Context, r Release, dest string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL(r), nil)
	if err != nil {
		return err
	}
	c := f.Client
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch %s: %s", req.URL, resp.Status)
	}
	out, err := os.Create(dest)
	if err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, h), resp.Body); err != nil {
		_ = out.Close()
		return fmt.Errorf("fetch %s: %w", req.URL, err)
	}
	if err := out.Close(); err != nil {
		return err
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != r.Digest {
		return fmt.Errorf("%s: tarball digest %s, pinned %s", r.Tag, got, r.Digest)
	}
	return nil
}

// extract unpacks the tetragon binary and the BPF objects of a release
// tarball into stage: stage/tetragon and stage/bpf/<name>.o. Names are taken
// from the last path element only, so nothing can land outside stage.
func extract(tgz, stage string) error {
	f, err := os.Open(tgz)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer func() { _ = zr.Close() }()
	if err := os.MkdirAll(filepath.Join(stage, "bpf"), 0o755); err != nil {
		return err
	}
	var gotBinary bool
	var objects int
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean(h.Name)
		var dest string
		var mode os.FileMode
		switch {
		case strings.HasSuffix(name, "/usr/local/bin/tetragon"):
			dest, mode, gotBinary = filepath.Join(stage, "tetragon"), 0o755, true
		case strings.Contains(name, "/usr/local/lib/tetragon/bpf/") && strings.HasSuffix(name, ".o"):
			dest, mode = filepath.Join(stage, "bpf", path.Base(name)), 0o644
			objects++
		default:
			continue
		}
		if err := writeFile(dest, tr, mode); err != nil {
			return err
		}
	}
	if !gotBinary {
		return errors.New("tarball has no usr/local/bin/tetragon")
	}
	if objects == 0 {
		return errors.New("tarball has no BPF objects in usr/local/lib/tetragon/bpf")
	}
	return nil
}

func writeFile(dest string, r io.Reader, mode os.FileMode) error {
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, r); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
