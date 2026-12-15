package vmrun

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Registry is a minimal anonymous OCI registry client: just enough to list
// tags, resolve a tag to a digest and pull the kernel out of an image, so the
// runner needs neither docker nor crane.
type Registry struct {
	// BaseURL is the registry endpoint, e.g. "https://ghcr.io".
	BaseURL string

	// Repo is the repository path, e.g. "cilium/ci-kernels".
	Repo string

	// Client is the HTTP client; nil means http.DefaultClient.
	Client *http.Client

	token string
}

// NewRegistry returns a client for the ci-kernels repository on ghcr.io.
func NewRegistry() *Registry {
	return &Registry{BaseURL: "https://ghcr.io", Repo: "cilium/ci-kernels"}
}

const manifestAccept = "application/vnd.oci.image.index.v1+json, " +
	"application/vnd.oci.image.manifest.v1+json, " +
	"application/vnd.docker.distribution.manifest.list.v2+json, " +
	"application/vnd.docker.distribution.manifest.v2+json"

func (r *Registry) client() *http.Client {
	if r.Client != nil {
		return r.Client
	}
	return http.DefaultClient
}

// get issues an authenticated GET. Registries hand out an anonymous bearer
// token for public repositories; it is fetched on first use.
func (r *Registry) get(ctx context.Context, p, accept string) (*http.Response, error) {
	if r.token == "" {
		tokenURL := r.BaseURL + "/token?scope=" + url.QueryEscape("repository:"+r.Repo+":pull")
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, tokenURL, nil)
		if err != nil {
			return nil, err
		}
		resp, err := r.client().Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("registry token: %s", resp.Status)
		}
		var tok struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil {
			return nil, fmt.Errorf("registry token: %w", err)
		}
		r.token = tok.Token
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.BaseURL+p, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := r.client().Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", p, resp.Status)
	}
	return resp, nil
}

// Tags lists every tag of the repository.
func (r *Registry) Tags(ctx context.Context) ([]string, error) {
	var all []string
	last := ""
	for {
		p := "/v2/" + r.Repo + "/tags/list?n=1000"
		if last != "" {
			p += "&last=" + url.QueryEscape(last)
		}
		resp, err := r.get(ctx, p, "")
		if err != nil {
			return nil, err
		}
		var page struct {
			Tags []string `json:"tags"`
		}
		err = json.NewDecoder(resp.Body).Decode(&page)
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if len(page.Tags) == 0 {
			return all, nil
		}
		all = append(all, page.Tags...)
		if resp.Header.Get("Link") == "" {
			return all, nil
		}
		last = page.Tags[len(page.Tags)-1]
	}
}

// Digest resolves a tag to the digest of its manifest (for multi-arch images,
// of the index), computed from the manifest bytes.
func (r *Registry) Digest(ctx context.Context, tag string) (string, error) {
	body, err := r.manifest(ctx, tag)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func (r *Registry) manifest(ctx context.Context, ref string) ([]byte, error) {
	resp, err := r.get(ctx, "/v2/"+r.Repo+"/manifests/"+ref, manifestAccept)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
}

type manifest struct {
	Manifests []struct {
		Digest   string `json:"digest"`
		Platform struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
		} `json:"platform"`
	} `json:"manifests"`
	Layers []struct {
		Digest string `json:"digest"`
	} `json:"layers"`
}

func checkDigest(want string, body []byte) error {
	sum := sha256.Sum256(body)
	if got := "sha256:" + hex.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("manifest digest %s, want %s", got, want)
	}
	return nil
}

// FetchKernel makes sure the kernel for the pinned image is in cacheDir and
// returns the path of its vmlinuz. arch is a GOARCH value such as "amd64".
// Everything fetched is verified against the pinned digest.
func (r *Registry) FetchKernel(ctx context.Context, k Kernel, arch, cacheDir string) (string, error) {
	dir := filepath.Join(cacheDir, strings.TrimPrefix(k.Digest, "sha256:")[:16]+"-"+arch)
	dest := filepath.Join(dir, "vmlinuz")
	if _, err := os.Stat(dest); err == nil {
		return dest, nil
	}

	body, err := r.manifest(ctx, k.Digest)
	if err != nil {
		return "", err
	}
	if err := checkDigest(k.Digest, body); err != nil {
		return "", err
	}
	var m manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return "", err
	}
	if len(m.Manifests) > 0 { // an index: descend to the platform's manifest
		var pick string
		for _, e := range m.Manifests {
			if e.Platform.OS == "linux" && e.Platform.Architecture == arch {
				pick = e.Digest
			}
		}
		if pick == "" {
			return "", fmt.Errorf("%s:%s has no linux/%s image", r.Repo, k.Tag, arch)
		}
		if body, err = r.manifest(ctx, pick); err != nil {
			return "", err
		}
		if err := checkDigest(pick, body); err != nil {
			return "", err
		}
		m = manifest{}
		if err := json.Unmarshal(body, &m); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	for _, l := range m.Layers {
		ok, err := r.extractVmlinuz(ctx, l.Digest, dest)
		if err != nil {
			return "", err
		}
		if ok {
			return dest, nil
		}
	}
	return "", fmt.Errorf("%s:%s: no boot/vmlinuz in any layer", r.Repo, k.Tag)
}

func (r *Registry) extractVmlinuz(ctx context.Context, digest, dest string) (bool, error) {
	resp, err := r.get(ctx, "/v2/"+r.Repo+"/blobs/"+digest, "")
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	h := sha256.New()
	rd := io.TeeReader(resp.Body, h)
	gz, err := gzip.NewReader(rd)
	if err != nil {
		return false, fmt.Errorf("layer %s: %w", digest, err)
	}
	tr := tar.NewReader(gz)
	tmp := dest + ".tmp"
	found := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return false, fmt.Errorf("layer %s: %w", digest, err)
		}
		if hdr.Typeflag != tar.TypeReg || path.Clean("/"+hdr.Name) != "/boot/vmlinuz" {
			continue
		}
		f, err := os.Create(tmp)
		if err != nil {
			return false, err
		}
		_, err = io.Copy(f, tr)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(tmp)
			return false, err
		}
		found = true
	}
	if _, err := io.Copy(io.Discard, rd); err != nil { // the rest, for the digest
		_ = os.Remove(tmp)
		return false, err
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != digest {
		_ = os.Remove(tmp)
		return false, fmt.Errorf("layer digest %s, want %s", got, digest)
	}
	if !found {
		return false, nil
	}
	return true, os.Rename(tmp, dest)
}
