package ociimage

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
	"path"
	"strings"
)

const manifestAccept = "application/vnd.oci.image.index.v1+json, " +
	"application/vnd.oci.image.manifest.v1+json, " +
	"application/vnd.docker.distribution.manifest.list.v2+json, " +
	"application/vnd.docker.distribution.manifest.v2+json"

// maxManifest bounds the size of a manifest or index.
const maxManifest = 4 << 20

// ErrDigest is wrapped by the errors for content that does not match its
// digest.
var ErrDigest = errors.New("ociimage: digest mismatch")

// Client pulls from one repository of a registry.
type Client struct {
	// BaseURL is the registry endpoint, such as "https://quay.io".
	BaseURL string

	// Repo is the repository, such as "cilium/tetragon".
	Repo string

	// HTTP is the HTTP client; nil means http.DefaultClient.
	HTTP *http.Client

	token string
}

type descriptor struct {
	Digest   string `json:"digest"`
	Platform struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
	} `json:"platform"`
}

type manifest struct {
	Manifests []descriptor `json:"manifests"`
	Layers    []descriptor `json:"layers"`
}

func (c *Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

// get issues a GET, answering one bearer challenge with an anonymous token.
func (c *Client) get(ctx context.Context, p, accept string) (*http.Response, error) {
	do := func() (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+p, nil)
		if err != nil {
			return nil, err
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		return c.client().Do(req)
	}
	resp, err := do()
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		challenge := resp.Header.Get("Www-Authenticate")
		_ = resp.Body.Close()
		if err := c.fetchToken(ctx, challenge); err != nil {
			return nil, err
		}
		if resp, err = do(); err != nil {
			return nil, err
		}
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("ociimage: GET %s: %s", p, resp.Status)
	}
	return resp, nil
}

// parseChallenge splits `Bearer realm="...",service="...",scope="..."`.
func parseChallenge(h string) (map[string]string, bool) {
	rest, ok := strings.CutPrefix(h, "Bearer ")
	if !ok {
		return nil, false
	}
	params := map[string]string{}
	for rest != "" {
		k, v, ok := strings.Cut(rest, "=")
		if !ok {
			break
		}
		k = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(k), ","))
		v = strings.TrimSpace(v)
		if after, ok := strings.CutPrefix(v, `"`); ok {
			val, tail, _ := strings.Cut(after, `"`)
			params[k] = val
			rest = tail
		} else {
			val, tail, _ := strings.Cut(v, ",")
			params[k] = val
			rest = tail
		}
	}
	return params, params["realm"] != ""
}

func (c *Client) fetchToken(ctx context.Context, challenge string) error {
	params, ok := parseChallenge(challenge)
	if !ok {
		return fmt.Errorf("ociimage: unauthorized and no bearer challenge (%q)", challenge)
	}
	q := url.Values{}
	if s := params["service"]; s != "" {
		q.Set("service", s)
	}
	scope := params["scope"]
	if scope == "" {
		scope = "repository:" + c.Repo + ":pull"
	}
	q.Set("scope", scope)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, params["realm"]+"?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ociimage: token: %s", resp.Status)
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil {
		return fmt.Errorf("ociimage: token: %w", err)
	}
	c.token = cmpFirst(tok.Token, tok.AccessToken)
	if c.token == "" {
		return errors.New("ociimage: token: empty")
	}
	return nil
}

func cmpFirst(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// manifestByDigest fetches and verifies the manifest or index with the given
// digest.
func (c *Client) manifestByDigest(ctx context.Context, digest string) (*manifest, error) {
	resp, err := c.get(ctx, "/v2/"+c.Repo+"/manifests/"+digest, manifestAccept)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifest))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	if got := "sha256:" + hex.EncodeToString(sum[:]); got != digest {
		return nil, fmt.Errorf("%w: manifest %s has content %s", ErrDigest, digest, got)
	}
	var m manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("ociimage: manifest %s: %w", digest, err)
	}
	return &m, nil
}

// Extract walks the layers of the linux/arch image of index, in order, and
// calls fn for every regular file whose cleaned path (without leading
// slash) satisfies match, with the file's content. index is the digest of an
// image index (or of a single-platform manifest).
//
// The manifests and every layer blob are verified against their digests; a
// mismatch is reported, wrapping [ErrDigest], after the layer was
// processed, so fn may have seen content of a layer that turns out to be
// corrupt: callers must discard what fn produced when Extract fails.
func (c *Client) Extract(ctx context.Context, index, arch string, match func(name string) bool, fn func(name string, r io.Reader) error) error {
	m, err := c.manifestByDigest(ctx, index)
	if err != nil {
		return err
	}
	if len(m.Manifests) > 0 {
		var pick string
		for _, d := range m.Manifests {
			if d.Platform.OS == "linux" && d.Platform.Architecture == arch {
				pick = d.Digest
			}
		}
		if pick == "" {
			return fmt.Errorf("ociimage: %s@%s has no linux/%s image", c.Repo, index, arch)
		}
		if m, err = c.manifestByDigest(ctx, pick); err != nil {
			return err
		}
	}
	if len(m.Layers) == 0 {
		return fmt.Errorf("ociimage: %s@%s has no layers", c.Repo, index)
	}
	for _, l := range m.Layers {
		if err := c.extractLayer(ctx, l.Digest, match, fn); err != nil {
			return fmt.Errorf("layer %s: %w", l.Digest, err)
		}
	}
	return nil
}

func (c *Client) extractLayer(ctx context.Context, digest string, match func(string) bool, fn func(string, io.Reader) error) error {
	resp, err := c.get(ctx, "/v2/"+c.Repo+"/blobs/"+digest, "")
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	h := sha256.New()
	if err := walkTar(io.TeeReader(resp.Body, h), match, fn); err != nil {
		return err
	}
	// Drain what the gzip and tar readers left (padding, trailer), so the
	// digest covers the whole blob.
	if _, err := io.Copy(io.Discard, io.TeeReader(resp.Body, h)); err != nil {
		return err
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != digest {
		return fmt.Errorf("%w: blob %s has content %s", ErrDigest, digest, got)
	}
	return nil
}

func walkTar(r io.Reader, match func(string) bool, fn func(string, io.Reader) error) error {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean(strings.TrimPrefix(hdr.Name, "/"))
		if !match(name) {
			continue
		}
		if err := fn(name, tr); err != nil {
			return err
		}
	}
}
