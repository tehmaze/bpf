package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/tehmaze/bpf/internal/distro"
)

// userAgent identifies the tool without naming its user.
const userAgent = "bpf-distro (+https://github.com/tehmaze/bpf)"

// httpFetcher is a [distro.Fetcher] over HTTPS with a content-addressed cache.
// Every download is stored under its sha256, whether the caller knew the hash
// beforehand or not, so a package index read once stays readable after the
// mirror has moved on.
type httpFetcher struct {
	cache  string
	client *http.Client
	log    io.Writer
}

var _ distro.Fetcher = (*httpFetcher)(nil)

func newHTTPFetcher(cache string, log io.Writer) *httpFetcher {
	return &httpFetcher{
		cache: cache,
		log:   log,
		client: &http.Client{Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			TLSHandshakeTimeout:   30 * time.Second,
			ResponseHeaderTimeout: 2 * time.Minute,
			MaxIdleConnsPerHost:   4,
		}},
	}
}

// Fetch implements [distro.Fetcher].
func (f *httpFetcher) Fetch(ctx context.Context, url, want string) (io.ReadCloser, error) {
	if want != "" {
		if fh, err := os.Open(distro.PackageFilePath(f.cache, want)); err == nil {
			return fh, nil
		}
	}
	var lastErr error
	for attempt := range 3 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * 2 * time.Second):
			}
		}
		rc, err := f.download(ctx, url, want)
		if err == nil {
			return rc, nil
		}
		var perm *permanentError
		if errors.As(err, &perm) || ctx.Err() != nil {
			return nil, err
		}
		lastErr = err
	}
	return nil, lastErr
}

// permanentError is a failure a retry cannot fix: a 4xx or a hash mismatch.
type permanentError struct{ err error }

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

func (f *httpFetcher) download(ctx context.Context, url, want string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, &permanentError{err}
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("GET %s: %s", url, resp.Status)
		if resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			return nil, &permanentError{err}
		}
		return nil, err
	}
	dir := filepath.Join(f.cache, "pkgs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, &permanentError{err}
	}
	tmp, err := os.CreateTemp(dir, ".download-")
	if err != nil {
		return nil, &permanentError{err}
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // a no-op after the rename
	h := sha256.New()
	if f.log != nil && resp.ContentLength > 1<<20 {
		_, _ = fmt.Fprintf(f.log, "fetch %s (%d MiB)\n", url, resp.ContentLength>>20)
	}
	if _, err := io.Copy(io.MultiWriter(tmp, h), resp.Body); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if want != "" && got != want {
		_ = tmp.Close()
		return nil, &permanentError{fmt.Errorf("GET %s: sha256 is %s, expected %s (the file changed upstream; run \"bpf-distro refresh\" if that is intended)", url, got, want)}
	}
	if err := tmp.Close(); err != nil {
		return nil, &permanentError{err}
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return nil, &permanentError{err}
	}
	dest := distro.PackageFilePath(f.cache, got)
	if err := os.Rename(tmp.Name(), dest); err != nil {
		return nil, &permanentError{err}
	}
	return os.Open(dest)
}
