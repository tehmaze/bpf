package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A rate-limited or overloaded server is waited for: Retry-After is honored,
// and without it the wait doubles.
func TestFetcherBacksOffAndRetries(t *testing.T) {
	retryBase, retryCap = 20*time.Millisecond, time.Second
	t.Cleanup(func() { retryBase, retryCap = 2*time.Second, time.Minute })

	for _, tc := range []struct {
		name   string
		status int
		header string
		minGap time.Duration
	}{
		{"503 with Retry-After", http.StatusServiceUnavailable, "1", time.Second},
		{"429 without it", http.StatusTooManyRequests, "", 20 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if hits.Add(1) == 1 {
					if tc.header != "" {
						w.Header().Set("Retry-After", tc.header)
					}
					http.Error(w, "slow down", tc.status)
					return
				}
				_, _ = w.Write([]byte("ok"))
			}))
			defer srv.Close()
			f := newTestFetcher(t, srv)
			start := time.Now()
			got, err := fetchAll(t, f, srv.URL+"/x", "")
			if err != nil || string(got) != "ok" {
				t.Fatalf("%q, %v", got, err)
			}
			if hits.Load() != 2 || time.Since(start) < tc.minGap {
				t.Errorf("%d requests after %s, want 2 after at least %s", hits.Load(), time.Since(start), tc.minGap)
			}
		})
	}
}

func TestFetcherGivesUpAfterTheLastAttempt(t *testing.T) {
	retryBase, retryCap = time.Millisecond, 2*time.Millisecond
	t.Cleanup(func() { retryBase, retryCap = 2*time.Second, time.Minute })
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer srv.Close()
	if _, err := fetchAll(t, newTestFetcher(t, srv), srv.URL+"/x", ""); err == nil {
		t.Fatal("a server that never answers was read")
	}
	if hits.Load() != maxAttempts {
		t.Errorf("%d requests, want %d", hits.Load(), maxAttempts)
	}
}

// Requests to a snapshot host are spaced; others are not.
func TestFetcherPacesSnapshotHostsOnly(t *testing.T) {
	politeGap = 50 * time.Millisecond
	t.Cleanup(func() { politeGap = 400 * time.Millisecond })
	f := newHTTPFetcher(t.TempDir(), nil)
	start := time.Now()
	for range 3 {
		if err := f.pace(t.Context(), "https://snapshot.debian.org/mr/package/linux/"); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 100*time.Millisecond {
		t.Errorf("three snapshot requests in %s, want them spaced by 50ms", d)
	}
	start = time.Now()
	for range 3 {
		_ = f.pace(t.Context(), "https://api.launchpad.net/devel/")
	}
	if d := time.Since(start); d > 40*time.Millisecond {
		t.Errorf("unpaced requests took %s", d)
	}
}
