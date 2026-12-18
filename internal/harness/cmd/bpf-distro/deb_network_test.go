//go:build network

package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tehmaze/bpf/internal/harness/distro"
)

// These tests talk to snapshot.debian.org, Launchpad and snapshot.ubuntu.com;
// see network_test.go for how to run them. Boot tests of every profile,
// the deb ones included, are in TestNetworkEveryProfileFetchesAndBoots.

func isDebSource(source string) bool { return source == "debian" || source == "launchpad" }

// Per deb source: the pinned packages download, hash to the manifest, extract
// to a kernel whose bzImage names the package's release and whose config
// lets our init boot; and the resolver still finds a kernel of the same series
// at least as new as the pin (the manifest may be behind, never ahead).
func TestNetworkDebResolveFetchAndVerifyOneProfilePerSource(t *testing.T) {
	cache := defaultCache()
	m, err := distro.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"debian-12", "ubuntu-24.04-hwe"} {
		es := m.Profile(profile)
		t.Run(profile, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
			defer cancel()
			f := newHTTPFetcher(cache, os.Stderr)
			k, err := extract(ctx, f, es)
			if err != nil {
				t.Fatal(err)
			}
			if k.Image == nil || k.Config == nil {
				t.Fatalf("kernel %q image %v config %v", k.Release, k.Image != nil, k.Config != nil)
			}
			if findings := checkBootFindings(t, k); len(findings) > 0 {
				t.Errorf("config findings: %v", findings)
			}

			r, err := resolverFor(es[0].Source, f)
			if err != nil {
				t.Fatal(err)
			}
			fresh, err := r.Resolve(ctx, es[0])
			if err != nil {
				t.Fatal(err)
			}
			_, pv, _, _ := distro.SplitDebStem(es[0].Package)
			_, fv, _, _ := distro.SplitDebStem(fresh[0].Package)
			if distro.CompareDeb(fv, pv) < 0 {
				t.Errorf("the source offers %s, older than the pinned %s", fresh[0].Package, es[0].Package)
			}
			if len(fresh) != len(es) {
				t.Errorf("%d package lines, the manifest has %d", len(fresh), len(es))
			}

			// The pinned indexes still read, hashes enforced, and the userspace
			// is the manifest's: the snapshot services are permanent.
			u, err := r.Userspace(ctx, m.PinsOf(profile))
			if err != nil {
				t.Fatal(err)
			}
			if u.Systemd == "" || u.Libseccomp == "" || strings.Contains(u.Systemd, ":") {
				t.Errorf("userspace %+v", u)
			}
		})
	}
}
