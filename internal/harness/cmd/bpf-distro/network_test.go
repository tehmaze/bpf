//go:build network

package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/tehmaze/bpf/internal/harness/distro"
)

// These tests talk to the real distribution servers and, for the boot test,
// run qemu. They are not part of the default test run:
//
//	go test -tags network ./cmd/bpf-distro
//
// They share the command's cache ($LOADCHECK_CACHE), so a second run downloads
// nothing: the AlmaLinux and Rocky vaults and Oracle's yum server are big.

func networkEnv(t *testing.T) (*env, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	var out, errb bytes.Buffer
	return &env{stdout: &out, stderr: &errb, newFetcher: func(cache string, log io.Writer) fetcher {
		return newHTTPFetcher(cache, log)
	}}, &out, &errb
}

// firstOfEachSource picks one profile per source from the compiled-in manifest.
func firstOfEachSource(t *testing.T) map[string]distro.Entry {
	t.Helper()
	m, err := distro.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	first := map[string]distro.Entry{}
	for _, p := range m.Profiles() {
		e := m.Profile(p)[0]
		if isDebSource(e.Source) {
			continue // TestNetworkDeb... in deb_network_test.go
		}
		if _, ok := first[e.Source]; !ok {
			first[e.Source] = e
		}
	}
	return first
}

// Per source: the pinned package downloads, hashes to the manifest, extracts
// to a kernel whose bzImage names the package's release; and the resolver
// still finds a kernel of the same package name at least as new as the pin
// (the manifest may be behind, never ahead).
func TestNetworkResolveFetchAndVerifyOnePackagePerSource(t *testing.T) {
	cache := defaultCache()
	for source, pinned := range firstOfEachSource(t) {
		t.Run(source+"/"+pinned.Profile, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
			defer cancel()
			f := newHTTPFetcher(cache, os.Stderr)

			rc, err := f.Fetch(ctx, pinned.URL, pinned.SHA256)
			if err != nil {
				t.Fatal(err)
			}
			k, err := distro.RPMExtractor{}.Extract(pinned, rc, decompress)
			_ = rc.Close()
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasSuffix(k.Release, ".x86_64") || k.Image == nil || k.Config == nil {
				t.Errorf("kernel %q image %v config %v", k.Release, k.Image != nil, k.Config != nil)
			}
			if findings := checkBootFindings(t, k); len(findings) > 0 {
				t.Errorf("config findings: %v", findings)
			}

			r, err := resolverFor(source, f)
			if err != nil {
				t.Fatal(err)
			}
			fresh, err := r.Resolve(ctx, pinned)
			if err != nil {
				t.Fatal(err)
			}
			pr := strings.TrimPrefix(pinned.Package, nameOf(pinned.Package)+"-")
			fr := strings.TrimPrefix(fresh[0].Package, nameOf(fresh[0].Package)+"-")
			if nameOf(fresh[0].Package) != nameOf(pinned.Package) || distro.CompareRPM(fr, pr) < 0 {
				t.Errorf("the index offers %s, older than or unlike the pinned %s", fresh[0].Package, pinned.Package)
			}
		})
	}
}

func nameOf(nvra string) string {
	// kernel-core-5.14.0-... and kernel-uek-core-5.15.0-...: the name ends before the first dash-digit.
	for i := 0; i+1 < len(nvra); i++ {
		if nvra[i] == '-' && nvra[i+1] >= '0' && nvra[i+1] <= '9' {
			return nvra[:i]
		}
	}
	return nvra
}

func checkBootFindings(t *testing.T, k *distro.Kernel) []distro.Finding {
	t.Helper()
	cfg, err := distro.ParseConfig(bytes.NewReader(k.Config))
	if err != nil {
		t.Fatal(err)
	}
	return distro.CheckBoot(cfg)
}

// TestNetworkEveryProfileFetchesAndBoots is the boot smoke test of every RPM
// profile in the manifest: download, verify, extract, boot under qemu (TCG
// unless /dev/kvm is usable) and read the guest init's answer.
func TestNetworkEveryProfileFetchesAndBoots(t *testing.T) {
	if _, err := exec.LookPath("qemu-system-x86_64"); err != nil {
		t.Skip("qemu-system-x86_64 is not installed")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("the guest binaries are built with the go command")
	}
	m, err := distro.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	cache := defaultCache()
	ctx := context.Background()
	for _, p := range m.Profiles() {
		t.Run(p, func(t *testing.T) {
			e, out, errb := networkEnv(t)
			if code := e.run(ctx, []string{"fetch", "-cache", cache, p}); code != exitOK {
				t.Fatalf("fetch: exit %d\n%s%s", code, out, errb)
			}
			e, out, errb = networkEnv(t)
			if code := e.run(ctx, []string{"boot", "-cache", cache, "-out", t.TempDir(), "-timeout", "5m", p}); code != exitOK {
				t.Fatalf("boot: exit %d\n%s%s", code, out, errb)
			}
			t.Log(strings.TrimSpace(out.String()))
		})
	}
}
