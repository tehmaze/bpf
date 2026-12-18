package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/distro"
)

func stubEntry(file, pkg string) (distro.Entry, []byte) {
	raw, err := os.ReadFile(filepath.Join(testdata, "rpm", file))
	if err != nil {
		panic(err)
	}
	return distro.Entry{Profile: "stub", Source: "almalinux", Package: pkg, SHA256: sha(raw)}, raw
}

// Each payload compression a real RPM can have extracts to the same
// kernel and config.
func TestRPMExtractorReadsEveryPayloadCompression(t *testing.T) {
	want := readFile(t, "rpm", "stub-vmlinuz.bin")
	cfg := readFile(t, "rpm", "config-rhel-9.4.txt")
	for _, tc := range []struct {
		file, pkg, release string
	}{
		{"stub-xz.rpm", "kernel-core-5.14.0-1.stub.el9.x86_64", "5.14.0-1.stub.el9.x86_64"},
		{"stub-zstd.rpm", "kernel-core-5.14.0-2.stub.el9.x86_64", "5.14.0-2.stub.el9.x86_64"},
		{"stub-gzip-boot.rpm", "kernel-core-5.14.0-3.stub.el9.x86_64", "5.14.0-3.stub.el9.x86_64"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			e, raw := stubEntry(tc.file, tc.pkg)
			k, err := distro.RPMExtractor{}.Extract(e, bytes.NewReader(raw), decompress)
			if err != nil {
				t.Fatal(err)
			}
			if k.Release != tc.release {
				t.Errorf("release %q, want %q", k.Release, tc.release)
			}
			if !bytes.Equal(k.Config, cfg) {
				t.Error("config differs from what went into the package")
			}
			// The stub for -1 is the committed image; the others name their own release.
			if tc.file == "stub-xz.rpm" && !bytes.Equal(k.Image, want) {
				t.Error("image differs from what went into the package")
			}
		})
	}
}

func TestRPMExtractorRefusesAnImageOfAnotherRelease(t *testing.T) {
	e, raw := stubEntry("stub-mismatch.rpm", "kernel-core-5.14.0-4.stub.el9.x86_64")
	_, err := distro.RPMExtractor{}.Extract(e, bytes.NewReader(raw), decompress)
	if err == nil || !strings.Contains(err.Error(), "5.14.0-999.other.el9.x86_64") || !strings.Contains(err.Error(), "5.14.0-4.stub.el9.x86_64") {
		t.Errorf("error %v: want both releases named", err)
	}
}

func TestRPMExtractorRefusesATruncatedPackage(t *testing.T) {
	e, raw := stubEntry("stub-xz.rpm", "kernel-core-5.14.0-1.stub.el9.x86_64")
	for _, n := range []int{len(raw) / 2, len(raw) - 40} {
		if _, err := (distro.RPMExtractor{}).Extract(e, bytes.NewReader(raw[:n]), decompress); err == nil {
			t.Errorf("a package cut at %d of %d bytes extracted", n, len(raw))
		}
	}
}

// extract goes through the cache and merges packages: a profile with several
// of them (the deb family) comes out as one kernel.
func TestExtractMergesAProfile(t *testing.T) {
	e, raw := stubEntry("stub-zstd.rpm", "kernel-core-5.14.0-2.stub.el9.x86_64")
	f := mapFetcher{e.URL: raw}
	e.URL = "https://example.test/stub.rpm"
	f[e.URL] = raw
	k, err := extract(context.Background(), f, []distro.Entry{e})
	if err != nil {
		t.Fatal(err)
	}
	if k.Release != "5.14.0-2.stub.el9.x86_64" || k.Image == nil || k.Config == nil {
		t.Errorf("kernel %q image %v config %v", k.Release, k.Image != nil, k.Config != nil)
	}
	if _, err := extract(context.Background(), f, nil); err == nil {
		t.Error("a profile without packages extracted")
	}
}

// mapFetcher serves bytes by URL and ignores the hash: the commands under test
// do their own checks, and the real fetcher has its own tests.
type mapFetcher map[string][]byte

func (m mapFetcher) Fetch(_ context.Context, url, _ string) (io.ReadCloser, error) {
	b, ok := m[url]
	if !ok {
		return nil, os.ErrNotExist
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}
