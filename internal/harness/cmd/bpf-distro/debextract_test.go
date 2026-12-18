package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/distro"
)

func debStub(t *testing.T, file string) (distro.Entry, []byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(testdata, "deb", file))
	if err != nil {
		t.Fatal(err)
	}
	stem := strings.TrimSuffix(file, ".deb")
	return distro.Entry{Profile: "stub", Source: "debian", Package: stem, SHA256: sha(raw), URL: "https://example.test/" + file}, raw
}

// Each compression a real kernel .deb can have extracts to the kernel and
// config that went into it: xz as Debian builds them, zstd and a plain tar as
// Ubuntu does.
func TestDebExtractorReadsEveryDataCompression(t *testing.T) {
	image := readFile(t, "deb", "stub-vmlinuz.bin")
	cfg := readFile(t, "deb", "config-debian-12.txt")
	for _, tc := range []struct {
		file, release string
		image, config bool
	}{
		{"linux-image-6.12.0+stub1-amd64-unsigned_6.12.1-1_amd64.deb", "6.12.0+stub1-amd64", true, true},
		{"linux-image-6.12.0+stub2-amd64-unsigned_6.12.2-1_amd64.deb", "6.12.0+stub2-amd64", true, true},
		{"linux-image-unsigned-6.8.0-1-generic_6.8.0-1.1_amd64.deb", "6.8.0-1-generic", true, false},
		{"linux-modules-6.8.0-1-generic_6.8.0-1.1_amd64.deb", "6.8.0-1-generic", false, true},
	} {
		t.Run(tc.file, func(t *testing.T) {
			e, raw := debStub(t, tc.file)
			k, err := distro.DebExtractor{}.Extract(e, bytes.NewReader(raw), decompress)
			if err != nil {
				t.Fatal(err)
			}
			if k.Release != tc.release || (k.Image != nil) != tc.image || (k.Config != nil) != tc.config {
				t.Errorf("release %q image %v config %v", k.Release, k.Image != nil, k.Config != nil)
			}
			if tc.config && !bytes.Equal(k.Config, cfg) {
				t.Error("config differs from what went into the package")
			}
			// The stub image of the first package is the committed one; the others
			// name their own release.
			if strings.Contains(tc.file, "stub1") && !bytes.Equal(k.Image, image) {
				t.Error("image differs from what went into the package")
			}
		})
	}
}

func TestDebExtractorRefusesAnImageOfAnotherRelease(t *testing.T) {
	e, raw := debStub(t, "linux-image-6.12.0+stub3-amd64-unsigned_6.12.3-1_amd64.deb")
	_, err := distro.DebExtractor{}.Extract(e, bytes.NewReader(raw), decompress)
	if err == nil || !strings.Contains(err.Error(), "6.12.0-other-amd64") || !strings.Contains(err.Error(), "6.12.0+stub3-amd64") {
		t.Errorf("error %v: want both releases named", err)
	}
}

func TestDebExtractorRefusesATruncatedPackage(t *testing.T) {
	for _, file := range []string{
		"linux-image-6.12.0+stub1-amd64-unsigned_6.12.1-1_amd64.deb",
		"linux-image-unsigned-6.8.0-1-generic_6.8.0-1.1_amd64.deb",
	} {
		e, raw := debStub(t, file)
		for _, n := range []int{100, len(raw) / 2} {
			if _, err := (distro.DebExtractor{}).Extract(e, bytes.NewReader(raw[:n]), decompress); err == nil {
				t.Errorf("%s cut at %d of %d bytes extracted", file, n, len(raw))
			}
		}
	}
}

// An Ubuntu profile is two packages: the image from one, the config from the
// other, merged into one kernel.
func TestExtractMergesAnUbuntuImageAndItsModules(t *testing.T) {
	img, imgRaw := debStub(t, "linux-image-unsigned-6.8.0-1-generic_6.8.0-1.1_amd64.deb")
	mod, modRaw := debStub(t, "linux-modules-6.8.0-1-generic_6.8.0-1.1_amd64.deb")
	img.Source, mod.Source = "launchpad", "launchpad"
	k, err := extract(context.Background(), mapFetcher{img.URL: imgRaw, mod.URL: modRaw}, []distro.Entry{img, mod})
	if err != nil {
		t.Fatal(err)
	}
	if k.Release != "6.8.0-1-generic" || k.Image == nil || k.Config == nil {
		t.Errorf("kernel %q image %v config %v", k.Release, k.Image != nil, k.Config != nil)
	}
	// The modules package alone has no kernel image to boot.
	if _, err := extract(context.Background(), mapFetcher{mod.URL: modRaw}, []distro.Entry{mod}); err == nil {
		t.Error("a modules package alone extracted to a kernel")
	}
}
