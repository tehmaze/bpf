package main

import (
	"strings"
	"testing"
)

func TestProfileArch(t *testing.T) {
	for in, want := range map[string]string{"amd64": "x86_64", "arm64": "arm64"} {
		if got, err := profileArch(in); err != nil || got != want {
			t.Errorf("profileArch(%q) = %q, %v", in, got, err)
		}
	}

	if _, err := profileArch("mips"); err == nil {
		t.Error("no error for mips")
	}
}

func TestDistroImage(t *testing.T) {
	for _, tc := range []struct{ distro, arch, want string }{
		{"centos-stream-9", "amd64", "bpf-distro fetch centos-stream-9"},
		{"centos-stream-9", "arm64", "for amd64, not arm64"},
		{"none", "amd64", "no distro kernel"},
	} {
		c := recordConfig{distro: tc.distro, arch: tc.arch, distroCache: t.TempDir()}

		_, err := c.image(t.Context())
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s for %s: %v, want %q", tc.distro, tc.arch, err, tc.want)
		}
	}
}
