package distro

import (
	"bytes"
	"strings"
	"testing"
)

func TestDebKernelRelease(t *testing.T) {
	for pkg, want := range map[string]string{
		"linux-image-6.12.121+deb13-amd64-unsigned": "6.12.121+deb13-amd64",
		"linux-image-6.1.0-58-amd64-unsigned":       "6.1.0-58-amd64",
		"linux-image-unsigned-6.8.0-155-generic":    "6.8.0-155-generic",
		"linux-modules-5.15.0-208-generic":          "5.15.0-208-generic",
	} {
		if got, err := DebKernelRelease(pkg); err != nil || got != want {
			t.Errorf("DebKernelRelease(%q) = %q, %v; want %q", pkg, got, err, want)
		}
	}
	for _, bad := range []string{"linux-image-generic", "linux-image-amd64", "linux-modules-extra-6.8.0-1-generic", "bash", "linux-image-unsigned-"} {
		if _, err := DebKernelRelease(bad); err == nil {
			t.Errorf("DebKernelRelease(%q) accepted", bad)
		}
	}
}

func TestDebExtractorReadsADebianLayout(t *testing.T) {
	// The gzip stub is a Debian-style image package; the xz stubs are tested in
	// the tools module, which has the decompressor.
	e := Entry{Profile: "stub", Source: "debian", Package: "linux-image-6.12.0+stub2-amd64-unsigned_6.12.2-1_amd64"}
	k, err := DebExtractor{}.Extract(e, openDeb(t, "linux-image-6.12.0+stub2-amd64-unsigned_6.12.2-1_amd64.deb"), StdDecompress)
	if err != nil {
		t.Fatal(err)
	}
	if k.Release != "6.12.0+stub2-amd64" {
		t.Errorf("release %q", k.Release)
	}
	if rel, err := BzImageRelease(k.Image); err != nil || rel != k.Release {
		t.Errorf("image release %q, %v", rel, err)
	}
	cfg, err := ParseConfig(bytes.NewReader(k.Config))
	if err != nil || cfg["BPF_SYSCALL"] != "y" {
		t.Errorf("config: %v, %v", cfg["BPF_SYSCALL"], err)
	}
	if findings := CheckBoot(cfg); len(findings) != 0 {
		t.Errorf("the trimmed Debian 12 config should boot: %v", findings)
	}
}

func TestDebExtractorTakesTheConfigFromAnUbuntuModulesPackage(t *testing.T) {
	e := Entry{Profile: "stub", Source: "launchpad", Package: "linux-modules-6.8.0-1-generic_6.8.0-1.1_amd64"}
	k, err := DebExtractor{}.Extract(e, openDeb(t, "linux-modules-6.8.0-1-generic_6.8.0-1.1_amd64.deb"), StdDecompress)
	if err != nil {
		t.Fatal(err)
	}
	if k.Release != "6.8.0-1-generic" || k.Image != nil || k.Config == nil {
		t.Errorf("release %q image %v config %v", k.Release, k.Image != nil, k.Config != nil)
	}
}

func TestDebExtractorRefusesWhatIsNotPinned(t *testing.T) {
	stub := "linux-image-6.12.0+stub2-amd64-unsigned_6.12.2-1_amd64.deb"
	for _, tc := range []struct {
		name, pkg, want string
	}{
		{"another package", "linux-image-6.12.0+stub9-amd64-unsigned_6.12.2-1_amd64", "manifest pins"},
		{"another version", "linux-image-6.12.0+stub2-amd64-unsigned_6.12.9-1_amd64", "manifest pins"},
		{"another architecture", "linux-image-6.12.0+stub2-amd64-unsigned_6.12.2-1_arm64", "manifest pins"},
		{"not a kernel name", "bash_5.2-1_amd64", "not a kernel"},
		{"not a stem", "linux-image-6.12.0+stub2-amd64-unsigned", "name_version_arch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DebExtractor{}.Extract(Entry{Package: tc.pkg}, openDeb(t, stub), StdDecompress)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestDebExtractorChecksTheBzImageAgainstThePackage(t *testing.T) {
	ctl := "Package: linux-image-6.12.0+x-amd64-unsigned\nVersion: 1-1\nArchitecture: amd64\n"
	for _, tc := range []struct {
		name  string
		files []arMember
		want  string
	}{
		{"no kernel files", []arMember{{"./usr/share/doc/x", "hi"}}, "no vmlinuz or config"},
		{"a config that is not one", []arMember{{"./boot/config-6.12.0+x-amd64", "this is not a config\n"}}, "config"},
		{"an image that is not a bzImage", []arMember{{"./boot/vmlinuz-6.12.0+x-amd64", "MZ not a kernel"}}, "vmlinuz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deb := debArchive(t, ctl, "data.tar", tc.files...)
			e := Entry{Package: "linux-image-6.12.0+x-amd64-unsigned_1-1_amd64"}
			_, err := DebExtractor{}.Extract(e, bytes.NewReader(deb), StdDecompress)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
}
