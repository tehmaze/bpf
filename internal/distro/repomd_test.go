package distro

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseRepomdOfEverySource(t *testing.T) {
	// Real repomd.xml files; the primary index is named by its own sha256 in
	// all of them, in the compression the repository chose.
	for dir, suffix := range map[string]string{
		"almalinux-9.4-baseos":    ".xml.gz",
		"rocky-9.4-baseos":        ".xml.gz",
		"centos-stream-9-baseos":  ".xml.zst",
		"centos-stream-10-baseos": ".xml.zst",
		"oracle-9-baseos":         ".xml.gz",
		"oracle-9-uekr8":          ".xml.gz",
	} {
		t.Run(dir, func(t *testing.T) {
			f, err := os.Open(filepath.Join("testdata", "repo", dir, "repomd.xml"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			m, err := ParseRepomd(f)
			if err != nil {
				t.Fatal(err)
			}
			p, ok := m.Find("primary")
			if !ok {
				t.Fatal("no primary index")
			}
			if p.ChecksumType != "sha256" || !sha256RE.MatchString(p.Checksum) {
				t.Errorf("checksum %s %q", p.ChecksumType, p.Checksum)
			}
			if !strings.HasPrefix(p.Location, "repodata/") || !strings.HasSuffix(p.Location, "primary"+suffix) {
				t.Errorf("location %q, want repodata/...primary%s", p.Location, suffix)
			}
			if p.Size <= 0 {
				t.Errorf("size %d", p.Size)
			}
			if _, ok := m.Find("nonesuch"); ok {
				t.Error("found an index that is not listed")
			}
		})
	}
}

func TestParseRepomdRejectsOtherXML(t *testing.T) {
	for _, in := range []string{"", "not xml", "<repomd></repomd>", "<html><body>404</body></html>"} {
		if _, err := ParseRepomd(strings.NewReader(in)); err == nil {
			t.Errorf("%q parsed", in)
		}
	}
}

func openPrimary(t *testing.T, dir string) *os.File {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "repo", dir, "primary.xml"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestParsePrimaryReadsRealPackages(t *testing.T) {
	pkgs, err := ParsePrimary(openPrimary(t, "almalinux-9.4-baseos"), func(name, arch string) bool { return name == "kernel-core" })
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 14 {
		t.Fatalf("%d kernel-core builds, want the 14 of the 9.4 vault", len(pkgs))
	}
	best, ok := Newest(pkgs, "kernel-core", "x86_64")
	if !ok {
		t.Fatal("no newest")
	}
	want := RPMPackage{
		Name: "kernel-core", Arch: "x86_64", Epoch: "0", Version: "5.14.0", Release: "427.42.1.el9_4",
		ChecksumType: "sha256", Checksum: "dd6db79dfa425f432062215de60d475772f8ee5bb3d612ea0fa7f596547d27e3",
		Location: "Packages/kernel-core-5.14.0-427.42.1.el9_4.x86_64.rpm", Size: 20414717,
	}
	if best != want {
		t.Errorf("got  %+v\nwant %+v", best, want)
	}
	if best.NVRA() != "kernel-core-5.14.0-427.42.1.el9_4.x86_64" || best.VR() != "5.14.0-427.42.1.el9_4" {
		t.Errorf("NVRA %s VR %s", best.NVRA(), best.VR())
	}
}

func TestParsePrimaryFilters(t *testing.T) {
	all, err := ParsePrimary(openPrimary(t, "almalinux-9.4-baseos"), nil)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]int{}
	for _, p := range all {
		names[p.Name]++
	}
	// The excerpt keeps one unrelated package, so filtering has something to drop.
	if names["bash"] != 1 || names["kernel-core"] != 14 || names["systemd"] == 0 {
		t.Errorf("package counts %v", names)
	}
	only, _ := ParsePrimary(openPrimary(t, "almalinux-9.4-baseos"), func(name, _ string) bool { return name == "bash" })
	if len(only) != 1 || only[0].Name != "bash" {
		t.Errorf("filtered to %+v", only)
	}
}

func TestNewestPrefersTheRequestedArchAndAcceptsNoarch(t *testing.T) {
	pkgs := []RPMPackage{
		{Name: "p", Arch: "i686", Epoch: "0", Version: "9", Release: "1"},
		{Name: "p", Arch: "x86_64", Epoch: "0", Version: "2", Release: "1"},
		{Name: "p", Arch: "noarch", Epoch: "0", Version: "3", Release: "1"},
		{Name: "q", Arch: "x86_64", Epoch: "0", Version: "5", Release: "1"},
	}
	got, ok := Newest(pkgs, "p", "x86_64")
	if !ok || got.Version != "3" || got.Arch != "noarch" {
		t.Errorf("newest %+v, %v (an i686 build must not count)", got, ok)
	}
	if _, ok := Newest(pkgs, "nothing", "x86_64"); ok {
		t.Error("found a package that is not there")
	}
}

func TestParsePrimaryRejectsOtherXML(t *testing.T) {
	for _, in := range []string{"", "<metadata><package><name>x", "<repomd/>", "garbage"} {
		if _, err := ParsePrimary(strings.NewReader(in), nil); err == nil {
			t.Errorf("%q parsed", in)
		}
	}
}

func FuzzParsePrimary(f *testing.F) {
	b, err := os.ReadFile("testdata/repo/centos-stream-10-baseos/primary.xml")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b[:min(len(b), 4096)])
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParsePrimary(strings.NewReader(string(data)), nil)
	})
}
