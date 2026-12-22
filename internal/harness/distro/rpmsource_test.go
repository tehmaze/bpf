package distro_test

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/distro"
	"github.com/tehmaze/bpf/internal/harness/distro/distrotest"
)

func newResolver(t *testing.T, source string) (*distro.RPMResolver, *distrotest.Fetcher) {
	t.Helper()
	f := &distrotest.Fetcher{Testdata: "testdata"}
	r, err := distro.NewRPMResolver(source, f, distrotest.Identity)
	if err != nil {
		t.Fatal(err)
	}
	return r, f
}

// The newest kernel in each source's index, as the index states it. The
// indexes are the committed excerpts of testdata/repo (SOURCES.md); the
// rolling ones describe the day they were fetched.
func TestResolveFindsTheNewestKernelOfEachSource(t *testing.T) {
	for _, tc := range []struct {
		source, profile string
		want            distro.Entry
	}{
		{"almalinux", "rhel-9.4", distro.Entry{
			Package: "kernel-core-5.14.0-427.42.1.el9_4.x86_64",
			SHA256:  "dd6db79dfa425f432062215de60d475772f8ee5bb3d612ea0fa7f596547d27e3",
			URL:     "https://vault.almalinux.org/9.4/BaseOS/x86_64/os/Packages/kernel-core-5.14.0-427.42.1.el9_4.x86_64.rpm",
		}},
		{"rocky", "rhel-9.4/rocky", distro.Entry{
			Package: "kernel-core-5.14.0-427.42.1.el9_4.x86_64",
			SHA256:  "1c985c84a23b63133a809f8a0db333c386c5328911c857769e63abc60096c231",
			URL:     "https://dl.rockylinux.org/vault/rocky/9.4/BaseOS/x86_64/os/Packages/k/kernel-core-5.14.0-427.42.1.el9_4.x86_64.rpm",
		}},
		// The mirror prunes; the pin is the signed build in koji, which keeps everything.
		{"centos", "centos-stream-9", distro.Entry{
			Package: "kernel-core-5.14.0-772.el9.x86_64",
			SHA256:  "afd55d0ea4eaff5ffa85966c3fc0708c74d232f0bfe55720d5ef44fa2b6a420c",
			URL:     "https://kojihub.stream.centos.org/kojifiles/packages/kernel/5.14.0/772.el9/data/signed/8483c65d/x86_64/kernel-core-5.14.0-772.el9.x86_64.rpm",
		}},
		{"centos", "centos-stream-10", distro.Entry{
			Package: "kernel-core-6.12.0-292.el10.x86_64",
			SHA256:  "3d378f5d8c2003b3076317d1852d5194727261cdbbc2041afe054eb7c04af7af",
			URL:     "https://kojihub.stream.centos.org/kojifiles/packages/kernel/6.12.0/292.el10/data/signed/8483c65d/x86_64/kernel-core-6.12.0-292.el10.x86_64.rpm",
		}},
		{"oracle", "oracle-9-rhck", distro.Entry{
			Package: "kernel-core-5.14.0-741.35.1.el9_9.x86_64",
			SHA256:  "13566d1c42711a3b73e9f6cc82b7aced4b1f6c5a809d5f24af2d1871c3b33c8f",
			URL:     "https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/getPackage/kernel-core-5.14.0-741.35.1.el9_9.x86_64.rpm",
		}},
		{"oracle", "oracle-9-uek7", distro.Entry{
			Package: "kernel-uek-core-5.15.0-327.226.5.2.el9uek.x86_64",
			SHA256:  "034877da1ea2d1234ce14f6ede27577a1e73e324d2fa14b28c96abd108ecf11e",
			URL:     "https://yum.oracle.com/repo/OracleLinux/OL9/UEKR7/x86_64/getPackage/kernel-uek-core-5.15.0-327.226.5.2.el9uek.x86_64.rpm",
		}},
		{"oracle", "oracle-9-uek8-arm64", distro.Entry{
			Package: "kernel-uek-core-6.12.0-209.119.7.2.el9uek.aarch64",
			SHA256:  "ae3f2821305b59f5f3e14ee8c6c974819de4014dab1a377b90f98f2adb9fe108",
			URL:     "https://yum.oracle.com/repo/OracleLinux/OL9/UEKR8/aarch64/getPackage/kernel-uek-core-6.12.0-209.119.7.2.el9uek.aarch64.rpm",
		}},
		{"oracle", "oracle-9-uek8", distro.Entry{
			Package: "kernel-uek-core-6.12.0-209.119.7.1.el9uek.x86_64",
			SHA256:  "f67d5ea732301979b4f6dd569ab44787ca6ad56f93d6147ab1f8e9a1554467fc",
			URL:     "https://yum.oracle.com/repo/OracleLinux/OL9/UEKR8/x86_64/getPackage/kernel-uek-core-6.12.0-209.119.7.1.el9uek.x86_64.rpm",
		}},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			r, f := newResolver(t, tc.source)
			got, err := r.Resolve(context.Background(), distro.Entry{Profile: tc.profile, Source: tc.source})
			if err != nil {
				t.Fatal(err)
			}
			tc.want.Profile, tc.want.Source = tc.profile, tc.source
			if len(got) != 1 || got[0] != tc.want {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
			// The primary index is requested by the checksum repomd.xml states:
			// the fetcher verifies it, the resolver must ask for the right one.
			md := parseRepomdFixture(t, f.Calls()[0].URL)
			prim, _ := md.Find("primary")
			last := f.Calls()[len(f.Calls())-1]
			if !strings.HasSuffix(last.URL, prim.Location) || last.SHA256 != prim.Checksum {
				t.Errorf("primary requested as %+v, repomd says %s %s", last, prim.Location, prim.Checksum)
			}
		})
	}
}

func parseRepomdFixture(t *testing.T, url string) *distro.Repomd {
	t.Helper()
	for base, dir := range distrotest.Repos {
		if strings.HasPrefix(url, base) {
			f, err := os.Open(filepath.Join("testdata", "repo", dir, "repomd.xml"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			md, err := distro.ParseRepomd(f)
			if err != nil {
				t.Fatal(err)
			}
			return md
		}
	}
	t.Fatalf("no fixture for %s", url)
	return nil
}

func TestResolvePicksTheNewestZStreamNotTheLastListed(t *testing.T) {
	// The AlmaLinux 9.4 excerpt lists 14 kernel-core builds from 427.13.1 to
	// 427.42.1; 427.9 would sort after 427.42 as text.
	r, _ := newResolver(t, "almalinux")
	got, err := r.Resolve(context.Background(), distro.Entry{Profile: "rhel-9.4", Source: "almalinux"})
	if err != nil || !strings.Contains(got[0].Package, "427.42.1") {
		t.Errorf("%+v, %v", got, err)
	}
}

func TestPinsAreTheHashOfTheIndexesRead(t *testing.T) {
	r, f := newResolver(t, "almalinux")
	pins, err := r.Pins(context.Background(), distro.Entry{Profile: "rhel-9.4", Source: "almalinux"})
	if err != nil {
		t.Fatal(err)
	}
	if len(pins) != 2 {
		t.Fatalf("pins %+v", pins)
	}
	want := []distro.Pin{
		{Profile: "rhel-9.4", Source: "almalinux", URL: "https://vault.almalinux.org/9.4/BaseOS/x86_64/os/repodata/repomd.xml", SHA256: "bf876dedffc91c86a5018c3b82e08224371bf63e13ae57b7a706f07a6c85bd7a"},
		{Profile: "rhel-9.4", Source: "almalinux", URL: "https://vault.almalinux.org/9.4/AppStream/x86_64/os/repodata/repomd.xml", SHA256: "dcb1ea73b9319590ed6f7179d8adf1ebec6c96155bf03b9cfe381df717d75c7a"},
	}
	for i := range want {
		if pins[i] != want[i] {
			t.Errorf("pin %d: %+v, want %+v", i, pins[i], want[i])
		}
	}
	// Discovery reads a moving repomd.xml without a hash to check.
	if c := f.Calls()[0]; c.SHA256 != "" || !strings.HasSuffix(c.URL, "repomd.xml") {
		t.Errorf("first request %+v", c)
	}
}

func TestUserspaceRefusesAnIndexThatMoved(t *testing.T) {
	r, _ := newResolver(t, "almalinux")
	pins := []distro.Pin{{Profile: "rhel-9.4", Source: "almalinux",
		URL: "https://vault.almalinux.org/9.4/BaseOS/x86_64/os/repodata/repomd.xml", SHA256: strings.Repeat("0", 64)}}
	_, err := r.Userspace(context.Background(), pins)
	if err == nil || !strings.Contains(err.Error(), "expected "+strings.Repeat("0", 64)) {
		t.Errorf("error %v: a repomd.xml that does not match its pin must be refused", err)
	}
	if _, err := r.Userspace(context.Background(), nil); err == nil {
		t.Error("no pins gave an answer")
	}
	bad := []distro.Pin{{URL: "https://vault.almalinux.org/9.4/BaseOS/x86_64/os/", SHA256: strings.Repeat("0", 64)}}
	if _, err := r.Userspace(context.Background(), bad); err == nil || !strings.Contains(err.Error(), "not a repomd.xml URL") {
		t.Errorf("a pin that is not a repomd.xml: %v", err)
	}
}

func TestResolverRejectsProfilesOfOtherSources(t *testing.T) {
	for _, tc := range []struct{ source, profile string }{
		{"almalinux", "centos-stream-9"},
		{"almalinux", "rhel-9.4/rocky"},
		{"rocky", "rhel-9.4"},
		{"centos", "rhel-9.4"},
		{"oracle", "oracle-9"},
		{"oracle", "oracle-9-uek"},
	} {
		r, _ := newResolver(t, tc.source)
		if _, err := r.Resolve(context.Background(), distro.Entry{Profile: tc.profile}); err == nil {
			t.Errorf("%s resolved profile %s", tc.source, tc.profile)
		}
	}
	if _, err := distro.NewRPMResolver("debian", nil, nil); err == nil || !strings.Contains(err.Error(), "almalinux") {
		t.Errorf("an unknown source: %v", err)
	}
}

func TestResolveReportsAFailingSource(t *testing.T) {
	r, err := distro.NewRPMResolver("oracle", failFetcher{}, distrotest.Identity)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Resolve(context.Background(), distro.Entry{Profile: "oracle-9-rhck"}); err == nil {
		t.Error("a failing fetch resolved")
	}
}

type failFetcher struct{}

func (failFetcher) Fetch(context.Context, string, string) (io.ReadCloser, error) {
	return nil, os.ErrNotExist
}

func TestDefaultRuntime(t *testing.T) {
	for _, tc := range []struct{ file, want string }{
		// containers-common on EL9 sets runtime = "crun" explicitly.
		{"almalinux-9.4.conf", "crun"},
		// On EL10 only the commented default remains, and it names crun too.
		{"centos-stream-10.conf", "crun"},
	} {
		raw, err := os.ReadFile(filepath.Join("testdata", "containers", tc.file))
		if err != nil {
			t.Fatal(err)
		}
		if got := distro.DefaultRuntime(raw); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.file, got, tc.want)
		}
	}
	for conf, want := range map[string]string{
		"":                      "",
		"#runtime = \"crun\"\n": "crun",
		"#runtime = \"crun\"\nruntime = \"runc\"\n": "runc", // the active line wins
		"runtime_supports_json = [\"crun\"]\n":      "",     // another key
		"  runtime = \"youki\"  \n":                 "youki",
	} {
		if got := distro.DefaultRuntime([]byte(conf)); got != want {
			t.Errorf("DefaultRuntime(%q) = %q, want %q", conf, got, want)
		}
	}
}

func TestCrossCheckProfilePinsTheBaseProfilesBuildWhenTheSourceHasIt(t *testing.T) {
	r, _ := newResolver(t, "rocky")
	ctx := context.Background()

	// Rocky's 9.4 index lists older builds too; asked for one, a cross-check
	// profile returns exactly that build.
	const base = "kernel-core-5.14.0-427.28.1.el9_4.x86_64"
	got, err := r.Resolve(ctx, distro.Entry{Profile: "rhel-9.4/rocky", Package: base})
	if err != nil || got[0].Package != base {
		t.Fatalf("%+v, %v: want %s", got, err, base)
	}
	if !strings.HasSuffix(got[0].URL, "/"+base+".rpm") || len(got[0].SHA256) != 64 {
		t.Errorf("entry %+v", got[0])
	}

	// A build the source does not have (Rocky lags AlmaLinux at times): the newest.
	got, err = r.Resolve(ctx, distro.Entry{Profile: "rhel-9.4/rocky", Package: "kernel-core-5.14.0-999.el9_4.x86_64"})
	if err != nil || got[0].Package != "kernel-core-5.14.0-427.42.1.el9_4.x86_64" {
		t.Errorf("fallback: %+v, %v", got, err)
	}
}

func TestOrdinaryProfileIgnoresItsOldPinAndTakesTheNewest(t *testing.T) {
	r, _ := newResolver(t, "almalinux")
	got, err := r.Resolve(context.Background(), distro.Entry{Profile: "rhel-9.4", Package: "kernel-core-5.14.0-427.28.1.el9_4.x86_64"})
	if err != nil || got[0].Package != "kernel-core-5.14.0-427.42.1.el9_4.x86_64" {
		t.Errorf("a stale pin held the refresh back: %+v, %v", got, err)
	}
}
