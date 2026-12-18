package distro_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/distro"
	"github.com/tehmaze/bpf/internal/harness/distro/distrotest"
)

func newDebian(t *testing.T) (*distro.DebianResolver, *distrotest.DebFetcher) {
	t.Helper()
	f := &distrotest.DebFetcher{Testdata: "testdata"}
	return distro.NewDebianResolver(f, distrotest.Identity), f
}

// manifest returns the Debian lines of the manifest that fetch.sh recorded the
// fixtures from (testdata/debian/kernels.txt). The live manifest moves on with
// every refresh, and the fixtures are of one day.
func manifest(t *testing.T) *distro.Manifest {
	t.Helper()
	text, err := os.ReadFile(filepath.Join("testdata", "debian", "kernels.txt"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := distro.ParseManifest(string(text))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The fixtures are recorded from the sources the manifest was resolved from,
// so resolving them again must give the manifest's lines back: package, sha256
// (from the Packages index of the moment the package first appeared) and the
// permanent /file/<sha1> URL.
func TestDebianResolveReproducesTheManifest(t *testing.T) {
	m := manifest(t)
	for _, profile := range []string{"debian-12", "debian-13"} {
		t.Run(profile, func(t *testing.T) {
			r, _ := newDebian(t)
			got, err := r.Resolve(context.Background(), distro.Entry{Profile: profile, Source: "debian"})
			if err != nil {
				t.Fatal(err)
			}
			want := m.Profile(profile)
			if len(got) != 1 || len(want) != 1 || got[0] != want[0] {
				t.Errorf("got  %+v\nwant %+v", got, want)
			}
			if !strings.HasPrefix(got[0].URL, "https://snapshot.debian.org/file/") {
				t.Errorf("url %s", got[0].URL)
			}
		})
	}
}

func TestDebianPinsReproduceTheManifest(t *testing.T) {
	m := manifest(t)
	for _, profile := range []string{"debian-12", "debian-13"} {
		t.Run(profile, func(t *testing.T) {
			r, _ := newDebian(t)
			got, err := r.Pins(context.Background(), m.Profile(profile)[0])
			if err != nil {
				t.Fatal(err)
			}
			want := m.PinsOf(profile)
			if len(got) != len(want) {
				t.Fatalf("%d pins, the manifest has %d:\n%+v", len(got), len(want), got)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Errorf("pin %d\ngot  %+v\nwant %+v", i, got[i], want[i])
				}
			}
		})
	}
}

func TestDebianResolveSkipsBackportsAndNewerSeries(t *testing.T) {
	// mr/package/linux/ lists 6.1.x~bpo11 and 6.12.x versions next to the
	// series of bookworm; the answer for bookworm is a plain 6.1.y.
	r, f := newDebian(t)
	got, err := r.Resolve(context.Background(), distro.Entry{Profile: "debian-12"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got[0].Package, "_6.1.") || strings.Contains(got[0].Package, "~") {
		t.Errorf("package %s", got[0].Package)
	}
	for _, c := range f.Calls() {
		if strings.Contains(c.URL, "6.12") {
			t.Errorf("looked at a version of another series: %s", c.URL)
		}
	}
}

func TestDebianResolverRefusesOtherProfiles(t *testing.T) {
	r, _ := newDebian(t)
	for _, p := range []string{"debian-9", "debian-12/x", "ubuntu-24.04", "rhel-9.4"} {
		if _, err := r.Resolve(context.Background(), distro.Entry{Profile: p}); err == nil {
			t.Errorf("Resolve(%q) accepted", p)
		}
		if _, err := r.Pins(context.Background(), distro.Entry{Profile: p, Package: "a_b_c"}); err == nil {
			t.Errorf("Pins(%q) accepted", p)
		}
	}
}
