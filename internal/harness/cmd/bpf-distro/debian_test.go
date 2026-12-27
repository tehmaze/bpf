package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ulikunitz/xz"

	"github.com/tehmaze/bpf/internal/harness/distro"
	"github.com/tehmaze/bpf/internal/harness/distro/distrotest"
)

// debRepoFetcher serves the deb-family fixtures as the archives do: Packages
// indexes xz-compressed (they are stored trimmed and plain), everything else
// as it is, so the whole decompression path runs.
type debRepoFetcher struct {
	inner *distrotest.DebFetcher
}

func newDebRepoFetcher() *debRepoFetcher {
	return &debRepoFetcher{inner: &distrotest.DebFetcher{Testdata: testdata}}
}

func (f *debRepoFetcher) Fetch(ctx context.Context, url, want string) (io.ReadCloser, error) {
	rc, err := f.inner.Fetch(ctx, url, want)
	if err != nil || !strings.HasSuffix(url, "/Packages.xz") {
		return rc, err
	}
	defer func() { _ = rc.Close() }()
	plain, err := io.ReadAll(rc)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	w, err := xz.NewWriter(&buf)
	if err != nil {
		return nil, err
	}
	_, _ = w.Write(plain)
	_ = w.Close()
	return io.NopCloser(&buf), nil
}

func debFixtures() (*env, *strings.Builder, *strings.Builder) {
	var out, errb strings.Builder
	e := &env{stdout: &out, stderr: &errb, newFetcher: func(string, io.Writer) fetcher { return newDebRepoFetcher() }}
	return e, &out, &errb
}

// debProfiles are the deb profiles of the compiled-in manifest, with their
// source and the dpkg record of the official image (testdata/<distro>/userspace).
var debProfiles = []struct {
	profile, source, record string
}{
	{"debian-12", "debian", "debian/userspace/debian-12.txt"},
	{"debian-13", "debian", "debian/userspace/debian-13.txt"},
	{"ubuntu-22.04", "launchpad", "ubuntu/userspace/ubuntu-22.04.txt"},
	{"ubuntu-22.04-hwe", "launchpad", "ubuntu/userspace/ubuntu-22.04-hwe.txt"},
	{"ubuntu-24.04", "launchpad", "ubuntu/userspace/ubuntu-24.04.txt"},
	{"ubuntu-24.04-hwe", "launchpad", "ubuntu/userspace/ubuntu-24.04-hwe.txt"},
	{"ubuntu-26.04", "launchpad", "ubuntu/userspace/ubuntu-26.04.txt"},
	{"ubuntu-26.04-hwe", "launchpad", "ubuntu/userspace/ubuntu-26.04-hwe.txt"},
}

// Every deb profile resolves from the recorded sources to exactly the lines
// the manifest holds: the packages and sha256s as the source's index states
// them, and the userspace index pins.
func TestRefreshReproducesTheDebManifestLines(t *testing.T) {
	want := recordedManifest(t)
	for _, tc := range debProfiles {
		t.Run(tc.profile, func(t *testing.T) {
			path := emptyManifest(t)
			e, out, errb := debFixtures()
			code := e.run(context.Background(), []string{"refresh", "-manifest", path, "-cache", t.TempDir(), "-add", tc.profile, "-source", tc.source})
			if code != exitOK {
				t.Fatalf("exit %d\n%s%s", code, out, errb)
			}
			m := loadManifestFile(t, path)
			got, wantEs := m.Profile(tc.profile), want.Profile(tc.profile)
			if len(got) != len(wantEs) || len(got) == 0 {
				t.Fatalf("entries %+v, want %+v", got, wantEs)
			}
			for i := range got {
				if got[i] != wantEs[i] {
					t.Errorf("entry %d\ngot  %+v\nwant %+v", i, got[i], wantEs[i])
				}
			}
			gotPins, wantPins := m.PinsOf(tc.profile), want.PinsOf(tc.profile)
			if len(gotPins) != len(wantPins) {
				t.Fatalf("pins %+v, want %+v", gotPins, wantPins)
			}
			for i := range gotPins {
				if gotPins[i] != wantPins[i] {
					t.Errorf("pin %d\ngot  %+v\nwant %+v", i, gotPins[i], wantPins[i])
				}
			}
		})
	}
}

// Oracle 8 for the deb family: the versions the resolver reads from the pinned
// indexes are the versions dpkg-query reports in the distro's official
// container image after installing from those snapshots (recorded by
// testdata/{debian,ubuntu}/userspace/gen.sh), and the default runtime is the
// one containers-common configures.
func TestUserspaceMatchesDpkgInTheOfficialImages(t *testing.T) {
	for _, tc := range debProfiles {
		t.Run(tc.profile, func(t *testing.T) {
			// The manifest's own pins, as bpf-distro userspace reads them.
			path := writeManifest(t, recordedManifest(t))
			e, out, errb := debFixtures()
			if code := e.run(context.Background(), []string{"userspace", "-manifest", path, "-cache", t.TempDir(), tc.profile}); code != exitOK {
				t.Fatalf("userspace: exit %d\n%s%s", code, out, errb)
			}
			var got map[string]distro.Userspace
			if err := json.Unmarshal([]byte(out.String()), &got); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			u := got[tc.profile]
			want := map[string]string{}
			for _, l := range strings.Split(strings.TrimSpace(string(readFile(t, strings.Split(tc.record, "/")...))), "\n") {
				name, ver, _ := strings.Cut(l, " ")
				want[name] = distro.StripEpoch(ver)
			}
			for name, have := range map[string]string{"systemd": u.Systemd, "libseccomp2": u.Libseccomp, "runc": u.Runc, "crun": u.Crun} {
				if have == "" || have != want[name] {
					t.Errorf("%s: resolver says %q, dpkg says %q", name, have, want[name])
				}
			}
			if u.DefaultRuntime != wantRuntime[tc.profile] {
				t.Errorf("default runtime %q, want %q", u.DefaultRuntime, wantRuntime[tc.profile])
			}
		})
	}
}

// wantRuntime is the OCI runtime each distro's containers-common package
// configures (the commented default of its containers.conf counts, as
// [distro.DefaultRuntime] documents). The five deb distros of this phase
// all say crun.
var wantRuntime = map[string]string{
	"debian-12": "crun", "debian-13": "crun",
	"ubuntu-22.04": "crun", "ubuntu-22.04-hwe": "crun",
	"ubuntu-24.04": "crun", "ubuntu-24.04-hwe": "crun",
	"ubuntu-26.04": "crun", "ubuntu-26.04-hwe": "crun",
}

func mustEmbedded(t *testing.T) *distro.Manifest {
	t.Helper()
	m, err := distro.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// recordedManifest is the manifest with its Debian and Ubuntu lines replaced by
// the ones the fixtures were recorded from (distro/testdata/{debian,ubuntu}/
// kernels.txt). The weekly refresh moves the live pins on, and the fixtures are
// of one day.
func recordedManifest(t *testing.T) *distro.Manifest {
	t.Helper()
	live, err := os.ReadFile(filepath.Join("..", "..", "distro", "kernels.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for line := range strings.Lines(string(live)) {
		f := strings.Fields(line)
		if len(f) > 1 && f[0] == "userspace" {
			f = f[1:]
		}
		if len(f) > 0 && (strings.HasPrefix(f[0], "debian-") || strings.HasPrefix(f[0], "ubuntu-")) {
			continue
		}
		b.WriteString(line)
	}
	for _, family := range []string{"debian", "ubuntu"} {
		rec, err := os.ReadFile(filepath.Join(testdata, family, "kernels.txt"))
		if err != nil {
			t.Fatal(err)
		}
		b.Write(rec)
	}
	m, err := distro.ParseManifest(b.String())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The hash a pinned Packages index or a package states is enforced: a
// resolver reading a tampered index stops.
func TestUserspaceRefusesATamperedIndex(t *testing.T) {
	m := mustEmbedded(t)
	pins := m.PinsOf("debian-12")
	r := distro.NewDebianResolver(tamperFetcher{newDebRepoFetcher()}, decompress)
	if _, err := r.Userspace(context.Background(), pins); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Errorf("tampered index: %v", err)
	}
}

// tamperFetcher fails any request that carries a hash, as the real fetcher
// does for a file that changed upstream.
type tamperFetcher struct{ inner fetcher }

func (f tamperFetcher) Fetch(ctx context.Context, url, want string) (io.ReadCloser, error) {
	if want != "" {
		return nil, &hashError{url}
	}
	return f.inner.Fetch(ctx, url, want)
}

type hashError struct{ url string }

func (e *hashError) Error() string { return "GET " + e.url + ": sha256 mismatch" }
