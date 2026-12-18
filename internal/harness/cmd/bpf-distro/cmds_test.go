package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/harness/distro"
	"github.com/tehmaze/bpf/internal/harness/vmrun"
)

// fixtures is a testEnv over the repository fixtures.
func fixtures() (*env, *strings.Builder, *strings.Builder) {
	var out, errb strings.Builder
	e := &env{stdout: &out, stderr: &errb, newFetcher: func(string, io.Writer) fetcher { return newRepoFetcher() }}
	return e, &out, &errb
}

func emptyManifest(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "kernels.txt")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func loadManifestFile(t *testing.T, path string) *distro.Manifest {
	t.Helper()
	m, err := distro.ParseManifest(string(mustRead(t, path)))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRefreshAddsAProfileFromItsSource(t *testing.T) {
	path := emptyManifest(t)
	e, out, errb := fixtures()
	code := e.run(context.Background(), []string{"refresh", "-manifest", path, "-cache", t.TempDir(), "-add", "rhel-9.4", "-source", "almalinux"})
	if code != exitOK {
		t.Fatalf("exit %d\n%s%s", code, out, errb)
	}
	m := loadManifestFile(t, path)
	es := m.Profile("rhel-9.4")
	if len(es) != 1 {
		t.Fatalf("entries %+v", es)
	}
	want := distro.Entry{
		Profile: "rhel-9.4", Source: "almalinux", Package: "kernel-core-5.14.0-427.42.1.el9_4.x86_64",
		SHA256: "dd6db79dfa425f432062215de60d475772f8ee5bb3d612ea0fa7f596547d27e3",
		URL:    "https://vault.almalinux.org/9.4/BaseOS/x86_64/os/Packages/kernel-core-5.14.0-427.42.1.el9_4.x86_64.rpm",
	}
	if es[0] != want {
		t.Errorf("entry %+v\nwant  %+v", es[0], want)
	}
	pins := m.PinsOf("rhel-9.4")
	if len(pins) != 2 {
		t.Fatalf("pins %+v", pins)
	}
	// The pin is the hash of the repomd.xml that was read.
	if got := sha(readFile(t, "repo", "almalinux-9.4-baseos", "repomd.xml")); pins[0].SHA256 != got || !strings.HasSuffix(pins[0].URL, "/BaseOS/x86_64/os/repodata/repomd.xml") {
		t.Errorf("BaseOS pin %+v, want sha %s", pins[0], got)
	}
	if !strings.Contains(out.String(), "new") {
		t.Errorf("output %q", out)
	}
}

func TestRefreshLeavesAnUpToDateManifestAlone(t *testing.T) {
	path := emptyManifest(t)
	args := []string{"refresh", "-manifest", path, "-cache", t.TempDir()}
	e, _, _ := fixtures()
	if code := e.run(context.Background(), append(args, "-add", "rhel-9.4", "-source", "almalinux")); code != exitOK {
		t.Fatal("seed refresh failed")
	}
	before := mustRead(t, path)
	st, _ := os.Stat(path)

	e, out, errb := fixtures()
	if code := e.run(context.Background(), args); code != exitOK {
		t.Fatalf("exit %d\n%s%s", code, out, errb)
	}
	if !strings.Contains(out.String(), "unchanged") || strings.Contains(out.String(), "wrote") {
		t.Errorf("output %q: want unchanged and no write", out)
	}
	after := mustRead(t, path)
	if string(before) != string(after) {
		t.Error("the manifest changed")
	}
	if st2, _ := os.Stat(path); !st2.ModTime().Equal(st.ModTime()) {
		t.Error("the manifest file was rewritten")
	}
}

func TestRefreshMovesAStalePin(t *testing.T) {
	const old = "kernel-core-5.14.0-427.13.1.el9_4.x86_64"
	m := &distro.Manifest{}
	m.Replace("rhel-9.4",
		[]distro.Entry{{Profile: "rhel-9.4", Source: "almalinux", Package: old, SHA256: strings.Repeat("a", 64), URL: "https://vault.almalinux.org/9.4/BaseOS/x86_64/os/Packages/" + old + ".rpm"}},
		[]distro.Pin{{Profile: "rhel-9.4", Source: "almalinux", URL: "https://vault.almalinux.org/9.4/BaseOS/x86_64/os/repodata/repomd.xml", SHA256: strings.Repeat("b", 64)}})
	path := writeManifest(t, m)

	e, out, errb := fixtures()
	code := e.run(context.Background(), []string{"refresh", "-manifest", path, "-cache", t.TempDir()})
	if code != exitOK {
		t.Fatalf("exit %d\n%s%s", code, out, errb)
	}
	if !strings.Contains(out.String(), old+" -> kernel-core-5.14.0-427.42.1.el9_4.x86_64") {
		t.Errorf("output %q", out)
	}
	got := loadManifestFile(t, path)
	if p := got.Profile("rhel-9.4")[0].Package; p != "kernel-core-5.14.0-427.42.1.el9_4.x86_64" {
		t.Errorf("manifest has %s", p)
	}
	// The kernel moved, so the userspace indexes were pinned again, both of them.
	if pins := got.PinsOf("rhel-9.4"); len(pins) != 2 || pins[0].SHA256 == strings.Repeat("b", 64) {
		t.Errorf("pins %+v", pins)
	}
}

func TestRefreshDoesNotRePinUserspaceWhenTheKernelIsCurrent(t *testing.T) {
	path := emptyManifest(t)
	args := []string{"refresh", "-manifest", path, "-cache", t.TempDir()}
	e, _, _ := fixtures()
	if code := e.run(context.Background(), append(args, "-add", "rhel-9.4", "-source", "almalinux")); code != exitOK {
		t.Fatal("seed refresh failed")
	}
	// Age the pins by hand: a rolling repository moves its repomd.xml every
	// day, and a weekly refresh must not churn the manifest for that.
	m := loadManifestFile(t, path)
	aged := append([]distro.Pin(nil), m.PinsOf("rhel-9.4")...)
	aged[0].SHA256 = strings.Repeat("c", 64)
	m.Replace("rhel-9.4", m.Profile("rhel-9.4"), aged)
	if err := os.WriteFile(path, []byte(m.Format()), 0o644); err != nil {
		t.Fatal(err)
	}

	e, out, _ := fixtures()
	if code := e.run(context.Background(), args); code != exitOK || !strings.Contains(out.String(), "unchanged") {
		t.Fatalf("exit %d, output %q", code, out)
	}
	if got := loadManifestFile(t, path).PinsOf("rhel-9.4")[0].SHA256; got != strings.Repeat("c", 64) {
		t.Errorf("pin was re-pinned to %s", got)
	}

	e, out, _ = fixtures()
	if code := e.run(context.Background(), append(args, "-userspace")); code != exitOK || !strings.Contains(out.String(), "pins changed") {
		t.Fatalf("-userspace: exit %d, output %q", code, out)
	}
	if got := loadManifestFile(t, path).PinsOf("rhel-9.4")[0].SHA256; got == strings.Repeat("c", 64) {
		t.Error("-userspace did not re-pin")
	}
}

func TestRefreshReportsAChangedHashAndKeepsThePin(t *testing.T) {
	const pkg = "kernel-core-5.14.0-427.42.1.el9_4.x86_64"
	m := &distro.Manifest{}
	m.Replace("rhel-9.4", []distro.Entry{{Profile: "rhel-9.4", Source: "almalinux", Package: pkg, SHA256: strings.Repeat("a", 64), URL: "https://vault.almalinux.org/x/" + pkg + ".rpm"}}, nil)
	path := writeManifest(t, m)
	before := mustRead(t, path)

	e, out, errb := fixtures()
	code := e.run(context.Background(), []string{"refresh", "-manifest", path, "-cache", t.TempDir()})
	if code != exitFindings || !strings.Contains(errb.String(), "changed hash upstream") {
		t.Errorf("exit %d\n%s%s", code, out, errb)
	}
	if string(mustRead(t, path)) != string(before) {
		t.Error("a changed hash was re-pinned silently")
	}
}

func TestRefreshKeepsGoingAfterAFailingProfile(t *testing.T) {
	m := &distro.Manifest{}
	for _, p := range []struct{ name, source string }{{"zzz-bad", "nosuchsource"}, {"rhel-9.4", "almalinux"}} {
		m.Replace(p.name, []distro.Entry{{Profile: p.name, Source: p.source, Package: "kernel-core-1-1.x86_64", SHA256: strings.Repeat("a", 64), URL: "https://example.org/k.rpm"}}, nil)
	}
	path := writeManifest(t, m)
	e, out, errb := fixtures()
	code := e.run(context.Background(), []string{"refresh", "-manifest", path, "-cache", t.TempDir()})
	if code != exitFindings || !strings.Contains(errb.String(), `unknown source "nosuchsource"`) {
		t.Errorf("exit %d\n%s%s", code, out, errb)
	}
	if !strings.Contains(out.String(), "rhel-9.4") || loadManifestFile(t, path).Profile("rhel-9.4")[0].Package != "kernel-core-5.14.0-427.42.1.el9_4.x86_64" {
		t.Errorf("the good profile was not refreshed: %s", out)
	}
}

func TestRefreshUsageErrors(t *testing.T) {
	path := emptyManifest(t)
	for name, args := range map[string][]string{
		"add without source": {"refresh", "-manifest", path, "-add", "rhel-9.4"},
		"unknown profile":    {"refresh", "-manifest", path, "nope"},
		"bad flag":           {"refresh", "-nosuchflag"},
	} {
		t.Run(name, func(t *testing.T) {
			e, _, _ := fixtures()
			if code := e.run(context.Background(), args); code != exitUsage {
				t.Errorf("exit %d, want %d", code, exitUsage)
			}
		})
	}
	e, _, _ := fixtures()
	if code := e.run(context.Background(), nil); code != exitUsage {
		t.Errorf("no command: exit %d", code)
	}
	if code := e.run(context.Background(), []string{"frobnicate"}); code != exitUsage {
		t.Errorf("unknown command: exit %d", code)
	}
}

// Oracle 8: the versions the resolver reads from a pinned index are the
// versions rpm reports in the distro's own container image after installing
// from that repository snapshot (testdata/userspace, recorded by gen.sh), and
// the default runtime is the one containers-common configures.
func TestUserspaceMatchesRpmInTheOfficialImages(t *testing.T) {
	for _, tc := range []struct {
		record  string // testdata/userspace/<record>.txt
		profile string
		source  string
	}{
		{"almalinux-9.4", "rhel-9.4", "almalinux"},
		{"rocky-9.4", "rhel-9.4/rocky", "rocky"},
		{"centos-stream-9", "centos-stream-9", "centos"},
		{"centos-stream-10", "centos-stream-10", "centos"},
		{"oracle-9", "oracle-9-rhck", "oracle"},
		{"oracle-9", "oracle-9-uek7", "oracle"},
		{"oracle-9", "oracle-9-uek8", "oracle"},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			path := emptyManifest(t)
			base := []string{"-manifest", path, "-cache", t.TempDir()}
			e, out, errb := fixtures()
			if code := e.run(context.Background(), append([]string{"refresh", "-add", tc.profile, "-source", tc.source}, base...)); code != exitOK {
				t.Fatalf("refresh: exit %d\n%s%s", code, out, errb)
			}
			e, out, errb = fixtures()
			if code := e.run(context.Background(), append([]string{"userspace"}, append(base, tc.profile)...)); code != exitOK {
				t.Fatalf("userspace: exit %d\n%s%s", code, out, errb)
			}
			var got map[string]distro.Userspace
			if err := json.Unmarshal([]byte(out.String()), &got); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			u := got[tc.profile]
			want := map[string]string{}
			for _, l := range strings.Split(strings.TrimSpace(string(readFile(t, "userspace", tc.record+".txt"))), "\n") {
				name, ver, _ := strings.Cut(l, " ")
				want[name] = ver
			}
			for name, have := range map[string]string{"systemd": u.Systemd, "libseccomp": u.Libseccomp, "runc": u.Runc, "crun": u.Crun} {
				if have != want[name] {
					t.Errorf("%s: resolver says %q, rpm says %q", name, have, want[name])
				}
			}
			if u.DefaultRuntime != "crun" {
				t.Errorf("default runtime %q, want crun (containers-common's containers.conf)", u.DefaultRuntime)
			}
		})
	}
}

func TestUserspaceNeedsAPin(t *testing.T) {
	m := &distro.Manifest{}
	m.Replace("rhel-9.4", []distro.Entry{{Profile: "rhel-9.4", Source: "almalinux", Package: "kernel-core-1-1.x86_64", SHA256: strings.Repeat("a", 64), URL: "https://example.org/k.rpm"}}, nil)
	e, _, errb := fixtures()
	code := e.run(context.Background(), []string{"userspace", "-manifest", writeManifest(t, m), "-cache", t.TempDir()})
	if code != exitFindings || !strings.Contains(errb.String(), "no userspace line") {
		t.Errorf("exit %d\n%s", code, errb)
	}
}

// stubManifest pins the xz stub package, served from srv.
func stubManifest(t *testing.T, srv *httptest.Server) (path string, e distro.Entry) {
	t.Helper()
	raw := readFile(t, "rpm", "stub-xz.rpm")
	e = distro.Entry{Profile: "stub-9", Source: "almalinux", Package: "kernel-core-5.14.0-1.stub.el9.x86_64", SHA256: sha(raw), URL: srv.URL + "/stub.rpm"}
	m := &distro.Manifest{}
	m.Replace("stub-9", []distro.Entry{e}, nil)
	return writeManifest(t, m), e
}

func httpEnv(srv *httptest.Server) (*env, *strings.Builder, *strings.Builder) {
	var out, errb strings.Builder
	return &env{stdout: &out, stderr: &errb, newFetcher: func(cache string, _ io.Writer) fetcher {
		f := newHTTPFetcher(cache, nil)
		f.client = srv.Client()
		return f
	}}, &out, &errb
}

func TestFetchExtractAndListEndToEnd(t *testing.T) {
	raw := readFile(t, "rpm", "stub-xz.rpm")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) }))
	defer srv.Close()
	path, entry := stubManifest(t, srv)
	cache := t.TempDir()
	run := func(args ...string) (int, string, string) {
		e, out, errb := httpEnv(srv)
		code := e.run(context.Background(), append(args[:1:1], append([]string{"-manifest", path, "-cache", cache}, args[1:]...)...))
		return code, out.String(), errb.String()
	}

	if code, out, _ := run("list"); code != exitOK || !strings.Contains(out, "not extracted") {
		t.Errorf("list before: %d %q", code, out)
	}
	// Offline extraction needs the package in the cache.
	if code, _, errb := run("extract"); code != exitFindings || !strings.Contains(errb, "not in the cache") {
		t.Errorf("extract before fetch: %d %q", code, errb)
	}

	code, out, errb := run("fetch")
	if code != exitOK || !strings.Contains(out, "5.14.0-1.stub.el9.x86_64") || !strings.Contains(out, "config ok") {
		t.Fatalf("fetch: %d\n%s%s", code, out, errb)
	}
	dir := distro.KernelDir(cache, entry.SHA256)
	if got, _ := os.ReadFile(filepath.Join(dir, distro.KernelImageFile)); string(got) != string(readFile(t, "rpm", "stub-vmlinuz.bin")) {
		t.Error("the cached vmlinuz is not the stub image")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, distro.KernelReleaseFile)); string(got) != "5.14.0-1.stub.el9.x86_64\n" {
		t.Errorf("release file %q", got)
	}
	if code, out, _ := run("list"); code != exitOK || !strings.Contains(out, "extracted 5.14.0-1.stub.el9.x86_64") {
		t.Errorf("list after: %d %q", code, out)
	}

	// With the package cached, extract works with the server gone.
	srv.Close()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if code, out, errb := run("extract"); code != exitOK || !strings.Contains(out, "config ok") {
		t.Errorf("offline extract: %d\n%s%s", code, out, errb)
	}
}

func TestFetchRefusesATamperedPackage(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not the package"))
	}))
	defer srv.Close()
	path, _ := stubManifest(t, srv)
	cache := t.TempDir()
	e, out, errb := httpEnv(srv)
	code := e.run(context.Background(), []string{"fetch", "-manifest", path, "-cache", cache})
	if code != exitFindings || !strings.Contains(errb.String(), "sha256 is") {
		t.Errorf("exit %d\n%s%s", code, out, errb)
	}
	if _, err := os.Stat(filepath.Join(cache, "distro")); err == nil {
		t.Error("something was extracted from an unverified package")
	}
}

// fakeQEMU writes a shell script that prints a canned console log.
func fakeQEMU(t *testing.T, console string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "console")
	if err := os.WriteFile(log, []byte(console), 0o644); err != nil {
		t.Fatal(err)
	}
	qemu := filepath.Join(dir, "qemu")
	if err := os.WriteFile(qemu, []byte("#!/bin/sh\ncat "+log+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return qemu
}

func TestBootChecksWhatTheGuestReports(t *testing.T) {
	raw := readFile(t, "rpm", "stub-xz.rpm")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) }))
	defer srv.Close()
	path, _ := stubManifest(t, srv)
	cache := t.TempDir()
	if e, out, errb := httpEnv(srv); e.run(context.Background(), []string{"fetch", "-manifest", path, "-cache", cache}) != exitOK {
		t.Fatalf("fetch: %s%s", out, errb)
	}
	dummy := filepath.Join(t.TempDir(), "bin")
	if err := os.WriteFile(dummy, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	boot := func(console string) (int, string, string) {
		e, out, errb := httpEnv(srv)
		code := e.run(context.Background(), []string{"boot", "-manifest", path, "-cache", cache, "-out", t.TempDir(),
			"-qemu", fakeQEMU(t, console), "-init-binary", dummy, "-test-binary", dummy, "-accel", "tcg"})
		return code, out.String(), errb.String()
	}

	ok := vmrun.Marker + " START 5.14.0-1.stub.el9.x86_64\nguest: bpffs true\n" + vmrun.Marker + " EXIT 0 \n"
	if code, out, errb := boot(ok); code != exitOK || !strings.Contains(out, "stub-9") || !strings.HasSuffix(strings.TrimSpace(out), "ok") {
		t.Errorf("healthy guest: %d\n%s%s", code, out, errb)
	}
	for name, tc := range map[string]struct{ console, want string }{
		"never started": {"[    0.1] Kernel panic - not syncing\n", "never reported"},
		"wrong kernel":  {vmrun.Marker + " START 6.1.0\n" + vmrun.Marker + " EXIT 0 \n", `guest runs "6.1.0"`},
		"program fails": {vmrun.Marker + " START 5.14.0-1.stub.el9.x86_64\n" + vmrun.Marker + " EXIT 3 exit status 3\n", "exited with 3"},
		"no exit":       {vmrun.Marker + " START 5.14.0-1.stub.el9.x86_64\n", "exited with"},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, errb := boot(tc.console)
			if code != exitFindings || !strings.Contains(errb, tc.want) || !strings.Contains(out, "FAIL") {
				t.Errorf("exit %d\nstdout %q\nstderr %q", code, out, errb)
			}
		})
	}

	// An unextracted kernel says what to run.
	e, _, errb := httpEnv(srv)
	if code := e.run(context.Background(), []string{"boot", "-manifest", path, "-cache", t.TempDir(), "-out", t.TempDir(), "-init-binary", dummy, "-test-binary", dummy}); code != exitFindings || !strings.Contains(errb.String(), `bpf-distro fetch stub-9`) {
		t.Errorf("unextracted: %d %q", code, errb)
	}
}

func TestRefreshKeepsACrossCheckOnTheBaseProfilesBuild(t *testing.T) {
	const pinned = "kernel-core-5.14.0-427.28.1.el9_4.x86_64"
	const stale = "kernel-core-5.14.0-427.13.1.el9_4.x86_64"
	m := &distro.Manifest{}
	for _, p := range []struct{ name, source, pkg string }{{"rhel-9.4", "almalinux", pinned}, {"rhel-9.4/rocky", "rocky", stale}} {
		m.Replace(p.name, []distro.Entry{{Profile: p.name, Source: p.source, Package: p.pkg, SHA256: strings.Repeat("a", 64), URL: "https://example.org/" + p.pkg + ".rpm"}}, nil)
	}
	path := writeManifest(t, m)
	e, out, errb := fixtures()
	// Only the cross-check is refreshed: it follows what its base profile pins,
	// not the newest build in Rocky's index.
	if code := e.run(context.Background(), []string{"refresh", "-manifest", path, "-cache", t.TempDir(), "rhel-9.4/rocky"}); code != exitOK {
		t.Fatalf("exit %d\n%s%s", code, out, errb)
	}
	got := loadManifestFile(t, path)
	if p := got.Profile("rhel-9.4/rocky")[0]; p.Package != pinned || p.SHA256 == strings.Repeat("a", 64) {
		t.Errorf("cross-check entry %+v: want the base's build with Rocky's own hash", p)
	}
	if p := got.Profile("rhel-9.4")[0].Package; p != pinned {
		t.Errorf("the base profile moved to %s", p)
	}
}
