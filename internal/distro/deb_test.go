package distro

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"testing"
)

// arMember is a member to put in a test archive.
type arMember struct {
	name string
	data string
}

// arArchive builds an ar archive by hand, GNU style (short names with a
// trailing slash), padding odd members to an even length.
func arArchive(members ...arMember) []byte {
	var b bytes.Buffer
	b.WriteString(arMagic)
	for _, m := range members {
		fmt.Fprintf(&b, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", m.name+"/", 0, 0, 0, "100644", len(m.data))
		b.WriteString(m.data)
		if len(m.data)%2 == 1 {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

// tarArchive builds a tar of regular files, in order.
func tarArchive(t testing.TB, members ...arMember) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, m := range members {
		if err := w.WriteHeader(&tar.Header{Name: m.name, Mode: 0o644, Size: int64(len(m.data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(m.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gz(t testing.TB, data []byte) string {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// debArchive builds a .deb from a control file and data files, with the data
// tar compressed the way dataName says (data.tar or data.tar.gz).
func debArchive(t testing.TB, control string, dataName string, data ...arMember) []byte {
	t.Helper()
	ctl := gz(t, tarArchive(t, arMember{"./control", control}))
	d := string(tarArchive(t, data...))
	if strings.HasSuffix(dataName, ".gz") {
		d = gz(t, []byte(d))
	}
	return arArchive(arMember{"debian-binary", "2.0\n"}, arMember{"control.tar.gz", ctl}, arMember{dataName, d})
}

func TestArReaderWalksMembersOfAnyLength(t *testing.T) {
	ms := []arMember{{"debian-binary", "2.0\n"}, {"odd", "xyz"}, {"empty", ""}, {"even", "ab"}}
	ar := NewArReader(bytes.NewReader(arArchive(ms...)))
	for _, want := range ms {
		h, err := ar.Next()
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(ar)
		if err != nil || h.Name != want.name || string(got) != want.data || h.Size != int64(len(want.data)) {
			t.Errorf("member %q: header %+v data %q, %v", want.name, h, got, err)
		}
	}
	if _, err := ar.Next(); !errors.Is(err, io.EOF) {
		t.Errorf("after the last member: %v", err)
	}
}

func TestArReaderSkipsWhatTheCallerLeft(t *testing.T) {
	ar := NewArReader(bytes.NewReader(arArchive(arMember{"a", "12345"}, arMember{"b", "z"})))
	if _, err := ar.Next(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(ar, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	h, err := ar.Next()
	if err != nil || h.Name != "b" {
		t.Fatalf("next member: %+v, %v", h, err)
	}
}

func TestArReaderReadsBSDLongNames(t *testing.T) {
	name := "a-rather-long-member-name.tar"
	var b bytes.Buffer
	b.WriteString(arMagic)
	fmt.Fprintf(&b, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", fmt.Sprintf("#1/%d", len(name)), 0, 0, 0, "100644", len(name)+3)
	b.WriteString(name + "abc\n")
	ar := NewArReader(&b)
	h, err := ar.Next()
	if err != nil || h.Name != name || h.Size != 3 {
		t.Fatalf("%+v, %v", h, err)
	}
	if got, _ := io.ReadAll(ar); string(got) != "abc" {
		t.Errorf("data %q", got)
	}
}

func TestArReaderRejectsDamage(t *testing.T) {
	good := arArchive(arMember{"a", "hello"})
	for _, tc := range []struct {
		name string
		data []byte
		want string
	}{
		{"empty", nil, "magic"},
		{"not ar", []byte("!<tar>\nxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"), "not an ar"},
		{"short header", good[:20], "member header"},
		{"bad terminator", append(append([]byte{}, good[:len(arMagic)+58]...), "XX"...), "terminator"},
		{"bad size", bytes.Replace(good, []byte("5         `"), []byte("x5        `"), 1), "size"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewArReader(bytes.NewReader(tc.data)).Next()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
	// A member cut short reads as a truncation, not as its end.
	ar := NewArReader(bytes.NewReader(good[:len(good)-4]))
	if _, err := ar.Next(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(ar); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("truncated member: %v", err)
	}
}

func openDeb(t *testing.T, name string) *os.File {
	t.Helper()
	f, err := os.Open("testdata/deb/" + name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestWalkDebReportsControlThenData(t *testing.T) {
	var seen []string
	err := WalkDeb(openDeb(t, "linux-image-6.12.0+stub2-amd64-unsigned_6.12.2-1_amd64.deb"), StdDecompress, func(part string, h *tar.Header, _ io.Reader) error {
		seen = append(seen, part+":"+DebPath(h.Name))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"control:", "control:control", "data:", "data:boot", "data:boot/config-6.12.0+stub2-amd64", "data:boot/vmlinuz-6.12.0+stub2-amd64"}
	if strings.Join(seen, " ") != strings.Join(want, " ") {
		t.Errorf("entries %q, want %q", seen, want)
	}
}

func TestWalkDebReadsAnUncompressedDataTar(t *testing.T) {
	// Ubuntu builds its kernel packages with an uncompressed data.tar.
	var got []string
	err := WalkDeb(openDeb(t, "linux-modules-6.8.0-1-generic_6.8.0-1.1_amd64.deb"), StdDecompress, func(part string, h *tar.Header, _ io.Reader) error {
		if part == DebData && h.Typeflag == tar.TypeReg {
			got = append(got, DebPath(h.Name))
		}
		return nil
	})
	if err != nil || len(got) != 1 || got[0] != "boot/config-6.8.0-1-generic" {
		t.Errorf("files %q, %v", got, err)
	}
}

func TestWalkDebStopsOnSkipAll(t *testing.T) {
	n := 0
	err := WalkDeb(openDeb(t, "linux-image-6.12.0+stub2-amd64-unsigned_6.12.2-1_amd64.deb"), StdDecompress, func(string, *tar.Header, io.Reader) error {
		n++
		return fs.SkipAll
	})
	if err != nil || n != 1 {
		t.Errorf("%d entries, %v", n, err)
	}
}

func TestWalkDebWithoutADecompressorSaysWhich(t *testing.T) {
	err := WalkDeb(openDeb(t, "linux-image-6.12.0+stub1-amd64-unsigned_6.12.1-1_amd64.deb"), StdDecompress, func(string, *tar.Header, io.Reader) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "xz") {
		t.Errorf("an xz package through the standard library: %v", err)
	}
}

func TestWalkDebRejectsWhatIsNotADeb(t *testing.T) {
	ctl := gz(t, tarArchive(t, arMember{"./control", "Package: x\n"}))
	for _, tc := range []struct {
		name string
		data []byte
		want string
	}{
		{"not ar", []byte("hello"), "ar"},
		{"no debian-binary first", arArchive(arMember{"control.tar.gz", ctl}), "debian-binary"},
		{"version 3", arArchive(arMember{"debian-binary", "3.0\n"}), "version"},
		{"unknown compression", arArchive(arMember{"debian-binary", "2.0\n"}, arMember{"data.tar.lzma", "x"}), "compression"},
		{"damaged tar", arArchive(arMember{"debian-binary", "2.0\n"}, arMember{"data.tar", strings.Repeat("x", 1024)}), "data.tar"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := WalkDeb(bytes.NewReader(tc.data), StdDecompress, func(string, *tar.Header, io.Reader) error { return nil })
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestReadDebFileAndControl(t *testing.T) {
	data, err := ReadDebFile(openDeb(t, "linux-modules-6.8.0-1-generic_6.8.0-1.1_amd64.deb"), StdDecompress, "boot/config-6.8.0-1-generic")
	if err != nil || !bytes.Contains(data, []byte("CONFIG_BPF_SYSCALL=y")) {
		t.Errorf("config: %.60q, %v", data, err)
	}
	if _, err := ReadDebFile(openDeb(t, "linux-modules-6.8.0-1-generic_6.8.0-1.1_amd64.deb"), StdDecompress, "etc/nothing"); err == nil || !strings.Contains(err.Error(), "no /etc/nothing") {
		t.Errorf("a missing file: %v", err)
	}
	ctl, err := ReadDebControl(openDeb(t, "linux-modules-6.8.0-1-generic_6.8.0-1.1_amd64.deb"), StdDecompress)
	if err != nil || ctl.Get("package") != "linux-modules-6.8.0-1-generic" || ctl.Get("Version") != "6.8.0-1.1" {
		t.Errorf("control %v, %v", ctl, err)
	}
	if !strings.Contains(ctl.Get("Description"), "\nNot a kernel") {
		t.Errorf("continuation line lost: %q", ctl.Get("Description"))
	}
}

func FuzzArReader(f *testing.F) {
	f.Add(arArchive(arMember{"debian-binary", "2.0\n"}, arMember{"odd", "xyz"}))
	f.Add([]byte(arMagic))
	f.Fuzz(func(t *testing.T, data []byte) {
		ar := NewArReader(bytes.NewReader(data))
		for range 64 {
			if _, err := ar.Next(); err != nil {
				return
			}
			if _, err := io.Copy(io.Discard, io.LimitReader(ar, 1<<20)); err != nil {
				return
			}
		}
	})
}

// FuzzWalkDeb covers the ar reader, the compression dispatch and the tar
// reader together, on mutations of real packages.
func FuzzWalkDeb(f *testing.F) {
	for _, n := range []string{"linux-image-6.12.0+stub2-amd64-unsigned_6.12.2-1_amd64.deb", "linux-modules-6.8.0-1-generic_6.8.0-1.1_amd64.deb"} {
		b, err := os.ReadFile("testdata/deb/" + n)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		n := 0
		_ = WalkDeb(bytes.NewReader(data), StdDecompress, func(_ string, h *tar.Header, body io.Reader) error {
			if n++; n > 256 {
				return fs.SkipAll
			}
			_, err := io.Copy(io.Discard, io.LimitReader(body, 1<<20))
			return err
		})
	})
}

func isDebSource(source string) bool { return source == "debian" || source == "launchpad" }

// The deb lines of the compiled-in manifest are consistent with themselves
// and with how their sources resolve: the file name in the URL, the profile
// names the resolvers accept, one image first (and for Ubuntu the modules
// package of the same release), and pinned indexes.
func TestEmbeddedManifestDebFamily(t *testing.T) {
	m, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, name := range m.Profiles() {
		es := m.Profile(name)
		if !isDebSource(es[0].Source) {
			continue
		}
		seen++
		var releases []string
		for i, e := range es {
			pkg, _, _, err := SplitDebStem(e.Package)
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			rel, err := DebKernelRelease(pkg)
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			releases = append(releases, rel)
			if !strings.HasSuffix(e.URL, "/"+e.Package+".deb") && e.Source != "debian" {
				t.Errorf("%s: URL %s does not end in /%s.deb", name, e.URL, e.Package)
			}
			if (i == 0) != strings.HasPrefix(pkg, "linux-image-") {
				t.Errorf("%s: the first line must be the image, and only it: %s", name, e.Package)
			}
		}
		switch es[0].Source {
		case "debian":
			if len(es) != 1 {
				t.Errorf("%s: %d package lines, want the image only", name, len(es))
			}
			if _, err := debianSuiteOf(name); err != nil {
				t.Error(err)
			}
		case "launchpad":
			if len(es) != 2 || releases[0] != releases[len(releases)-1] {
				t.Errorf("%s: want the image and the modules package of one release, got %v", name, releases)
			}
			if _, err := ubuntuTargetOf(name); err != nil {
				t.Error(err)
			}
		}
		pins := m.PinsOf(name)
		if len(pins) < 3 {
			t.Errorf("%s: %d userspace indexes", name, len(pins))
		}
		for _, p := range pins {
			if p.Source != es[0].Source || !strings.HasSuffix(p.URL, "/Packages.xz") {
				t.Errorf("%s: index %+v", name, p)
			}
		}
	}
	if seen < 8 {
		t.Errorf("%d deb profiles, want debian-12, debian-13 and the Ubuntu GA and HWE profiles", seen)
	}
}
