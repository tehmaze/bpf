package distro

import (
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

// Real kernels' setup headers, cut with head(1) from the vmlinuz of the
// package each file is named after (testdata/SOURCES.md).
func TestReadBzImageRealKernels(t *testing.T) {
	for _, tc := range []struct {
		file, release, banner string
	}{
		{"rhel-9.4", "5.14.0-427.42.1.el9_4.x86_64", "(mockbuild@x64-builder02.almalinux.org) #1 SMP PREEMPT_DYNAMIC"},
		{"centos-stream-10", "6.12.0-292.el10.x86_64", "#1 SMP PREEMPT_DYNAMIC"},
		{"oracle-9-uek8", "6.12.0-209.119.7.1.el9uek.x86_64", "SMP PREEMPT_DYNAMIC"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			b, err := ReadBzImage(fixture(t, "bzimage", tc.file+".head"))
			if err != nil {
				t.Fatal(err)
			}
			if b.Release != tc.release {
				t.Errorf("release %q, want %q", b.Release, tc.release)
			}
			if !strings.Contains(b.Banner, tc.banner) {
				t.Errorf("banner %q lacks %q", b.Banner, tc.banner)
			}
			if b.Protocol < 0x020f {
				t.Errorf("boot protocol %#x, expected 2.15 or newer", b.Protocol)
			}
		})
	}
}

func TestReadBzImageStub(t *testing.T) {
	r, err := BzImageRelease(fixture(t, "rpm", "stub-vmlinuz.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if r != "5.14.0-1.stub.el9.x86_64" {
		t.Errorf("release %q", r)
	}
}

func TestReadBzImageRejects(t *testing.T) {
	good := fixture(t, "rpm", "stub-vmlinuz.bin")
	patch := func(f func(b []byte)) []byte {
		b := append([]byte(nil), good...)
		f(b)
		return b
	}
	for name, tc := range map[string]struct {
		data []byte
		want string
	}{
		"empty":         {nil, "too short"},
		"short":         {good[:0x200], "too short"},
		"no magic":      {patch(func(b []byte) { b[0x202] = 'X' }), "HdrS"},
		"no boot flag":  {patch(func(b []byte) { b[0x1fe] = 0 }), "boot flag"},
		"old protocol":  {patch(func(b []byte) { binary.LittleEndian.PutUint16(b[0x206:], 0x0201) }), "no version string"},
		"string beyond": {patch(func(b []byte) { binary.LittleEndian.PutUint16(b[0x20e:], 0xffff) }), "outside"},
		"unterminated":  {append(append([]byte(nil), good[:0x210]...), []byte(strings.Repeat("x", 600))...), "unterminated"},
		"empty string":  {patch(func(b []byte) { b[0x210] = 0 }), "empty"},
		"a gzip file":   {[]byte(strings.Repeat("\x1f\x8b", 0x200)), "HdrS"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ReadBzImage(tc.data)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want one containing %q", err, tc.want)
			}
		})
	}
}

func FuzzReadBzImage(f *testing.F) {
	for _, n := range []string{"rpm/stub-vmlinuz.bin", "bzimage/rhel-9.4.head"} {
		b, err := os.ReadFile("testdata/" + n)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := ReadBzImage(data)
		if err == nil && (b.Release == "" || strings.ContainsAny(b.Release, " \x00")) {
			t.Errorf("accepted image with release %q", b.Release)
		}
	})
}

func fixture(t *testing.T, path ...string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + strings.Join(path, "/"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
