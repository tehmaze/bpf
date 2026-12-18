package distro

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

// cpioArchive writes members as a newc archive, the way rpm does.
func cpioArchive(members ...[2]string) []byte {
	var b bytes.Buffer
	pad := func() {
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
	}
	write := func(name, data string, mode uint32) {
		fmt.Fprintf(&b, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
			1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name)+1, 0)
		b.WriteString(name)
		b.WriteByte(0)
		pad()
		b.WriteString(data)
		pad()
	}
	for _, m := range members {
		write(m[0], m[1], 0o100644)
	}
	write("TRAILER!!!", "", 0)
	return b.Bytes()
}

func TestCPIOReaderWalksMembersOfAnyAlignment(t *testing.T) {
	members := [][2]string{
		{"./a", ""},
		{"./lib/modules/x/vmlinuz", "12345"}, // size not a multiple of 4
		{"./b", "abcdefgh"},                  // multiple of 4
		{"./c-with-a-longer-name.txt", "xyz"},
		{"d", strings.Repeat("0123456789", 100)},
	}
	cr := newCPIOReader(bytes.NewReader(cpioArchive(members...)))
	for i, want := range members {
		h, err := cr.Next()
		if err != nil {
			t.Fatalf("member %d: %v", i, err)
		}
		if h.Name != want[0] || h.Size != int64(len(want[1])) || !h.regular() {
			t.Errorf("member %d: %+v, want %s (%d bytes)", i, h, want[0], len(want[1]))
		}
		// Read some members, skip others: Next must cope with both.
		if i%2 == 1 {
			got, err := io.ReadAll(cr)
			if err != nil || string(got) != want[1] {
				t.Errorf("member %d data %q, %v", i, got, err)
			}
		}
	}
	if _, err := cr.Next(); !errors.Is(err, io.EOF) {
		t.Errorf("after the last member: %v, want EOF", err)
	}
}

func TestCPIOReaderRejectsDamage(t *testing.T) {
	good := cpioArchive([2]string{"./f", "hello world"})
	for name, tc := range map[string]struct {
		data []byte
		want string
	}{
		"unsupported magic": {append([]byte("07070X"), good[6:]...), "magic"},
		"bad hex":           {append(append(append([]byte(nil), good[:54]...), "zzzzzzzz"...), good[62:]...), "bad header"},
		"truncated header":  {good[:50], "unexpected EOF"},
		"truncated data":    {good[:120], "unexpected EOF"},
		"no trailer":        {good[:len(good)-124], "unexpected EOF"},
	} {
		t.Run(name, func(t *testing.T) {
			cr := newCPIOReader(bytes.NewReader(tc.data))
			var err error
			for err == nil {
				if _, err = cr.Next(); err == nil {
					_, err = io.Copy(io.Discard, cr)
				}
			}
			if errors.Is(err, io.EOF) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want a failure containing %q", err, tc.want)
			}
		})
	}
}

func openFixture(t *testing.T, name string) *os.File {
	t.Helper()
	f, err := os.Open("testdata/rpm/" + name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestReadRPMHeaders(t *testing.T) {
	for _, tc := range []struct {
		file, nvra, compressor string
	}{
		{"stub-xz.rpm", "kernel-core-5.14.0-1.stub.el9.x86_64", "xz"},
		{"stub-zstd.rpm", "kernel-core-5.14.0-2.stub.el9.x86_64", "zstd"},
		{"stub-gzip-boot.rpm", "kernel-core-5.14.0-3.stub.el9.x86_64", "gzip"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			info, err := ReadRPM(openFixture(t, tc.file))
			if err != nil {
				t.Fatal(err)
			}
			if info.NVRA() != tc.nvra || info.PayloadCompressor != tc.compressor || info.PayloadFormat != "cpio" {
				t.Errorf("%+v, want %s with a %s cpio payload", info, tc.nvra, tc.compressor)
			}
			if want := info.Version + "-" + info.Release + ".x86_64"; info.KernelRelease() != want {
				t.Errorf("KernelRelease %q", info.KernelRelease())
			}
		})
	}
}

func TestReadRPMRejectsGarbageAndTruncation(t *testing.T) {
	good, err := os.ReadFile("testdata/rpm/stub-xz.rpm")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRPM(strings.NewReader(strings.Repeat("x", 4096))); err == nil || !strings.Contains(err.Error(), "not an rpm") {
		t.Errorf("garbage: %v", err)
	}
	// Every prefix that ends inside the headers is an error, never a panic.
	info, err := ReadRPM(bytes.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	_ = info
	for _, n := range []int{0, 50, 96, 100, 112, 300, 1000, 2000} {
		if _, err := ReadRPM(bytes.NewReader(good[:n])); err == nil {
			t.Errorf("a %d byte prefix parsed", n)
		}
	}
	// A header claiming absurd sizes is refused before anything is allocated.
	bad := append([]byte(nil), good...)
	bad[96+8+3] = 0xff // signature header: entry count
	bad[96+8+0] = 0xff
	if _, err := ReadRPM(bytes.NewReader(bad)); err == nil || !strings.Contains(err.Error(), "implausible") {
		t.Errorf("absurd header: %v", err)
	}
}

func TestRPMExtractorReadsLibModulesLayoutAndBootLayout(t *testing.T) {
	// The gzip stub keeps its files under /boot, the way some vendor kernels
	// do; the xz and zstd stubs are tested in the tools module, which has
	// those decompressors.
	e := Entry{Profile: "stub", Source: "almalinux", Package: "kernel-core-5.14.0-3.stub.el9.x86_64"}
	k, err := RPMExtractor{}.Extract(e, openFixture(t, "stub-gzip-boot.rpm"), StdDecompress)
	if err != nil {
		t.Fatal(err)
	}
	if k.Release != "5.14.0-3.stub.el9.x86_64" {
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
		t.Errorf("the real RHEL 9.4 config should boot: %v", findings)
	}
}

func TestRPMExtractorRefusesWhatIsNotPinned(t *testing.T) {
	e := Entry{Profile: "stub", Source: "almalinux", Package: "kernel-core-5.14.0-3.stub.el9.x86_64"}

	wrong := e
	wrong.Package = "kernel-core-5.14.0-9.stub.el9.x86_64"
	if _, err := (RPMExtractor{}).Extract(wrong, openFixture(t, "stub-gzip-boot.rpm"), StdDecompress); err == nil || !strings.Contains(err.Error(), "manifest pins") {
		t.Errorf("a package other than the pinned one: %v", err)
	}

	// The xz stub through a library that cannot read xz: an error, not garbage.
	x := Entry{Package: "kernel-core-5.14.0-1.stub.el9.x86_64"}
	if _, err := (RPMExtractor{}).Extract(x, openFixture(t, "stub-xz.rpm"), StdDecompress); err == nil || !strings.Contains(err.Error(), "xz") {
		t.Errorf("xz without a decompressor: %v", err)
	}
}

func TestReadRPMFile(t *testing.T) {
	_, data, err := ReadRPMFile(openFixture(t, "stub-gzip-boot.rpm"), StdDecompress, "boot/config-5.14.0-3.stub.el9.x86_64")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("CONFIG_BPF_SYSCALL=y")) {
		t.Errorf("config content: %.60q", data)
	}
	if _, _, err := ReadRPMFile(openFixture(t, "stub-gzip-boot.rpm"), StdDecompress, "etc/nothing"); err == nil || !strings.Contains(err.Error(), "no /etc/nothing") {
		t.Errorf("a missing file: %v", err)
	}
}

func FuzzReadRPM(f *testing.F) {
	for _, n := range []string{"stub-xz.rpm", "stub-gzip-boot.rpm"} {
		b, err := os.ReadFile("testdata/rpm/" + n)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b[:min(len(b), 2048)])
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		info, err := ReadRPM(bytes.NewReader(data))
		if err == nil && info.Name == "" {
			t.Error("accepted a package without a name")
		}
	})
}

func FuzzCPIO(f *testing.F) {
	f.Add(cpioArchive([2]string{"./a", "hello"}, [2]string{"./b", "x"}))
	f.Fuzz(func(t *testing.T, data []byte) {
		cr := newCPIOReader(bytes.NewReader(data))
		for range 64 {
			if _, err := cr.Next(); err != nil {
				return
			}
			if _, err := io.Copy(io.Discard, io.LimitReader(cr, 1<<20)); err != nil {
				return
			}
		}
	})
}
