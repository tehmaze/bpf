package distro

import (
	"slices"
	"strings"
	"testing"
)

func TestProfileArch(t *testing.T) {
	for name, want := range map[string][2]string{
		"oracle-9-uek8":       {"amd64", "oracle-9-uek8"},
		"oracle-9-uek8-arm64": {"arm64", "oracle-9-uek8"},
		"rhel-9.4/rocky":      {"amd64", "rhel-9.4/rocky"},
	} {
		if got := ProfileArch(name); got != want[0] {
			t.Errorf("ProfileArch(%q) = %q, want %q", name, got, want[0])
		}

		if got := TrimArch(name); got != want[1] {
			t.Errorf("TrimArch(%q) = %q, want %q", name, got, want[1])
		}
	}
}

// arm64Image returns the start of an arm64 Image followed by text.
func arm64Image(text string) []byte {
	b := make([]byte, 64, 64+len(text))
	copy(b, "MZ")
	copy(b[arm64MagicOff:], arm64Magic)

	return append(b, text...)
}

func TestImageRelease(t *testing.T) {
	const banner = "Linux version 6.12.0-209.119.7.2.el9uek.aarch64 (mockbuild@host) (gcc 14.2.1) #1 SMP"

	// The kernel's own format strings come before the banner here.
	img := arm64Image("Linux version %s (%s)\x00Linux version \x00" + banner + "\n\x00")
	if got, err := ImageRelease(img); err != nil || got != "6.12.0-209.119.7.2.el9uek.aarch64" {
		t.Errorf("ImageRelease = %q, %v", got, err)
	}

	for name, data := range map[string][]byte{
		"no banner":     arm64Image("nothing here"),
		"format only":   arm64Image("Linux version %s (%s)\x00"),
		"cut banner":    arm64Image("Linux version 6.12"),
		"not an image":  []byte(strings.Repeat("x", 1024)),
		"shorter still": []byte("MZ"),
	} {
		if got, err := ImageRelease(data); err == nil {
			t.Errorf("%s: release %q", name, got)
		}
	}

	if err := checkImageArch("oracle-9-uek8-arm64", img); err != nil {
		t.Error(err)
	}

	if err := checkImageArch("oracle-9-uek8", img); err == nil {
		t.Error("an x86_64 profile took an arm64 image")
	}

	if err := checkImageArch("oracle-9-uek8-arm64", []byte("MZ")); err == nil {
		t.Error("an arm64 profile took another image")
	}
}

func TestCheckBootSerialConsole(t *testing.T) {
	c := Config{"ARM64": "y", "SERIAL_AMBA_PL011": "y", "SERIAL_AMBA_PL011_CONSOLE": "y"}
	for _, n := range bootNeeds {
		c[n.Option] = "y"
	}

	if f := CheckBoot(c); len(f) != 0 {
		t.Errorf("arm64: %v", f)
	}

	delete(c, "ARM64")

	missing := func(option string) bool {
		return slices.ContainsFunc(CheckBoot(c), func(f Finding) bool { return f.Option == option && f.Critical })
	}
	if !missing("SERIAL_8250") || !missing("SERIAL_8250_CONSOLE") {
		t.Errorf("x86_64 without its console: %v", CheckBoot(c))
	}
}
