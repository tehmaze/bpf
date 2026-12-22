package distro

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// arm64Suffix ends the name of a profile of an arm64 kernel.
const arm64Suffix = "-arm64"

// ProfileArch returns the architecture of the kernel of a profile, a GOARCH
// value: "arm64" for a name such as "oracle-9-uek8-arm64", else "amd64".
func ProfileArch(profile string) string {
	if strings.HasSuffix(profile, arm64Suffix) {
		return "arm64"
	}

	return "amd64"
}

// TrimArch returns the name of a profile without its architecture:
// "oracle-9-uek8" for "oracle-9-uek8-arm64".
func TrimArch(profile string) string { return strings.TrimSuffix(profile, arm64Suffix) }

// The arm64 boot header is Documentation/arch/arm64/booting.rst: the magic
// "ARM\x64" sits at 56.
const (
	arm64MagicOff = 56
	arm64Magic    = "ARM\x64"
	arm64Banner   = "Linux version "
)

func isARM64Image(data []byte) bool {
	return len(data) > arm64MagicOff && bytes.HasPrefix(data[arm64MagicOff:], []byte(arm64Magic))
}

// ImageRelease returns the release string (uname -r) of a kernel image that
// qemu boots: an x86 bzImage or an uncompressed arm64 Image. An arm64 image
// has no version field, so its release is read from the kernel's banner.
func ImageRelease(data []byte) (string, error) {
	if !isARM64Image(data) {
		return BzImageRelease(data)
	}

	// The kernel has the text more than once, as a format string too.
	for rest := data; ; {
		i := bytes.Index(rest, []byte(arm64Banner))
		if i < 0 {
			return "", errors.New("arm64 Image: no version banner")
		}

		rest = rest[i+len(arm64Banner):]

		release, _, ok := bytes.Cut(rest[:min(len(rest), 128)], []byte(" ("))
		if ok && len(release) > 0 && release[0] >= '0' && release[0] <= '9' && !bytes.ContainsAny(release, "\x00\n %") {
			return string(release), nil
		}
	}
}

// rpmArch returns the architecture of the packages of a profile as RPM names
// it.
func rpmArch(profile string) string {
	if ProfileArch(profile) == "arm64" {
		return "aarch64"
	}

	return "x86_64"
}

// checkImageArch returns an error for an image of another architecture than
// that of the profile.
func checkImageArch(profile string, data []byte) error {
	got := "amd64"
	if isARM64Image(data) {
		got = "arm64"
	}

	if want := ProfileArch(profile); got != want {
		return fmt.Errorf("the image is for %s, the profile for %s", got, want)
	}

	return nil
}
