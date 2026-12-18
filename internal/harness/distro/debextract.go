package distro

import (
	"archive/tar"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strings"
)

// DebExtractor is the [Extractor] for the kernel packages of Debian and
// Ubuntu. Debian's linux-image-<release>-unsigned holds /boot/vmlinuz-<release>
// and /boot/config-<release>. Ubuntu splits them: linux-image-unsigned-<release>
// holds the image and linux-modules-<release> the config, so a profile has two
// entries and the caller merges the kernels ([Kernel.Merge]).
type DebExtractor struct{}

var _ Extractor = DebExtractor{}

var (
	// Debian: linux-image-6.12.121+deb13-amd64-unsigned.
	debianImageRE = regexp.MustCompile(`^linux-image-(\d[^_ ]*)-unsigned$`)

	// Ubuntu: linux-image-unsigned-6.8.0-155-generic.
	ubuntuImageRE = regexp.MustCompile(`^linux-image-unsigned-(\d[^_ ]*)$`)

	// Ubuntu: linux-modules-6.8.0-155-generic.
	ubuntuModulesRE = regexp.MustCompile(`^linux-modules-(\d[^_ ]*)$`)
)

// DebKernelRelease returns the kernel release a kernel package of Debian or
// Ubuntu is named for, as uname -r prints it: "6.12.121+deb13-amd64" for
// linux-image-6.12.121+deb13-amd64-unsigned.
func DebKernelRelease(pkg string) (string, error) {
	for _, re := range []*regexp.Regexp{debianImageRE, ubuntuImageRE, ubuntuModulesRE} {
		if m := re.FindStringSubmatch(pkg); m != nil {
			return m[1], nil
		}
	}
	return "", fmt.Errorf("%q is not a kernel image or modules package", pkg)
}

// Extract implements [Extractor]. The package's own control file must name
// the package and version of e.Package.
func (DebExtractor) Extract(e Entry, r io.Reader, dec Decompress) (*Kernel, error) {
	name, version, arch, err := SplitDebStem(e.Package)
	if err != nil {
		return nil, err
	}
	release, err := DebKernelRelease(name)
	if err != nil {
		return nil, err
	}
	var image, config []byte
	var imagePath, configPath string
	sawControl := false
	err = WalkDeb(r, dec, func(part string, h *tar.Header, body io.Reader) error {
		p := DebPath(h.Name)
		if part == DebControl {
			if p != "control" {
				return nil
			}
			sawControl = true
			return checkControl(name, version, arch, body, h.Size)
		}
		kind := kernelFileKind(p, release)
		if kind == "" {
			return nil
		}
		if h.Typeflag != tar.TypeReg {
			return fmt.Errorf("%s is not a regular file", p)
		}
		if h.Size > maxKernelFile {
			return fmt.Errorf("%s is %d bytes", p, h.Size)
		}
		data := make([]byte, h.Size)
		if _, err := io.ReadFull(body, data); err != nil {
			return fmt.Errorf("reading %s: %w", p, noEOF(err))
		}
		switch kind {
		case "vmlinuz":
			image, imagePath = data, p
		case "config":
			config, configPath = data, p
		}
		if image != nil && config != nil {
			return fs.SkipAll
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", e.Package, err)
	}
	if !sawControl {
		return nil, fmt.Errorf("%s: no control file", e.Package)
	}
	if image == nil && config == nil {
		return nil, fmt.Errorf("%s: no vmlinuz or config for %s in the package", e.Package, release)
	}
	if image != nil {
		got, err := BzImageRelease(image)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", e.Package, imagePath, err)
		}
		if got != release {
			return nil, fmt.Errorf("%s: %s says release %q, the package says %q", e.Package, imagePath, got, release)
		}
	}
	if config != nil {
		if _, err := ParseConfig(strings.NewReader(string(config))); err != nil {
			return nil, fmt.Errorf("%s: %s: %w", e.Package, configPath, err)
		}
	}
	return &Kernel{Release: release, Image: image, Config: config}, nil
}

// checkControl reads the control file in body and compares package, version
// and architecture with the manifest's package name.
func checkControl(name, version, arch string, body io.Reader, size int64) error {
	if size > 1<<20 {
		return fmt.Errorf("control file of %d bytes", size)
	}
	ctl, err := ParseControl(io.LimitReader(body, size))
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	if got := ctl.Get("Package"); got != name {
		return fmt.Errorf("package is %s, the manifest pins %s", got, name)
	}
	if got := StripEpoch(ctl.Get("Version")); got != version {
		return fmt.Errorf("package %s is version %s, the manifest pins %s", name, got, version)
	}
	if got := ctl.Get("Architecture"); got != arch {
		return fmt.Errorf("package %s is for %s, the manifest pins %s", name, got, arch)
	}
	return nil
}
