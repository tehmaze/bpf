package distro

import (
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// maxKernelFile bounds what the extractor reads for one file, so a corrupt
// payload cannot fill the memory.
const maxKernelFile = 512 << 20

// RPMExtractor is the [Extractor] for RPM kernel packages: kernel-core and
// kernel-uek-core. It takes /lib/modules/<release>/vmlinuz and the config
// next to it.
type RPMExtractor struct{}

var _ Extractor = RPMExtractor{}

// openPayload reads the headers of the RPM at r and returns a reader over its
// cpio payload. The returned func releases the decompressor.
func openPayload(r io.Reader, dec Decompress) (*RPMInfo, *cpioReader, func(), error) {
	info, err := ReadRPM(r)
	if err != nil {
		return nil, nil, nil, err
	}
	if info.PayloadFormat != "cpio" {
		return nil, nil, nil, fmt.Errorf("%s: payload format %q, want cpio", info.NVRA(), info.PayloadFormat)
	}
	plain, err := dec(payloadFormat(info.PayloadCompressor), r)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%s: %s payload: %w", info.NVRA(), info.PayloadCompressor, err)
	}
	closeFn := func() {}
	if c, ok := plain.(io.Closer); ok {
		closeFn = func() { _ = c.Close() }
	}
	return info, newCPIOReader(plain), closeFn, nil
}

// payloadPath normalises a cpio member name: no "./" and no leading "/".
func payloadPath(name string) string { return strings.TrimPrefix(path.Clean("/"+name), "/") }

// ReadRPMFile returns the content of one regular file of an RPM, named
// without a leading "/" ("usr/share/containers/containers.conf").
func ReadRPMFile(r io.Reader, dec Decompress, file string) (*RPMInfo, []byte, error) {
	info, cr, closeFn, err := openPayload(r, dec)
	if err != nil {
		return nil, nil, err
	}
	defer closeFn()
	for {
		h, err := cr.Next()
		if errors.Is(err, io.EOF) {
			return info, nil, fmt.Errorf("%s: no /%s in the payload", info.NVRA(), file)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%s: payload: %w", info.NVRA(), err)
		}
		if payloadPath(h.Name) != file {
			continue
		}
		if !h.regular() || h.Size > maxKernelFile {
			return nil, nil, fmt.Errorf("%s: /%s is not a regular file of a sane size", info.NVRA(), file)
		}
		data := make([]byte, h.Size)
		if _, err := io.ReadFull(cr, data); err != nil {
			return nil, nil, fmt.Errorf("%s: reading /%s: %w", info.NVRA(), file, err)
		}
		return info, data, nil
	}
}

// Extract implements [Extractor].
func (RPMExtractor) Extract(e Entry, r io.Reader, dec Decompress) (*Kernel, error) {
	info, cr, closeFn, err := openPayload(r, dec)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	if info.NVRA() != e.Package {
		return nil, fmt.Errorf("package is %s, the manifest pins %s", info.NVRA(), e.Package)
	}
	release := info.KernelRelease()
	var image, config []byte
	var imagePath, configPath string
	for {
		h, err := cr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: payload: %w", e.Package, err)
		}
		name := payloadPath(h.Name)
		kind := kernelFileKind(name, release)
		if kind == "" {
			continue
		}
		if !h.regular() {
			return nil, fmt.Errorf("%s: %s is not a regular file", e.Package, name)
		}
		if h.Size > maxKernelFile {
			return nil, fmt.Errorf("%s: %s is %d bytes", e.Package, name, h.Size)
		}
		data := make([]byte, h.Size)
		if _, err := io.ReadFull(cr, data); err != nil {
			return nil, fmt.Errorf("%s: reading %s: %w", e.Package, name, err)
		}
		// /lib/modules/<release>/ is the canonical home; /boot is a fallback.
		canonical := strings.Contains(name, "lib/modules/")
		switch kind {
		case "vmlinuz":
			if image == nil || canonical {
				image, imagePath = data, name
			}
		case "config":
			if config == nil || canonical {
				config, configPath = data, name
			}
		}
	}
	if err := cr.drain(); err != nil {
		return nil, fmt.Errorf("%s: payload: %w", e.Package, err)
	}
	if image == nil && config == nil {
		return nil, fmt.Errorf("%s: no vmlinuz or config for %s in the payload", e.Package, release)
	}
	k := &Kernel{Release: release, Image: image, Config: config}
	if image != nil {
		if err := checkImageArch(e.Profile, image); err != nil {
			return nil, fmt.Errorf("%s: %s: %w", e.Package, imagePath, err)
		}
		got, err := ImageRelease(image)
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
	return k, nil
}

// kernelFileKind says whether a payload path is the kernel image or config of
// the release, and returns "vmlinuz", "config" or "".
func kernelFileKind(name, release string) string {
	for _, dir := range []string{"lib/modules/" + release + "/", "usr/lib/modules/" + release + "/"} {
		switch name {
		case dir + "vmlinuz":
			return "vmlinuz"
		case dir + "config":
			return "config"
		}
	}
	switch name {
	case "boot/vmlinuz-" + release:
		return "vmlinuz"
	case "boot/config-" + release:
		return "config"
	}
	return ""
}
