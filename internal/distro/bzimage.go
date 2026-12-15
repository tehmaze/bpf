package distro

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// BzImage is what the x86 boot protocol header of a kernel image says. The
// layout is Documentation/arch/x86/boot.rst: the setup header starts at
// 0x1f1, "HdrS" sits at 0x202, and the version string is at the offset in the
// 16-bit field at 0x20e, counted from 0x200.
type BzImage struct {
	// Protocol is the boot protocol version, 0x020f for 2.15.
	Protocol uint16

	// Banner is the whole version string: "5.14.0-427.42.1.el9_4.x86_64
	// (mockbuild@...) #1 SMP PREEMPT_DYNAMIC ...".
	Banner string

	// Release is the first word of Banner, what uname -r prints.
	Release string
}

const (
	bzMagicOff   = 0x202
	bzVersionOff = 0x206
	bzKverOff    = 0x20e
	bzBootFlag   = 0x1fe
	bzMaxBanner  = 512
)

// ReadBzImage checks that data starts like an x86 bzImage and returns its
// version string. It only reads the header: the kernel proper is not
// examined.
func ReadBzImage(data []byte) (*BzImage, error) {
	if len(data) < 0x210 {
		return nil, errors.New("bzImage: too short for a setup header")
	}
	if !bytes.Equal(data[bzMagicOff:bzMagicOff+4], []byte("HdrS")) {
		return nil, errors.New("bzImage: no HdrS magic at 0x202")
	}
	if binary.LittleEndian.Uint16(data[bzBootFlag:]) != 0xaa55 {
		return nil, errors.New("bzImage: bad boot flag at 0x1fe")
	}
	b := &BzImage{Protocol: binary.LittleEndian.Uint16(data[bzVersionOff:])}
	if b.Protocol < 0x0202 {
		return nil, fmt.Errorf("bzImage: boot protocol %#04x has no version string", b.Protocol)
	}
	off := 0x200 + int(binary.LittleEndian.Uint16(data[bzKverOff:]))
	if off >= len(data) {
		return nil, errors.New("bzImage: version string lies outside the image")
	}
	s := data[off:min(len(data), off+bzMaxBanner)]
	end := bytes.IndexByte(s, 0)
	if end < 0 {
		return nil, errors.New("bzImage: unterminated version string")
	}
	b.Banner = string(s[:end])
	b.Release, _, _ = strings.Cut(b.Banner, " ")
	if b.Release == "" {
		return nil, errors.New("bzImage: empty version string")
	}
	return b, nil
}

// BzImageRelease returns the release string of a bzImage, or the reason it
// is not one.
func BzImageRelease(data []byte) (string, error) {
	b, err := ReadBzImage(data)
	if err != nil {
		return "", err
	}
	return b.Release, nil
}
