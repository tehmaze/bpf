package kernelbtf

import (
	"bytes"
	"compress/gzip"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ErrNoBTF is returned by [Extract] for a kernel without a .BTF section.
var ErrNoBTF = errors.New("kernelbtf: kernel has no .BTF section")

// ErrUnsupported is returned by [Extract] for a payload that is not gzip.
var ErrUnsupported = errors.New("kernelbtf: unsupported kernel payload compression")

// Offsets in the x86 boot protocol's setup header.
const (
	offSetupSects    = 0x1f1
	offHeaderMagic   = 0x202 // "HdrS"
	offPayloadOffset = 0x248
	offPayloadLength = 0x24c
)

// Extract returns the .BTF section of a kernel image. kernel is a vmlinux ELF
// or an x86 bzImage whose payload is a gzip-compressed vmlinux.
func Extract(kernel []byte) ([]byte, error) {
	if bytes.HasPrefix(kernel, []byte("\x7fELF")) {
		return btfOf(kernel)
	}
	vmlinux, err := payload(kernel)
	if err != nil {
		return nil, err
	}
	return btfOf(vmlinux)
}

// btfOf opens an ELF from memory and returns its .BTF section.
func btfOf(vmlinux []byte) ([]byte, error) {
	f, err := elf.NewFile(bytes.NewReader(vmlinux))
	if err != nil {
		return nil, fmt.Errorf("kernelbtf: %w", err)
	}
	defer func() { _ = f.Close() }()
	s := f.Section(".BTF")
	if s == nil || s.Type == elf.SHT_NOBITS {
		return nil, ErrNoBTF
	}
	return s.Data()
}

// payload decompresses the payload of a bzImage. It reads the location from
// the setup header and falls back to scanning for a gzip stream.
func payload(img []byte) ([]byte, error) {
	if off, n, ok := headerPayload(img); ok {
		if out, err := gunzip(img[off : off+n]); err == nil {
			return out, nil
		} else if !errors.Is(err, ErrUnsupported) {
			return nil, err
		}
	}
	return scanPayload(img)
}

// headerPayload returns the payload range recorded in the setup header.
func headerPayload(img []byte) (off, n int, ok bool) {
	if len(img) < offPayloadLength+4 || string(img[offHeaderMagic:offHeaderMagic+4]) != "HdrS" {
		return 0, 0, false
	}
	sects := int(img[offSetupSects])
	if sects == 0 {
		sects = 4
	}
	pOff := int(binary.LittleEndian.Uint32(img[offPayloadOffset:]))
	pLen := int(binary.LittleEndian.Uint32(img[offPayloadLength:]))
	off = (sects+1)*512 + pOff
	if pLen <= 0 || pOff < 0 || off < 0 || off > len(img) || pLen > len(img)-off {
		return 0, 0, false
	}
	return off, pLen, true
}

// scanPayload looks for gzip streams in the image and returns the first that
// decompresses to an ELF.
func scanPayload(img []byte) ([]byte, error) {
	magic := []byte{0x1f, 0x8b, 0x08}
	for pos := 0; ; {
		i := bytes.Index(img[pos:], magic)
		if i < 0 {
			return nil, fmt.Errorf("%w: no gzip stream found", ErrUnsupported)
		}
		pos += i
		if out, err := gunzip(img[pos:]); err == nil && bytes.HasPrefix(out, []byte("\x7fELF")) {
			return out, nil
		}
		pos++
	}
}

// gunzip decompresses one gzip stream, ignoring whatever follows it.
func gunzip(b []byte) ([]byte, error) {
	if len(b) < 3 || b[0] != 0x1f || b[1] != 0x8b {
		return nil, ErrUnsupported
	}
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("kernelbtf: %w", err)
	}
	r.Multistream(false)
	out, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("kernelbtf: %w", err)
	}
	return out, nil
}
