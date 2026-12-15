package distro

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// RPM header tags and types, from rpm's rpmtag.h.
const (
	tagName              = 1000
	tagVersion           = 1001
	tagRelease           = 1002
	tagEpoch             = 1003
	tagArch              = 1022
	tagPayloadFormat     = 1124
	tagPayloadCompressor = 1125

	rpmTypeInt32  = 4
	rpmTypeString = 6

	// Limits from rpm's header.c: a header with more is corrupt.
	maxHeaderIndex = 65536
	maxHeaderData  = 256 << 20
)

var (
	leadMagic   = []byte{0xed, 0xab, 0xee, 0xdb}
	headerMagic = []byte{0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0}
)

// RPMInfo is what the header of an RPM says about the package.
type RPMInfo struct {
	Name, Version, Release, Arch string

	// Epoch is 0 when the package has none.
	Epoch uint32

	// PayloadFormat is "cpio".
	PayloadFormat string

	// PayloadCompressor is "xz", "zstd", "gzip" and so on.
	PayloadCompressor string
}

// NVRA returns name-version-release.arch, the package file name without
// ".rpm" and the stem of the manifest's package column.
func (i RPMInfo) NVRA() string {
	return fmt.Sprintf("%s-%s-%s.%s", i.Name, i.Version, i.Release, i.Arch)
}

// KernelRelease returns what uname -r prints for a kernel package of this
// header: version-release.arch.
func (i RPMInfo) KernelRelease() string {
	return fmt.Sprintf("%s-%s.%s", i.Version, i.Release, i.Arch)
}

// ReadRPM reads the lead and the headers of an RPM from r and returns what
// they say. It leaves r at the start of the compressed payload.
func ReadRPM(r io.Reader) (*RPMInfo, error) {
	lead := make([]byte, 96)
	if _, err := io.ReadFull(r, lead); err != nil {
		return nil, fmt.Errorf("rpm lead: %w", err)
	}
	if !bytes.HasPrefix(lead, leadMagic) {
		return nil, errors.New("not an rpm: bad lead magic")
	}
	// The signature header is padded to a multiple of 8 bytes.
	if _, err := readHeader(r, true); err != nil {
		return nil, fmt.Errorf("rpm signature header: %w", err)
	}
	h, err := readHeader(r, false)
	if err != nil {
		return nil, fmt.Errorf("rpm header: %w", err)
	}
	info := &RPMInfo{
		Name:              h.str(tagName),
		Version:           h.str(tagVersion),
		Release:           h.str(tagRelease),
		Arch:              h.str(tagArch),
		Epoch:             h.int32(tagEpoch),
		PayloadFormat:     h.str(tagPayloadFormat),
		PayloadCompressor: h.str(tagPayloadCompressor),
	}
	if info.Name == "" || info.Version == "" || info.Release == "" {
		return nil, errors.New("rpm header lacks name, version or release")
	}
	return info, nil
}

type rpmHeader struct {
	entries map[uint32]rpmEntry
	data    []byte
}

type rpmEntry struct {
	typ, off, count uint32
}

func readHeader(r io.Reader, pad bool) (*rpmHeader, error) {
	intro := make([]byte, 16)
	if _, err := io.ReadFull(r, intro); err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(intro, headerMagic) {
		return nil, errors.New("bad header magic")
	}
	nindex := binary.BigEndian.Uint32(intro[8:])
	hsize := binary.BigEndian.Uint32(intro[12:])
	if nindex == 0 || nindex > maxHeaderIndex || hsize > maxHeaderData {
		return nil, fmt.Errorf("implausible header: %d entries, %d data bytes", nindex, hsize)
	}
	index := make([]byte, 16*nindex)
	if _, err := io.ReadFull(r, index); err != nil {
		return nil, err
	}
	data := make([]byte, hsize)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, err
	}
	if pad {
		if p := (8 - hsize%8) % 8; p > 0 {
			if _, err := io.CopyN(io.Discard, r, int64(p)); err != nil {
				return nil, err
			}
		}
	}
	h := &rpmHeader{entries: make(map[uint32]rpmEntry, nindex), data: data}
	for i := range nindex {
		e := index[16*i:]
		off := binary.BigEndian.Uint32(e[8:])
		if off > hsize {
			return nil, fmt.Errorf("entry %d points past the header data", i)
		}
		h.entries[binary.BigEndian.Uint32(e)] = rpmEntry{
			typ:   binary.BigEndian.Uint32(e[4:]),
			off:   off,
			count: binary.BigEndian.Uint32(e[12:]),
		}
	}
	return h, nil
}

// str returns the first string of a string tag, "" when absent.
func (h *rpmHeader) str(tag uint32) string {
	e, ok := h.entries[tag]
	if !ok || e.typ != rpmTypeString {
		return ""
	}
	s := h.data[e.off:]
	if i := bytes.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	return string(s)
}

// int32 returns the first value of an int32 tag, 0 when absent.
func (h *rpmHeader) int32(tag uint32) uint32 {
	e, ok := h.entries[tag]
	if !ok || e.typ != rpmTypeInt32 || e.count == 0 || uint64(e.off)+4 > uint64(len(h.data)) {
		return 0
	}
	return binary.BigEndian.Uint32(h.data[e.off:])
}

// payloadFormat names the compression for [Decompress]: rpm's "lzma" is xz's
// predecessor, and the xz reader handles it.
func payloadFormat(compressor string) string {
	switch strings.ToLower(compressor) {
	case "", "identity":
		return ""
	case "gzip":
		return "gzip"
	case "bzip2":
		return "bzip2"
	case "xz", "lzma":
		return "xz"
	case "zstd":
		return "zstd"
	}
	return compressor
}
