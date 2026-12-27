package kernelbtf

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
)

func elfWith(t *testing.T, sections ...section) []byte {
	t.Helper()
	var shstr bytes.Buffer
	shstr.WriteByte(0)
	names := make([]uint32, len(sections)+1)
	for i, s := range sections {
		names[i] = uint32(shstr.Len())
		shstr.WriteString(s.name)
		shstr.WriteByte(0)
	}
	names[len(sections)] = uint32(shstr.Len())
	shstr.WriteString(".shstrtab")
	shstr.WriteByte(0)

	const ehsize, shentsize = 64, 64
	var body bytes.Buffer
	offs := make([]uint64, len(sections)+1)
	for i, s := range sections {
		offs[i] = uint64(ehsize + body.Len())
		body.Write(s.data)
	}
	offs[len(sections)] = uint64(ehsize + body.Len())
	body.Write(shstr.Bytes())
	shoff := uint64(ehsize + body.Len())

	le := binary.LittleEndian
	var out bytes.Buffer
	hdr := make([]byte, ehsize)
	copy(hdr, "\x7fELF")
	hdr[4], hdr[5], hdr[6] = 2, 1, 1 // 64-bit, little endian, version
	le.PutUint16(hdr[16:], 2)        // ET_EXEC
	le.PutUint16(hdr[18:], 62)       // EM_X86_64
	le.PutUint32(hdr[20:], 1)
	le.PutUint64(hdr[40:], shoff)
	le.PutUint16(hdr[52:], ehsize)
	le.PutUint16(hdr[58:], shentsize)
	le.PutUint16(hdr[60:], uint16(len(sections)+2)) // null + sections + shstrtab
	le.PutUint16(hdr[62:], uint16(len(sections)+1)) // shstrndx
	out.Write(hdr)
	out.Write(body.Bytes())
	out.Write(make([]byte, shentsize)) // null section
	sh := func(name uint32, typ uint32, off, size uint64) {
		b := make([]byte, shentsize)
		le.PutUint32(b[0:], name)
		le.PutUint32(b[4:], typ)
		le.PutUint64(b[24:], off)
		le.PutUint64(b[32:], size)
		le.PutUint64(b[48:], 1)
		out.Write(b)
	}
	for i, s := range sections {
		sh(names[i], 1, offs[i], uint64(len(s.data)))
	}
	sh(names[len(sections)], 3, offs[len(sections)], uint64(shstr.Len()))
	return out.Bytes()
}

type section struct {
	name string
	data []byte
}

func gz(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// bzImage builds a fake x86 bzImage with a setup header that points at the
// payload; the payload is followed by a four byte size trailer, as in a real
// kernel.
func bzImage(payload []byte, header bool) []byte {
	const setupSects = 2
	pOff := 0x100 // arbitrary offset into the protected-mode part
	img := make([]byte, (setupSects+1)*512+pOff)
	for i := range img {
		img[i] = 0xaa
	}
	img[offSetupSects] = setupSects
	if header {
		copy(img[offHeaderMagic:], "HdrS")
		binary.LittleEndian.PutUint32(img[offPayloadOffset:], uint32(pOff))
		binary.LittleEndian.PutUint32(img[offPayloadLength:], uint32(len(payload)+4))
	}
	img = append(img, payload...)
	return append(img, 1, 2, 3, 4)
}

func TestExtract(t *testing.T) {
	btfData := []byte("\x9f\xeb\x01\x00 pretend BTF")
	withBTF := elfWith(t, section{".text", []byte("code")}, section{".BTF", btfData})
	without := elfWith(t, section{".text", []byte("code")})

	tests := []struct {
		name string
		in   []byte
		want []byte
		err  error
	}{
		{"elf", withBTF, btfData, nil},
		{"elf without btf", without, nil, ErrNoBTF},
		{"bzImage by header", bzImage(gz(t, withBTF), true), btfData, nil},
		{"bzImage by scan", bzImage(gz(t, withBTF), false), btfData, nil},
		{"bzImage without btf", bzImage(gz(t, without), true), nil, ErrNoBTF},
		{"bzImage without btf scan", bzImage(gz(t, without), false), nil, ErrNoBTF},
		{"not a kernel", bytes.Repeat([]byte{0x55}, 4096), nil, ErrUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Extract(tt.in)
			if !errors.Is(err, tt.err) {
				t.Fatalf("err = %v, want %v", err, tt.err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Errorf("btf = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestExtractBadHeader(t *testing.T) {
	// A payload range that points outside the image falls back to scanning.
	img := bzImage(gz(t, elfWith(t, section{".BTF", []byte("x")})), true)
	binary.LittleEndian.PutUint32(img[offPayloadLength:], 1<<30)
	got, err := Extract(img)
	if err != nil || string(got) != "x" {
		t.Fatalf("Extract = %q, %v", got, err)
	}
}

func TestVersions(t *testing.T) {
	v := Versions()
	if len(v) < 14 || v[0] != "4.19" || !slices.Contains(v, "7.4") {
		t.Fatalf("Versions = %v", v)
	}
}
