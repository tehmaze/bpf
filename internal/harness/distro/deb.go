package distro

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"
)

// arMagic starts every ar archive; each member header ends in arFmag.
const (
	arMagic = "!<arch>\n"
	arFmag  = "`\n"

	// arHeaderLen is the size of a member header.
	arHeaderLen = 60

	// maxArMember bounds the size an ar member may claim, so a corrupt
	// header cannot make a caller allocate or skip absurd amounts.
	maxArMember = 1 << 40
)

// ArHeader is the header of one ar member.
type ArHeader struct {
	// Name is the member name, without the GNU trailing "/".
	Name string

	// Size is the length of the member's data in bytes.
	Size int64
}

// ArReader reads an ar archive, the container of a .deb. It works on an
// already-decompressed stream (a .deb is not compressed as a whole) and needs
// no seeking. Names of the common (GNU, short) form and of the BSD "#1/N"
// form are understood; the GNU long-name table is not, which no .deb uses.
type ArReader struct {
	r      io.Reader
	start  bool
	remain int64
	pad    bool
	err    error
}

// NewArReader returns an [ArReader] over r.
func NewArReader(r io.Reader) *ArReader { return &ArReader{r: r} }

// Next advances to the next member. It returns [io.EOF] after the last one.
func (a *ArReader) Next() (*ArHeader, error) {
	if a.err != nil {
		return nil, a.err
	}
	h, err := a.next()
	if err != nil {
		a.err = err
	}
	return h, err
}

func (a *ArReader) next() (*ArHeader, error) {
	if !a.start {
		magic := make([]byte, len(arMagic))
		if _, err := io.ReadFull(a.r, magic); err != nil {
			return nil, fmt.Errorf("ar: reading the magic: %w", noEOF(err))
		}
		if string(magic) != arMagic {
			return nil, errors.New("ar: not an ar archive")
		}
		a.start = true
	}
	// Skip what the caller left of the previous member, and its padding.
	if a.remain > 0 {
		if _, err := io.CopyN(io.Discard, a.r, a.remain); err != nil {
			return nil, fmt.Errorf("ar: skipping a member: %w", noEOF(err))
		}
	}
	if a.pad {
		var one [1]byte
		if _, err := io.ReadFull(a.r, one[:]); err != nil {
			return nil, fmt.Errorf("ar: skipping the padding: %w", noEOF(err))
		}
	}
	a.remain, a.pad = 0, false

	var hdr [arHeaderLen]byte
	if n, err := io.ReadFull(a.r, hdr[:]); err != nil {
		if n == 0 && errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, fmt.Errorf("ar: reading a member header: %w", noEOF(err))
	}
	if string(hdr[58:60]) != arFmag {
		return nil, errors.New("ar: bad member header terminator")
	}
	size, err := strconv.ParseInt(strings.TrimSpace(string(hdr[48:58])), 10, 64)
	if err != nil || size < 0 || size > maxArMember {
		return nil, fmt.Errorf("ar: bad member size %q", strings.TrimSpace(string(hdr[48:58])))
	}
	name := strings.TrimRight(string(hdr[:16]), " ")
	if rest, ok := strings.CutPrefix(name, "#1/"); ok {
		// BSD long name: the name opens the member's data.
		n, err := strconv.ParseInt(rest, 10, 64)
		if err != nil || n < 0 || n > size || n > 4096 {
			return nil, fmt.Errorf("ar: bad BSD name length %q", rest)
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(a.r, buf); err != nil {
			return nil, fmt.Errorf("ar: reading a member name: %w", noEOF(err))
		}
		name, size = strings.TrimRight(string(buf), "\x00"), size-n
	} else {
		name = strings.TrimSuffix(name, "/")
	}
	a.remain, a.pad = size, size%2 == 1
	return &ArHeader{Name: name, Size: size}, nil
}

// Read reads the data of the current member.
func (a *ArReader) Read(p []byte) (int, error) {
	if a.err != nil && !errors.Is(a.err, io.EOF) {
		return 0, a.err
	}
	if a.remain <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > a.remain {
		p = p[:a.remain]
	}
	n, err := a.r.Read(p)
	a.remain -= int64(n)
	if errors.Is(err, io.EOF) && a.remain > 0 {
		err = io.ErrUnexpectedEOF
	}
	if err != nil && !errors.Is(err, io.EOF) {
		a.err = err
	}
	return n, err
}

// noEOF turns a bare EOF into an unexpected one: inside a structure, the end
// of the input is a truncation.
func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// Part names the two tar archives of a .deb, as [WalkDeb] reports them.
const (
	// DebControl is the control.tar member: the package metadata.
	DebControl = "control"

	// DebData is the data.tar member: the files the package installs.
	DebData = "data"
)

// debTarFormats are the compressions of control.tar and data.tar that dpkg
// accepts and we can read: "" is an uncompressed tar, which kernel packages
// use because the kernel image is compressed already.
var debTarFormats = map[string]string{
	"":     "none",
	".gz":  "gzip",
	".xz":  "xz",
	".zst": "zstd",
	".bz2": "bzip2",
}

// debMember splits an ar member name into the part ("control" or "data") and
// the compression format of its tar, or reports that it is neither.
func debMember(name string) (part, format string, ok bool) {
	for _, p := range []string{DebControl, DebData} {
		rest, found := strings.CutPrefix(name, p+".tar")
		if !found {
			continue
		}
		f, known := debTarFormats[rest]
		return p, f, known
	}
	return "", "", false
}

// WalkDeb reads the .deb at r and calls fn for every entry of its control and
// data tar archives, control first as a .deb stores them. part is [DebControl]
// or [DebData]; h.Name is the path as written in the tar (see [DebPath]); body
// reads the entry. dec decompresses the tar archives. fn may return
// [fs.SkipAll] to stop early; any other error stops the walk and is returned.
//
// The ar members must be debian-binary (version 2), then the control and data
// archives. Members this reader does not know are skipped, as dpkg does for
// names starting with an underscore, and an unknown compression is an error.
func WalkDeb(r io.Reader, dec Decompress, fn func(part string, h *tar.Header, body io.Reader) error) error {
	ar := NewArReader(r)
	first := true
	for {
		h, err := ar.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if first {
			first = false
			if h.Name != "debian-binary" {
				return fmt.Errorf("deb: first member is %q, want debian-binary", h.Name)
			}
			ver, err := io.ReadAll(io.LimitReader(ar, 64))
			if err != nil {
				return fmt.Errorf("deb: reading debian-binary: %w", err)
			}
			if !bytes.HasPrefix(ver, []byte("2.")) {
				return fmt.Errorf("deb: format version %q, want 2.x", strings.TrimSpace(string(ver)))
			}
			continue
		}
		part, format, ok := debMember(h.Name)
		if !ok {
			if strings.HasPrefix(h.Name, "control.tar") || strings.HasPrefix(h.Name, "data.tar") {
				return fmt.Errorf("deb: %s: unknown compression", h.Name)
			}
			continue
		}
		if err := walkTar(ar, dec, format, part, fn); err != nil {
			if errors.Is(err, fs.SkipAll) {
				return nil
			}
			return fmt.Errorf("deb: %s: %w", h.Name, err)
		}
	}
}

func walkTar(r io.Reader, dec Decompress, format, part string, fn func(string, *tar.Header, io.Reader) error) error {
	plain, err := dec(format, r)
	if err != nil {
		return err
	}
	if c, ok := plain.(io.Closer); ok {
		defer func() { _ = c.Close() }()
	}
	tr := tar.NewReader(plain)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := fn(part, h, tr); err != nil {
			return err
		}
	}
}

// DebPath normalises a tar member name: no "./" and no leading "/".
func DebPath(name string) string { return strings.TrimPrefix(path.Clean("/"+name), "/") }

// ReadDebFile returns the content of one regular file of a .deb's data
// archive, named without a leading "/" ("usr/share/containers/containers.conf").
func ReadDebFile(r io.Reader, dec Decompress, file string) ([]byte, error) {
	var data []byte
	err := WalkDeb(r, dec, func(part string, h *tar.Header, body io.Reader) error {
		if part != DebData || DebPath(h.Name) != file {
			return nil
		}
		if h.Typeflag != tar.TypeReg || h.Size > maxKernelFile {
			return fmt.Errorf("/%s is not a regular file of a sane size", file)
		}
		data = make([]byte, h.Size)
		if _, err := io.ReadFull(body, data); err != nil {
			return fmt.Errorf("reading /%s: %w", file, noEOF(err))
		}
		return fs.SkipAll
	})
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, fmt.Errorf("no /%s in the package", file)
	}
	return data, nil
}

// ReadDebControl returns the control file of a .deb as a [Stanza].
func ReadDebControl(r io.Reader, dec Decompress) (Stanza, error) {
	var ctl Stanza
	err := WalkDeb(r, dec, func(part string, h *tar.Header, body io.Reader) error {
		if part != DebControl || DebPath(h.Name) != "control" {
			return nil
		}
		if h.Size > 1<<20 {
			return fmt.Errorf("control file of %d bytes", h.Size)
		}
		raw, err := io.ReadAll(body)
		if err != nil {
			return noEOF(err)
		}
		stanzas, err := parseStanzas(bytes.NewReader(raw), nil, 1)
		if err != nil {
			return err
		}
		if len(stanzas) == 0 {
			return errors.New("empty control file")
		}
		ctl = stanzas[0]
		return fs.SkipAll
	})
	if err != nil {
		return nil, err
	}
	if ctl == nil {
		return nil, errors.New("deb: no control file")
	}
	return ctl, nil
}
