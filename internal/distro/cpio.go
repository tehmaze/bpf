package distro

import (
	"errors"
	"fmt"
	"io"
	"strconv"
)

// cpioHeader is one member of a "newc" (SVR4) cpio archive, the format of RPM
// payloads.
type cpioHeader struct {
	Name string
	Mode uint32
	Size int64
}

const (
	cpioModeMask = 0o170000
	cpioRegular  = 0o100000
)

func (h *cpioHeader) regular() bool { return h.Mode&cpioModeMask == cpioRegular }

// cpioReader reads a newc archive member by member.
type cpioReader struct {
	r    io.Reader
	left int64 // data bytes of the current member not yet read
	pad  int64 // padding after the current member's data

	// pos is the offset in the archive, for alignment.
	pos int64
}

func newCPIOReader(r io.Reader) *cpioReader { return &cpioReader{r: r} }

// Next advances to the next member. It returns io.EOF at the trailer.
func (c *cpioReader) Next() (*cpioHeader, error) {
	if err := c.skip(c.left + c.pad); err != nil {
		return nil, err
	}
	c.left, c.pad = 0, 0
	var raw [110]byte
	if err := c.read(raw[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	if m := string(raw[:6]); m != "070701" && m != "070702" {
		return nil, fmt.Errorf("cpio: unsupported magic %q", m)
	}
	field := func(i int) (uint32, error) {
		n, err := strconv.ParseUint(string(raw[6+8*i:14+8*i]), 16, 32)
		return uint32(n), err
	}
	mode, err1 := field(1)
	size, err2 := field(6)
	namesize, err3 := field(11)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, fmt.Errorf("cpio: bad header: %w", err)
	}
	if namesize == 0 || namesize > 4096 {
		return nil, fmt.Errorf("cpio: implausible name length %d", namesize)
	}
	name := make([]byte, namesize)
	if err := c.read(name); err != nil {
		return nil, fmt.Errorf("cpio name: %w", io.ErrUnexpectedEOF)
	}
	if err := c.skip((4 - c.pos%4) % 4); err != nil {
		return nil, err
	}
	h := &cpioHeader{Name: string(name[:namesize-1]), Mode: mode, Size: int64(size)}
	if h.Name == "TRAILER!!!" {
		return nil, io.EOF
	}
	c.left = h.Size
	c.pad = (4 - h.Size%4) % 4
	return h, nil
}

// Read reads the data of the current member.
func (c *cpioReader) Read(p []byte) (int, error) {
	if c.left == 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	c.pos += int64(n)
	if errors.Is(err, io.EOF) && c.left > 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func (c *cpioReader) read(p []byte) error {
	n, err := io.ReadFull(c.r, p)
	c.pos += int64(n)
	return err
}

func (c *cpioReader) skip(n int64) error {
	if n == 0 {
		return nil
	}
	m, err := io.CopyN(io.Discard, c.r, n)
	c.pos += m
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// drain reads the rest of the underlying stream, so that a decompressor
// checks its own integrity data (xz's CRC, zstd's frame checksum) over the
// whole payload and not only up to the trailer.
func (c *cpioReader) drain() error {
	_, err := io.Copy(io.Discard, c.r)
	return err
}
