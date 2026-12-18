package vmrun

import (
	"fmt"
	"io"
)

// cpioWriter writes a "newc" (SVR4, no CRC) cpio archive, the format the
// Linux kernel unpacks as an initramfs. Only regular files, directories and
// the trailer are needed.
type cpioWriter struct {
	w   io.Writer
	off int64
	ino uint32
	err error
}

const (
	cpioMagic   = "070701"
	modeDir     = 0o040000
	modeRegular = 0o100000
	modeChar    = 0o020000
)

func newCPIOWriter(w io.Writer) *cpioWriter {
	return &cpioWriter{w: w}
}

func (c *cpioWriter) write(p []byte) {
	if c.err != nil {
		return
	}
	n, err := c.w.Write(p)
	c.off += int64(n)
	c.err = err
}

func (c *cpioWriter) pad() {
	if n := (4 - c.off%4) % 4; n > 0 {
		c.write(make([]byte, n))
	}
}

func (c *cpioWriter) entry(name string, mode uint32, data []byte) {
	c.entryDev(name, mode, data, 0, 0)
}

func (c *cpioWriter) entryDev(name string, mode uint32, data []byte, rmaj, rmin uint32) {
	c.ino++
	nlink := 1
	if mode&modeDir != 0 {
		nlink = 2
	}
	// 13 fields of 8 hex digits: ino, mode, uid, gid, nlink, mtime, filesize,
	// devmajor, devminor, rdevmajor, rdevminor, namesize, check.
	hdr := fmt.Sprintf("%s%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
		cpioMagic, c.ino, mode, 0, 0, nlink, 0, len(data), 0, 0, rmaj, rmin, len(name)+1, 0)
	c.write([]byte(hdr))
	c.write([]byte(name))
	c.write([]byte{0})
	c.pad()
	c.write(data)
	c.pad()
}

// AddDir adds a directory entry.
func (c *cpioWriter) AddDir(name string, perm uint32) {
	c.entry(name, modeDir|perm&0o7777, nil)
}

// AddFile adds a regular file entry.
func (c *cpioWriter) AddFile(name string, perm uint32, data []byte) {
	c.entry(name, modeRegular|perm&0o7777, data)
}

// AddChar adds a character device node.
func (c *cpioWriter) AddChar(name string, perm, major, minor uint32) {
	c.entryDev(name, modeChar|perm&0o7777, nil, major, minor)
}

// Close writes the trailer and reports the first write error.
func (c *cpioWriter) Close() error {
	c.entry("TRAILER!!!", 0, nil)
	return c.err
}
