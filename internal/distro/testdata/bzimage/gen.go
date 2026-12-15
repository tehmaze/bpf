//go:build ignore

// Command gen writes the synthetic bzImage fixtures the tests read. Each is
// only an x86 boot protocol setup header and a version string: no kernel and
// no bytes of any real image. The release strings and the header variety
// (setup_sects, protocol version, version string offset) are those of the
// distro kernels the profiles name. The output is byte-reproducible.
//
//	go run gen.go        (in this directory)
package main

import (
	"encoding/binary"
	"log"
	"os"
)

type image struct {
	file string

	// setupSects is the setup_sects field at 0x1f1.
	setupSects byte

	// protocol is the boot protocol version at 0x206.
	protocol uint16

	// kver is the kernel_version field at 0x20e: the offset of the string,
	// counted from 0x200.
	kver uint16

	banner string
}

var images = []image{
	{"rhel-9.4.bin", 39, 0x020f, 0x0220, "5.14.0-427.42.1.el9_4.x86_64 (mockbuild@x64-builder02.almalinux.org) #1 SMP PREEMPT_DYNAMIC Fri Nov 1 14:58:02 EDT 2024"},
	{"centos-stream-10.bin", 31, 0x0210, 0x0240, "6.12.0-292.el10.x86_64 (mockbuild@builder.example.invalid) #1 SMP PREEMPT_DYNAMIC Thu Dec  3 16:58:39 UTC 2026"},
	{"oracle-9-uek8.bin", 39, 0x0214, 0x0020, "6.12.0-209.119.7.1.el9uek.x86_64 (mockbuild@host.example.invalid) #2 SMP PREEMPT_DYNAMIC Thu Dec 10 00:46:03 PST 2026"},
}

func (im image) bytes() []byte {
	off := 0x200 + int(im.kver)
	b := make([]byte, off+len(im.banner)+1)
	b[0x1f1] = im.setupSects
	binary.LittleEndian.PutUint32(b[0x1f4:], 0x1000) // syssize, in 16-byte units
	binary.LittleEndian.PutUint16(b[0x1fe:], 0xaa55) // boot_flag
	b[0x200] = 0xeb                                  // short jump over the header
	b[0x201] = 0x66
	copy(b[0x202:], "HdrS")
	binary.LittleEndian.PutUint16(b[0x206:], im.protocol)
	binary.LittleEndian.PutUint16(b[0x20e:], im.kver)
	b[0x211] = 0x01 // loadflags: LOADED_HIGH
	copy(b[off:], im.banner)
	return b
}

func main() {
	for _, im := range images {
		if err := os.WriteFile(im.file, im.bytes(), 0o644); err != nil {
			log.Fatal(err)
		}
	}
}
