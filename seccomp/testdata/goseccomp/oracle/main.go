// Command oracle assembles go-seccomp-bpf YAML policies into BPF with the
// library's own Policy.Assemble, at the version pinned in go.mod.
//
// Usage: oracle -out DIR FILE.yml...
//
// The library builds its filter for runtime.GOARCH, so the BPF of a policy
// is written to DIR/<policy>.<goarch>.bin, one file per architecture the
// program is built for: gen.sh builds it for amd64 and arm64. A .bin file is
// the raw instructions, 8 bytes each in little-endian order, as the other
// seccomp fixtures are. The policies are read the way the library's sandbox
// example reads them, through go-ucfg, from a "seccomp" key or, failing that, from the top level.
package main

import (
	"encoding/binary"
	"flag"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	seccomp "github.com/elastic/go-seccomp-bpf"
	"github.com/elastic/go-ucfg/yaml"
	"golang.org/x/net/bpf"
)

func main() {
	out := flag.String("out", ".", "output directory")
	flag.Parse()
	for _, file := range flag.Args() {
		conf, err := yaml.NewConfigWithFile(file)
		if err != nil {
			log.Fatalf("%s: %v", file, err)
		}
		pol := &seccomp.Policy{}
		if conf.HasField("seccomp") {
			var doc struct {
				Seccomp seccomp.Policy
			}
			if err := conf.Unpack(&doc); err != nil {
				log.Fatalf("%s: %v", file, err)
			}
			pol = &doc.Seccomp
		} else if err := conf.Unpack(pol); err != nil {
			// The policy fields at the top level, the library's yaml tags.
			log.Fatalf("%s: %v", file, err)
		}
		prog, err := pol.Assemble()
		if err != nil {
			log.Fatalf("%s: %v", file, err)
		}
		raw, err := bpf.Assemble(prog)
		if err != nil {
			log.Fatalf("%s: %v", file, err)
		}
		buf := make([]byte, 0, len(raw)*8)
		for _, in := range raw {
			buf = binary.LittleEndian.AppendUint16(buf, in.Op)
			buf = append(buf, in.Jt, in.Jf)
			buf = binary.LittleEndian.AppendUint32(buf, in.K)
		}
		name := strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
		path := filepath.Join(*out, name+"."+runtime.GOARCH+".bin")
		if err := os.WriteFile(path, buf, 0o644); err != nil {
			log.Fatal(err)
		}
		log.Printf("wrote %s (%d instructions)", filepath.Base(path), len(raw))
	}
}
