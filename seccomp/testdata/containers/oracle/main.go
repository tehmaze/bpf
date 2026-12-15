// Command oracle converts containers-common seccomp profiles to the OCI
// seccomp object a container runtime gets, with containers-common's own
// code at the version pinned in go.mod. It needs cgo and libseccomp: the
// conversion asks libseccomp for the native architecture, which selects the
// "archMap" entry and the "arches" filters. gen.sh runs it in a container
// for each architecture.
//
// Usage: oracle -out DIR FILE.json...
//
// Each profile is converted for four capability sets and writes
// DIR/<profile>.<goarch>.<caps>.oci.json:
//
//	nocaps   a spec without Process.Capabilities (setupSeccomp skips
//	         every capability condition)
//	default  the bounding set podman gives a rootful container
//	sysadmin the default set plus CAP_SYS_ADMIN
//	empty    an empty bounding set
package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/opencontainers/runtime-spec/specs-go"
	"go.podman.io/common/pkg/seccomp"
)

var podmanDefault = []string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
	"CAP_NET_BIND_SERVICE", "CAP_SETFCAP", "CAP_SETGID", "CAP_SETPCAP",
	"CAP_SETUID", "CAP_SYS_CHROOT",
}

func main() {
	out := flag.String("out", ".", "output directory")
	flag.Parse()

	sets := []struct {
		name string
		caps []string
		nil_ bool
	}{
		{"nocaps", nil, true},
		{"default", podmanDefault, false},
		{"sysadmin", append(append([]string{}, podmanDefault...), "CAP_SYS_ADMIN"), false},
		{"empty", []string{}, false},
	}
	for _, file := range flag.Args() {
		body, err := os.ReadFile(file)
		if err != nil {
			log.Fatal(err)
		}
		base := strings.TrimSuffix(filepath.Base(file), ".json")
		for _, set := range sets {
			spec := &specs.Spec{}
			if !set.nil_ {
				spec.Process = &specs.Process{Capabilities: &specs.LinuxCapabilities{Bounding: set.caps}}
			}
			prof, err := seccomp.LoadProfileFromBytes(body, spec)
			if err != nil {
				log.Fatalf("%s: %v", file, err)
			}
			raw, err := json.Marshal(prof)
			if err != nil {
				log.Fatal(err)
			}
			path := filepath.Join(*out, base+"."+runtime.GOARCH+"."+set.name+".oci.json")
			if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
				log.Fatal(err)
			}
			log.Printf("wrote %s", path)
		}
	}
}
