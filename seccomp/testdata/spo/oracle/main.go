// Command oracle converts SeccompProfile resources to the profile the
// Security Profiles Operator installs on a node, with the operator's own
// code at the version pinned in go.mod.
//
// Usage: oracle -out DIR FILE.yaml... Every document of every file is a
// candidate base profile (looked up by metadata.name); each document gets
// DIR/<name>.oci.json: the JSON of its spec after the base profiles are
// merged, which is what the operator's reconciler writes to disk
// (buildProfileContent: json.Marshal of the merged Spec).
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"

	"sigs.k8s.io/yaml"

	seccompprofileapi "sigs.k8s.io/security-profiles-operator/api/seccompprofile/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util"
)

func main() {
	out := flag.String("out", ".", "output directory")
	flag.Parse()

	byName := map[string]*seccompprofileapi.SeccompProfile{}
	var order []string
	for _, file := range flag.Args() {
		data, err := os.ReadFile(file)
		if err != nil {
			log.Fatal(err)
		}
		for _, doc := range bytes.Split(data, []byte("\n---")) {
			if len(bytes.TrimSpace(doc)) == 0 {
				continue
			}
			var sp seccompprofileapi.SeccompProfile
			if err := yaml.UnmarshalStrict(doc, &sp); err != nil {
				log.Fatalf("%s: %v", file, err)
			}
			if sp.Kind != "SeccompProfile" {
				continue
			}
			byName[sp.Name] = &sp
			order = append(order, sp.Name)
		}
	}
	for _, name := range order {
		merged, err := merge(byName, name, 0)
		if err != nil {
			log.Fatalf("%s: %v", name, err)
		}
		// The reconciler writes json.Marshal(outputProfile.Spec).
		raw, err := json.Marshal(merged.Spec)
		if err != nil {
			log.Fatal(err)
		}
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, raw, "", "  "); err != nil {
			log.Fatal(err)
		}
		pretty.WriteByte('\n')
		path := filepath.Join(*out, name+".oci.json")
		if err := os.WriteFile(path, pretty.Bytes(), 0o644); err != nil {
			log.Fatal(err)
		}
		fmt.Fprintln(io.Discard, path)
		log.Printf("wrote %s", path)
	}
}

// merge follows resolveSyscallsForProfile of the operator's daemon: the
// syscalls of the base profile are unioned with those of the profile, level
// by level.
func merge(all map[string]*seccompprofileapi.SeccompProfile, name string, level int) (*seccompprofileapi.SeccompProfile, error) {
	sp := all[name]
	if sp == nil {
		return nil, fmt.Errorf("no profile %q", name)
	}
	syscalls := sp.Spec.Syscalls
	for cur := sp; cur.Spec.BaseProfileName != ""; {
		if level++; level > 15 {
			return nil, fmt.Errorf("base profiles nested too deeply")
		}
		base := all[cur.Spec.BaseProfileName]
		if base == nil {
			return nil, fmt.Errorf("no base profile %q", cur.Spec.BaseProfileName)
		}
		var err error
		if syscalls, err = util.UnionSyscalls(base.Spec.Syscalls, syscalls); err != nil {
			return nil, err
		}
		cur = base
	}
	merged := sp.DeepCopy()
	merged.Spec.Syscalls = syscalls
	return merged, nil
}
