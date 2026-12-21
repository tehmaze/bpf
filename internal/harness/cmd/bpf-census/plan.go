package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/internal/tetragonobj"
)

// A job is one object judged on one kernel series.
type job struct {
	source string // "cilium" or "tetragon"
	object string // path of the object file
	kernel string // kernel series, such as "6.12"
	notes  string // what the census does not reproduce of the loader
}

const (
	ciliumNotes = "loader not reproduced: Cilium's agent sets load-time constants in .rodata, " +
		"replaces maps with pinned ones and loads only the programs its datapath needs"
	tetragonNotes = "loader not reproduced: the agent sets .rodata constants, resizes maps and fills " +
		"program arrays; feature gates beyond the kernel version are not reproduced"
)

// defaultCiliumDir is the cache of the Cilium CI objects.
func defaultCiliumDir() string {
	c, _ := os.UserCacheDir()
	return filepath.Join(c, "bpf-cilium", "1c74d06a0214bb81-ci")
}

// defaultTetragonDir is the cache of internal/tetragonobj.
func defaultTetragonDir() string {
	c, _ := os.UserCacheDir()
	return filepath.Join(c, "bpf-tetragon", strings.TrimPrefix(tetragonobj.Index, "sha256:")[:16])
}

var ciliumSuffix = regexp.MustCompile(`_(510|61|netnext)_\d+\.o$`)

// ciliumJobs pairs each Cilium CI object with the kernel its build targets:
// the _510 builds with 5.10, the _61 builds with 6.1, and the net-next
// builds with the newest pinned series.
func ciliumJobs(dir string, kernels []string) ([]job, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.o"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no Cilium objects in %s", dir)
	}
	slices.Sort(files)
	var jobs []job
	for _, f := range files {
		m := ciliumSuffix.FindStringSubmatch(f)
		if m == nil {
			return nil, fmt.Errorf("%s: no kernel suffix", f)
		}
		j := job{source: "cilium", object: f, notes: ciliumNotes}
		switch m[1] {
		case "510":
			j.kernel = "5.10"
		case "61":
			j.kernel = "6.1"
		default:
			j.kernel = kernels[len(kernels)-1]
			j.notes += "; net-next build judged on the newest pinned kernel"
		}
		jobs = append(jobs, j)
	}
	return jobs, nil
}

// variants are the object suffixes of Tetragon, newest first, with the
// release from which the agent picks each. _v310 is for 3.10 kernels, older
// than any pinned series, and is never picked.
var variants = []struct {
	suffix string
	since  bpf.KernelVersion
}{
	{"_v61", bpf.KernelVersion{Major: 6, Minor: 1}},
	{"_v511", bpf.KernelVersion{Major: 5, Minor: 11}},
	{"_v53", bpf.KernelVersion{Major: 5, Minor: 3}},
}

// floors are the releases below which the agent does not load a family at
// all, for want of the program or attach type.
var floors = map[string]bpf.KernelVersion{
	"bpf_generic_lsm_core":     {Major: 5, Minor: 7},
	"bpf_generic_lsm_output":   {Major: 5, Minor: 7},
	"bpf_generic_lsm_ima_bprm": {Major: 5, Minor: 7},
	"bpf_generic_lsm_ima_file": {Major: 5, Minor: 7},
	"bpf_generic_fentry":       {Major: 5, Minor: 5},
	"bpf_generic_fexit":        {Major: 5, Minor: 5},
	"bpf_multi_kprobe":         {Major: 5, Minor: 18},
	"bpf_multi_retkprobe":      {Major: 5, Minor: 18},
	"bpf_multi_uprobe":         {Major: 6, Minor: 6},
	"bpf_multi_retuprobe":      {Major: 6, Minor: 6},
	"bpf_multi_usdt":           {Major: 6, Minor: 6},
}

// tetragonPick returns the object of a family that the agent loads on k: the
// newest variant whose release k has reached, else the plain object. have
// holds the suffixes the family has, "" for the plain object.
func tetragonPick(family string, have map[string]bool, k bpf.KernelVersion) (suffix string, ok bool) {
	if f, gated := floors[family]; gated && k.Compare(f) < 0 {
		return "", false
	}
	for _, v := range variants {
		if have[v.suffix] && k.Compare(v.since) >= 0 {
			return v.suffix, true
		}
	}
	return "", have[""]
}

var tetragonVariant = regexp.MustCompile(`^(.*?)(_v\d+)?\.o$`)

// tetragonJobs pairs each Tetragon object with the kernels on which the
// agent would pick it.
func tetragonJobs(dir string, kernels []string) ([]job, error) {
	files, err := filepath.Glob(filepath.Join(dir, "bpf_*.o"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no Tetragon objects in %s", dir)
	}
	families := map[string]map[string]bool{}
	for _, f := range files {
		m := tetragonVariant.FindStringSubmatch(filepath.Base(f))
		if families[m[1]] == nil {
			families[m[1]] = map[string]bool{}
		}
		families[m[1]][m[2]] = true
	}
	var jobs []job
	for _, family := range slices.Sorted(mapKeys(families)) {
		for _, kv := range kernels {
			k, err := parseSeries(kv)
			if err != nil {
				return nil, err
			}
			if s, ok := tetragonPick(family, families[family], k); ok {
				jobs = append(jobs, job{source: "tetragon", object: filepath.Join(dir, family+s+".o"), kernel: kv, notes: tetragonNotes})
			}
		}
	}
	return jobs, nil
}

func mapKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// parseSeries parses a kernel series such as "6.12".
func parseSeries(s string) (bpf.KernelVersion, error) {
	var k bpf.KernelVersion
	if _, err := fmt.Sscanf(s, "%d.%d", &k.Major, &k.Minor); err != nil {
		return k, fmt.Errorf("kernel series %q: %w", s, err)
	}
	return k, nil
}
