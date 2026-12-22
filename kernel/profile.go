package kernel

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"sync"
)

// profileFiles holds the committed profiles, one JSON file per kernel in the
// format of [Set.MarshalJSON]. The repository's test harness writes them from
// probes of the distribution kernels.
//
//go:embed profiles/*.json
var profileFiles embed.FS

// ErrUnknownProfile is wrapped by the error of [Profile] for a name that is
// neither a profile nor an alias of one.
var ErrUnknownProfile = errors.New("kernel: unknown profile")

// ProfileInfo describes one profile without decoding all of it.
type ProfileInfo struct {
	// Name is the profile name: "rhel-9.4", "ubuntu-24.04-hwe".
	Name string

	// Aliases are the other names of the profile, such as "rhel-9" on the
	// newest RHEL 9 minor release.
	Aliases []string

	// Distro is the distribution: "rhel", "centos-stream", "oracle",
	// "debian", "ubuntu" or "mainline".
	Distro string

	// Version is the release of the distribution: "9.4", "24.04".
	Version string

	// Flavor is the kernel flavor: "", "rhck", "uek8", "hwe".
	Flavor string

	// Build says where the kernel package came from, when that is not the
	// distribution itself: "almalinux" for the RHEL profiles.
	Build string

	// Release is the kernel release string, what uname -r prints.
	Release string

	// Kernel is the package the profile was measured on.
	Kernel KernelPackage
}

// profileHeader is the part of a profile file that [Profiles] and the alias
// lookup read.
type profileHeader struct {
	Name    string   `json:"name"`
	Aliases []string `json:"aliases"`
	Distro  struct {
		ID      string `json:"id"`
		Version string `json:"version"`
		Flavor  string `json:"flavor"`
		Build   string `json:"build"`
	} `json:"distro"`
	Kernel struct {
		Release string `json:"release"`
		Package string `json:"package"`
		SHA256  string `json:"sha256"`
		URL     string `json:"url"`
	} `json:"kernel"`
}

// profileIndex is the decoded headers of the embedded profiles, built once.
type profileIndex struct {
	infos  []ProfileInfo     // sorted by name
	files  map[string]string // name or alias to file
	byName map[string]*Set   // decoded sets, filled on demand
	mu     sync.Mutex
	err    error
}

var (
	profilesOnce sync.Once
	profiles     profileIndex
)

func loadProfileIndex() *profileIndex {
	profilesOnce.Do(func() { profiles.err = profiles.build(profileFiles) })
	return &profiles
}

// build reads the headers of every profile in fsys.
func (ix *profileIndex) build(fsys fs.FS) error {
	ix.files = map[string]string{}
	ix.byName = map[string]*Set{}
	entries, err := fs.ReadDir(fsys, "profiles")
	if err != nil {
		return fmt.Errorf("kernel: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path := "profiles/" + e.Name()
		raw, err := fs.ReadFile(fsys, path)
		if err != nil {
			return fmt.Errorf("kernel: %w", err)
		}
		var h profileHeader
		if err := json.Unmarshal(raw, &h); err != nil {
			return fmt.Errorf("kernel: %s: %w", path, err)
		}
		if h.Name == "" || e.Name() != strings.ReplaceAll(h.Name, "/", "-")+".json" {
			return fmt.Errorf("kernel: %s: profile name %q does not match the file", path, h.Name)
		}
		for _, n := range append([]string{h.Name}, h.Aliases...) {
			if other, dup := ix.files[n]; dup {
				return fmt.Errorf("kernel: name %q of %s is also used by %s", n, path, other)
			}
			ix.files[n] = path
		}
		ix.infos = append(ix.infos, ProfileInfo{
			Name:    h.Name,
			Aliases: slices.Clone(h.Aliases),
			Distro:  h.Distro.ID,
			Version: h.Distro.Version,
			Flavor:  h.Distro.Flavor,
			Build:   h.Distro.Build,
			Release: h.Kernel.Release,
			Kernel:  KernelPackage{Name: h.Kernel.Package, SHA256: h.Kernel.SHA256, URL: h.Kernel.URL},
		})
	}
	slices.SortFunc(ix.infos, func(a, b ProfileInfo) int { return strings.Compare(a.Name, b.Name) })
	return nil
}

// Profile returns the set of a distribution kernel profile, measured in a
// virtual machine on the kernel package the profile pins: "rhel-9.4",
// "debian-12", "ubuntu-24.04-hwe", "oracle-9-uek8". It also takes the other
// names a profile has: "rhel-9" is the newest RHEL 9 minor release. The
// "mainline-6.1" profiles are probed from the pinned mainline kernels of the
// test matrix. A name that ends in "-arm64" ("mainline-6.12-arm64") is of an
// arm64 kernel, every other one of an x86_64 kernel; [Set.Arch] says which.
//
// The returned set is shared and immutable. An unknown name returns an error
// wrapping [ErrUnknownProfile] that lists the names there are.
func Profile(name string) (*Set, error) {
	ix := loadProfileIndex()
	if ix.err != nil {
		return nil, ix.err
	}
	path, ok := ix.files[name]
	if !ok {
		return nil, fmt.Errorf("%w %q (have %s)", ErrUnknownProfile, name, strings.Join(profileNames(ix), ", "))
	}
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if s, ok := ix.byName[path]; ok {
		return s, nil
	}
	raw, err := fs.ReadFile(profileFiles, path)
	if err != nil {
		return nil, fmt.Errorf("kernel: %w", err)
	}
	s := new(Set)
	if err := s.UnmarshalJSON(raw); err != nil {
		return nil, fmt.Errorf("kernel: %s: %w", path, err)
	}
	ix.byName[path] = s
	return s, nil
}

// Profiles lists the profiles, sorted by name. The result is a copy.
func Profiles() []ProfileInfo {
	ix := loadProfileIndex()
	out := make([]ProfileInfo, len(ix.infos))
	for i, p := range ix.infos {
		p.Aliases = slices.Clone(p.Aliases)
		out[i] = p
	}
	return out
}

func profileNames(ix *profileIndex) []string {
	names := make([]string, len(ix.infos))
	for i, p := range ix.infos {
		names[i] = p.Name
	}
	return names
}
