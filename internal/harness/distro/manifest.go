package distro

import (
	_ "embed"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

//go:embed kernels.txt
var kernelsTxt string

// Manifest is the parsed kernels.txt: the pinned kernel packages and package
// indexes of every profile.
type Manifest struct {
	// Entries are the package lines.
	Entries []Entry

	// Pins are the "userspace" lines.
	Pins []Pin
}

var (
	profileRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]*(/[a-z0-9]+)?$`)
	sourceRE  = regexp.MustCompile(`^[a-z0-9-]+$`)
	sha256RE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// userspaceKeyword starts a [Pin] line.
const userspaceKeyword = "userspace"

// Embedded returns the manifest compiled into the binary.
func Embedded() (*Manifest, error) { return ParseManifest(kernelsTxt) }

// ParseManifest parses the kernels.txt format. Blank lines and "#" comments
// are ignored. Two kinds of line follow, each of whitespace-separated fields:
//
//	profile  source  package  sha256  url
//	userspace  profile  source  url  sha256
//
// Every profile that has a userspace line needs a package line, and no
// package or index may be listed twice.
func ParseManifest(text string) (*Manifest, error) {
	m := &Manifest{}
	seen := map[string]bool{}
	for i, line := range strings.Split(text, "\n") {
		if before, _, ok := strings.Cut(line, "#"); ok {
			line = before
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		where := fmt.Sprintf("kernels.txt:%d", i+1)
		if f[0] == userspaceKeyword {
			if len(f) != 5 {
				return nil, fmt.Errorf("%s: want \"userspace profile source url sha256\", got %d fields", where, len(f))
			}
			p := Pin{Profile: f[1], Source: f[2], URL: f[3], SHA256: f[4]}
			if err := checkCommon(where, p.Profile, p.Source, p.URL, p.SHA256); err != nil {
				return nil, err
			}
			if seen["pin "+p.Profile+" "+p.URL] {
				return nil, fmt.Errorf("%s: duplicate userspace index %s for %s", where, p.URL, p.Profile)
			}
			seen["pin "+p.Profile+" "+p.URL] = true
			m.Pins = append(m.Pins, p)
			continue
		}
		if len(f) != 5 {
			return nil, fmt.Errorf("%s: want \"profile source package sha256 url\", got %d fields", where, len(f))
		}
		e := Entry{Profile: f[0], Source: f[1], Package: f[2], SHA256: f[3], URL: f[4]}
		if err := checkCommon(where, e.Profile, e.Source, e.URL, e.SHA256); err != nil {
			return nil, err
		}
		if e.Package == "" || strings.ContainsAny(e.Package, "/ ") {
			return nil, fmt.Errorf("%s: bad package name %q", where, e.Package)
		}
		if seen["pkg "+e.Profile+" "+e.Package] {
			return nil, fmt.Errorf("%s: duplicate package %s for %s", where, e.Package, e.Profile)
		}
		seen["pkg "+e.Profile+" "+e.Package] = true
		m.Entries = append(m.Entries, e)
	}
	have := map[string]bool{}
	for _, e := range m.Entries {
		have[e.Profile] = true
	}
	for _, p := range m.Pins {
		if !have[p.Profile] {
			return nil, fmt.Errorf("kernels.txt: userspace index for %s, which has no package line", p.Profile)
		}
	}
	return m, nil
}

func checkCommon(where, profile, source, url, sum string) error {
	switch {
	case !profileRE.MatchString(profile):
		return fmt.Errorf("%s: bad profile %q", where, profile)
	case !sourceRE.MatchString(source):
		return fmt.Errorf("%s: bad source %q", where, source)
	case !sha256RE.MatchString(sum):
		return fmt.Errorf("%s: bad sha256 %q", where, sum)
	case !strings.HasPrefix(url, "https://"):
		return fmt.Errorf("%s: url %q is not https", where, url)
	}
	return nil
}

// Profiles returns the profile names in manifest order, each once, including
// the "/suffix" cross-check builds.
func (m *Manifest) Profiles() []string {
	var out []string
	seen := map[string]bool{}
	for _, e := range m.Entries {
		if !seen[e.Profile] {
			seen[e.Profile] = true
			out = append(out, e.Profile)
		}
	}
	return out
}

// Profile returns the package lines of a profile, in manifest order. The
// first is the kernel image.
func (m *Manifest) Profile(name string) []Entry {
	var out []Entry
	for _, e := range m.Entries {
		if e.Profile == name {
			out = append(out, e)
		}
	}
	return out
}

// PinsOf returns the userspace index pins of a profile.
func (m *Manifest) PinsOf(name string) []Pin {
	var out []Pin
	for _, p := range m.Pins {
		if p.Profile == name {
			out = append(out, p)
		}
	}
	return out
}

// Replace swaps the package lines and pins of a profile for the given ones,
// keeping it where it was, or appending it when it is new.
func (m *Manifest) Replace(name string, entries []Entry, pins []Pin) {
	var es []Entry
	placed := false
	for _, e := range m.Entries {
		switch {
		case e.Profile != name:
			es = append(es, e)
		case !placed:
			es = append(es, entries...)
			placed = true
		}
	}
	if !placed {
		es = append(es, entries...)
	}
	m.Entries = es
	var ps []Pin
	for _, p := range m.Pins {
		if p.Profile != name {
			ps = append(ps, p)
		}
	}
	m.Pins = append(ps, pins...)
}

// Format renders the manifest in the kernels.txt format, with the header.
// Profiles are sorted by name, numbers numerically, so a refresh produces
// minimal diffs; the lines of one profile keep their order, package lines
// before userspace lines. Format is idempotent: parsing its output and
// formatting again gives the same text.
func (m *Manifest) Format() string {
	names := m.Profiles()
	sort.SliceStable(names, func(i, j int) bool { return naturalLess(names[i], names[j]) })

	// Align the profile, source and package columns across the whole file.
	var wp, ws, wk int
	for _, e := range m.Entries {
		wp, ws, wk = max(wp, len(e.Profile)), max(ws, len(e.Source)), max(wk, len(e.Package))
	}
	var b strings.Builder
	b.WriteString(manifestHeader)
	for _, n := range names {
		for _, e := range m.Profile(n) {
			fmt.Fprintf(&b, "%-*s  %-*s  %-*s  %s  %s\n", wp, e.Profile, ws, e.Source, wk, e.Package, e.SHA256, e.URL)
		}
		for _, p := range m.PinsOf(n) {
			fmt.Fprintf(&b, "%s  %-*s  %-*s  %s  %s\n", userspaceKeyword, wp, p.Profile, ws, p.Source, p.URL, p.SHA256)
		}
	}
	return b.String()
}

const manifestHeader = `# Pinned distro kernel packages, by sha256, and the package indexes the
# userspace versions of each profile are read from.
#
# profile  source  package  sha256  url
# userspace  profile  source  url  sha256
#
# Rolling names (centos-stream-9, oracle-9-uek8) keep the name when the pin
# moves; the history is in git. A profile with a "/suffix" is a cross-check
# build of the same release that only the oracles use.
#
# Refresh with "go run -C internal/harness ./cmd/bpf-distro refresh", which resolves the
# newest kernel of each profile and rewrites this file; a userspace index is
# pinned again only when its kernel moves. A 404 or a hash change on refresh is
# reported, never silently re-pinned.
`

// naturalLess orders strings with digit runs compared as numbers, so
// "rhel-9.10" follows "rhel-9.9".
func naturalLess(a, b string) bool {
	for a != "" && b != "" {
		da, db := digitRun(a), digitRun(b)
		if da > 0 && db > 0 {
			na, nb := strings.TrimLeft(a[:da], "0"), strings.TrimLeft(b[:db], "0")
			if len(na) != len(nb) {
				return len(na) < len(nb)
			}
			if na != nb {
				return na < nb
			}
			a, b = a[da:], b[db:]
			continue
		}
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		a, b = a[1:], b[1:]
	}
	return len(a) < len(b)
}

func digitRun(s string) int {
	n := 0
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	return n
}
