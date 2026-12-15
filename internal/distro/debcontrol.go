package distro

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Stanza is one paragraph of a Debian control file (deb822): a package's
// control file, an entry of a Packages index, a Release file. Keys are
// lower-case; a continuation line is joined to its field with a newline.
type Stanza map[string]string

// Get returns the field name, matched without regard to case, or "".
func (s Stanza) Get(name string) string { return s[strings.ToLower(name)] }

// maxStanzaLine bounds one line of a control file: Description and Depends
// fields of real archives stay far below it.
const maxStanzaLine = 4 << 20

// parseStanzas reads deb822 paragraphs from r. keep, when not nil, is called
// with each paragraph and decides whether it is returned, so a 50 MiB Packages
// index is not held in memory; limit, when positive, stops after that many
// kept paragraphs.
func parseStanzas(r io.Reader, keep func(Stanza) bool, limit int) ([]Stanza, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxStanzaLine)
	var out []Stanza
	cur := Stanza{}
	last := ""
	flush := func() bool {
		if len(cur) == 0 {
			return false
		}
		if keep == nil || keep(cur) {
			out = append(out, cur)
		}
		cur, last = Stanza{}, ""
		return limit > 0 && len(out) >= limit
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.TrimSpace(line) == "":
			if flush() {
				return out, nil
			}
		case line[0] == '#':
		case line[0] == ' ' || line[0] == '\t':
			if last == "" {
				return nil, errors.New("deb822: continuation line before any field")
			}
			cur[last] += "\n" + strings.TrimSpace(line)
		default:
			name, val, ok := strings.Cut(line, ":")
			if !ok || name == "" {
				return nil, fmt.Errorf("deb822: bad line %q", truncate(line, 60))
			}
			last = strings.ToLower(name)
			cur[last] = strings.TrimSpace(val)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("deb822: %w", err)
	}
	flush()
	return out, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// ParseControl parses the first stanza of a control file.
func ParseControl(r io.Reader) (Stanza, error) {
	ss, err := parseStanzas(r, nil, 1)
	if err != nil {
		return nil, err
	}
	if len(ss) == 0 {
		return nil, errors.New("deb822: no stanza")
	}
	return ss[0], nil
}

// DebPackage is one entry of a Packages index.
type DebPackage struct {
	// Name is the binary package name ("libseccomp2").
	Name string

	// Version is the full version, epoch included ("1:2.3-4").
	Version string

	// Arch is "amd64" or "all".
	Arch string

	// Filename is the path of the .deb relative to the archive root
	// ("pool/main/s/systemd/systemd_252.38-1~deb12u1_amd64.deb").
	Filename string

	// SHA256 is the hex sha256 of the .deb.
	SHA256 string
}

// ParsePackages reads a decompressed Packages index. keep, when not nil,
// decides which entries are decoded, by name and architecture.
func ParsePackages(r io.Reader, keep func(name, arch string) bool) ([]DebPackage, error) {
	var out []DebPackage
	_, err := parseStanzas(r, func(s Stanza) bool {
		name, arch := s.Get("Package"), s.Get("Architecture")
		if keep != nil && !keep(name, arch) {
			return false
		}
		out = append(out, DebPackage{
			Name: name, Version: s.Get("Version"), Arch: arch,
			Filename: s.Get("Filename"), SHA256: s.Get("SHA256"),
		})
		return false
	}, 0)
	return out, err
}

// NewestDeb returns the package of the given name with the highest version.
func NewestDeb(pkgs []DebPackage, name string) (DebPackage, bool) {
	var best DebPackage
	found := false
	for _, p := range pkgs {
		if p.Name == name && (!found || CompareDeb(p.Version, best.Version) > 0) {
			best, found = p, true
		}
	}
	return best, found
}

// StripEpoch returns a Debian version without its epoch ("1:2.3-4" is
// "2.3-4").
func StripEpoch(v string) string {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		return v[i+1:]
	}
	return v
}

// DebFileStem returns the file name of a binary package without ".deb":
// name_version_arch, the version without its epoch as dpkg names files.
func DebFileStem(name, version, arch string) string {
	return name + "_" + StripEpoch(version) + "_" + arch
}

// SplitDebStem splits a [DebFileStem] back into its three parts.
func SplitDebStem(stem string) (name, version, arch string, err error) {
	parts := strings.Split(stem, "_")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", "", "", fmt.Errorf("package %q is not name_version_arch", stem)
	}
	return parts[0], parts[1], parts[2], nil
}

// DebRelease is the part of a Release file the resolvers read: the checksum
// and size of each index file the release lists.
type DebRelease struct {
	// Suite and Codename are the Release file's fields of those names.
	Suite, Codename string

	// Files maps a path relative to the release ("main/binary-amd64/Packages.xz")
	// to its sha256 and size.
	Files map[string]DebReleaseFile
}

// DebReleaseFile is one line of the SHA256 section of a Release file.
type DebReleaseFile struct {
	SHA256 string
	Size   int64
}

// ParseDebRelease parses a Release file (not an InRelease: no signature is
// checked, the index hashes it lists are what pins a snapshot).
func ParseDebRelease(r io.Reader) (*DebRelease, error) {
	s, err := ParseControl(r)
	if err != nil {
		return nil, err
	}
	rel := &DebRelease{Suite: s.Get("Suite"), Codename: s.Get("Codename"), Files: map[string]DebReleaseFile{}}
	sums := s.Get("SHA256")
	if sums == "" {
		return nil, errors.New("release: no SHA256 section")
	}
	for _, line := range strings.Split(sums, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 || !sha256RE.MatchString(f[0]) {
			return nil, fmt.Errorf("release: bad SHA256 line %q", truncate(line, 80))
		}
		size, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil || size < 0 {
			return nil, fmt.Errorf("release: bad size in %q", truncate(line, 80))
		}
		rel.Files[f[2]] = DebReleaseFile{SHA256: f[0], Size: size}
	}
	return rel, nil
}

// CompareDeb compares two Debian version strings the way dpkg does
// (deb-version(7)): epoch as a number, then upstream version and revision,
// each by alternating runs of non-digits (letters sort before other
// characters, "~" before everything including the end) and digits.
func CompareDeb(a, b string) int {
	ea, ra := splitEpoch(a)
	eb, rb := splitEpoch(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	ua, da := splitRevision(ra)
	ub, db := splitRevision(rb)
	if c := verrevcmp(ua, ub); c != 0 {
		return c
	}
	return verrevcmp(da, db)
}

func splitEpoch(v string) (int, string) {
	i := strings.IndexByte(v, ':')
	if i < 0 {
		return 0, v
	}
	e, err := strconv.Atoi(v[:i])
	if err != nil {
		return 0, v
	}
	return e, v[i+1:]
}

func splitRevision(v string) (upstream, revision string) {
	i := strings.LastIndexByte(v, '-')
	if i < 0 {
		return v, ""
	}
	return v[:i], v[i+1:]
}

// debOrder is dpkg's character weight: "~" sorts before the end of the
// string, letters before everything else.
func debOrder(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return 0
	case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		return int(c)
	case c == '~':
		return -1
	}
	return int(c) + 256
}

func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			var ca, cb int
			if i < len(a) {
				ca = debOrder(a[i])
			}
			if j < len(b) {
				cb = debOrder(b[j])
			}
			if ca != cb {
				if ca < cb {
					return -1
				}
				return 1
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		fd := 0
		for i < len(a) && isDigit(a[i]) && j < len(b) && isDigit(b[j]) {
			if fd == 0 {
				fd = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && isDigit(a[i]) {
			return 1
		}
		if j < len(b) && isDigit(b[j]) {
			return -1
		}
		if fd != 0 {
			if fd < 0 {
				return -1
			}
			return 1
		}
	}
	return 0
}
