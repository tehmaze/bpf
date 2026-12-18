package distro

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Repomd is a parsed repodata/repomd.xml.
type Repomd struct {
	// Revision is the repository's revision stamp.
	Revision string

	// Data are the index files the repository lists.
	Data []RepoData
}

// RepoData is one <data> element of repomd.xml: an index file.
type RepoData struct {
	// Type is "primary", "filelists", "other", "group" and so on.
	Type string

	// Location is the path relative to the repository root, e.g.
	// "repodata/<sha256>-primary.xml.gz".
	Location string

	// ChecksumType and Checksum describe the file as published, compressed.
	ChecksumType, Checksum string

	// Size is the compressed size in bytes.
	Size int64
}

type xmlChecksum struct {
	Type  string `xml:"type,attr"`
	Value string `xml:",chardata"`
}

// ParseRepomd parses repomd.xml.
func ParseRepomd(r io.Reader) (*Repomd, error) {
	var raw struct {
		Revision string `xml:"revision"`
		Data     []struct {
			Type     string      `xml:"type,attr"`
			Checksum xmlChecksum `xml:"checksum"`
			Location struct {
				Href string `xml:"href,attr"`
			} `xml:"location"`
			Size int64 `xml:"size"`
		} `xml:"data"`
	}
	if err := xml.NewDecoder(r).Decode(&raw); err != nil {
		return nil, fmt.Errorf("repomd.xml: %w", err)
	}
	m := &Repomd{Revision: strings.TrimSpace(raw.Revision)}
	for _, d := range raw.Data {
		m.Data = append(m.Data, RepoData{
			Type:         d.Type,
			Location:     d.Location.Href,
			ChecksumType: d.Checksum.Type,
			Checksum:     strings.TrimSpace(d.Checksum.Value),
			Size:         d.Size,
		})
	}
	if len(m.Data) == 0 {
		return nil, errors.New("repomd.xml: no <data> elements")
	}
	return m, nil
}

// Find returns the index file of the given type.
func (m *Repomd) Find(typ string) (RepoData, bool) {
	for _, d := range m.Data {
		if d.Type == typ {
			return d, true
		}
	}
	return RepoData{}, false
}

// RPMPackage is one package of a primary.xml.
type RPMPackage struct {
	Name, Arch string

	// Epoch is "0" when the package has none.
	Epoch, Version, Release string

	// ChecksumType and Checksum are the package file's, normally sha256.
	ChecksumType, Checksum string

	// Location is the package path relative to the repository root, e.g.
	// "Packages/k/kernel-core-5.14.0-427.42.1.el9_4.x86_64.rpm".
	Location string

	// Size is the package file size in bytes.
	Size int64
}

// NVRA returns name-version-release.arch, the package file name without the
// suffix.
func (p RPMPackage) NVRA() string {
	return fmt.Sprintf("%s-%s-%s.%s", p.Name, p.Version, p.Release, p.Arch)
}

// VR returns version-release, as recorded for userspace packages.
func (p RPMPackage) VR() string { return p.Version + "-" + p.Release }

// Compare orders two builds of one package by rpmvercmp: epoch, version,
// release.
func (p RPMPackage) Compare(o RPMPackage) int {
	if c := CompareRPM(p.Epoch, o.Epoch); c != 0 {
		return c
	}
	if c := CompareRPM(p.Version, o.Version); c != 0 {
		return c
	}
	return CompareRPM(p.Release, o.Release)
}

// ParsePrimary streams a primary.xml and returns the packages for which keep
// returns true (nil keeps all). A real primary.xml has thousands of packages
// and tens of megabytes of provides; only the elements this package needs are
// decoded.
func ParsePrimary(r io.Reader, keep func(name, arch string) bool) ([]RPMPackage, error) {
	dec := xml.NewDecoder(r)
	var out []RPMPackage
	seenMetadata := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("primary.xml: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "metadata":
			seenMetadata = true
		case "package":
			var raw struct {
				Name    string `xml:"name"`
				Arch    string `xml:"arch"`
				Version struct {
					Epoch   string `xml:"epoch,attr"`
					Ver     string `xml:"ver,attr"`
					Rel     string `xml:"rel,attr"`
					Inherit string `xml:"-"`
				} `xml:"version"`
				Checksum xmlChecksum `xml:"checksum"`
				Size     struct {
					Package int64 `xml:"package,attr"`
				} `xml:"size"`
				Location struct {
					Href string `xml:"href,attr"`
				} `xml:"location"`
			}
			if err := dec.DecodeElement(&raw, &se); err != nil {
				return nil, fmt.Errorf("primary.xml: %w", err)
			}
			if keep != nil && !keep(raw.Name, raw.Arch) {
				continue
			}
			p := RPMPackage{
				Name: raw.Name, Arch: raw.Arch,
				Epoch: raw.Version.Epoch, Version: raw.Version.Ver, Release: raw.Version.Rel,
				ChecksumType: raw.Checksum.Type, Checksum: strings.TrimSpace(raw.Checksum.Value),
				Location: raw.Location.Href, Size: raw.Size.Package,
			}
			if p.Epoch == "" {
				p.Epoch = "0"
			}
			out = append(out, p)
		}
	}
	if !seenMetadata {
		return nil, errors.New("primary.xml: no <metadata> element")
	}
	return out, nil
}

// Newest returns the newest of the packages that have the given name and
// arch ("noarch" is accepted too when arch is not "noarch").
func Newest(pkgs []RPMPackage, name, arch string) (RPMPackage, bool) {
	var best RPMPackage
	found := false
	for _, p := range pkgs {
		if p.Name != name || (p.Arch != arch && p.Arch != "noarch") {
			continue
		}
		if !found || p.Compare(best) > 0 {
			best, found = p, true
		}
	}
	return best, found
}
