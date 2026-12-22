package distro

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
)

// rpmTarget says where a profile's kernel and userspace packages are found.
type rpmTarget struct {
	// kernelRepo is the base URL (with trailing slash) of the repository
	// whose primary.xml lists the kernel package.
	kernelRepo string

	// kernelName is the package, "kernel-core" or "kernel-uek-core".
	kernelName string

	// arch is the architecture of the packages, "x86_64" or "aarch64".
	arch string

	// userspaceRepos are the repositories whose indexes pin the userspace
	// versions: BaseOS holds systemd and libseccomp, AppStream crun and runc.
	userspaceRepos []string

	// pinURL turns a package of kernelRepo into the permanent URL recorded in
	// the manifest. The default is the repository's own URL.
	pinURL func(p RPMPackage) string
}

var (
	rhelProfileRE   = regexp.MustCompile(`^rhel-(\d+)\.(\d+)(?:/rocky)?$`)
	centosProfileRE = regexp.MustCompile(`^centos-stream-(\d+)$`)
	oracleProfileRE = regexp.MustCompile(`^oracle-(\d+)-(rhck|uek\d+)(?:-arm64)?$`)
)

// rpmSources maps a source name to how its profiles find their repositories.
var rpmSources = map[string]func(profile string) (rpmTarget, error){
	// AlmaLinux's vault keeps every z-stream kernel of a minor release.
	"almalinux": func(profile string) (rpmTarget, error) {
		m := rhelProfileRE.FindStringSubmatch(profile)
		if m == nil || strings.HasSuffix(profile, "/rocky") {
			return rpmTarget{}, fmt.Errorf("almalinux: profile %q is not rhel-<major>.<minor>", profile)
		}
		base := fmt.Sprintf("https://vault.almalinux.org/%s.%s/", m[1], m[2])
		return repoPair(base+"BaseOS/x86_64/os/", base+"AppStream/x86_64/os/"), nil
	},

	// Rocky's vault is the cross-check for the same minor releases.
	"rocky": func(profile string) (rpmTarget, error) {
		m := rhelProfileRE.FindStringSubmatch(profile)
		if m == nil || !strings.HasSuffix(profile, "/rocky") {
			return rpmTarget{}, fmt.Errorf("rocky: profile %q is not rhel-<major>.<minor>/rocky", profile)
		}
		base := fmt.Sprintf("https://dl.rockylinux.org/vault/rocky/%s.%s/", m[1], m[2])
		return repoPair(base+"BaseOS/x86_64/os/", base+"AppStream/x86_64/os/"), nil
	},

	// CentOS Stream is resolved from the mirror, which prunes, and pinned to
	// koji, which keeps every build.
	"centos": func(profile string) (rpmTarget, error) {
		m := centosProfileRE.FindStringSubmatch(profile)
		if m == nil {
			return rpmTarget{}, fmt.Errorf("centos: profile %q is not centos-stream-<major>", profile)
		}
		base := fmt.Sprintf("https://mirror.stream.centos.org/%s-stream/", m[1])
		t := repoPair(base+"BaseOS/x86_64/os/", base+"AppStream/x86_64/os/")
		t.pinURL = kojiURL
		return t, nil
	},

	// Oracle's yum server serves every package it ever listed through
	// getPackage/<file>; its repositories are rolling.
	"oracle": func(profile string) (rpmTarget, error) {
		m := oracleProfileRE.FindStringSubmatch(profile)
		if m == nil {
			return rpmTarget{}, fmt.Errorf("oracle: profile %q is not oracle-<major>-(rhck|uek<N>)[-arm64]", profile)
		}
		arch := rpmArch(profile)
		base := fmt.Sprintf("https://yum.oracle.com/repo/OracleLinux/OL%s/", m[1])
		t := rpmTarget{
			arch:           arch,
			userspaceRepos: []string{base + "baseos/latest/" + arch + "/", base + "appstream/" + arch + "/"},
		}
		if m[2] == "rhck" {
			t.kernelRepo, t.kernelName = base+"baseos/latest/"+arch+"/", "kernel-core"
		} else {
			t.kernelRepo, t.kernelName = base+"UEKR"+strings.TrimPrefix(m[2], "uek")+"/"+arch+"/", "kernel-uek-core"
		}
		return t, nil
	},
}

func repoPair(baseos, appstream string) rpmTarget {
	return rpmTarget{kernelRepo: baseos, kernelName: "kernel-core", arch: "x86_64", userspaceRepos: []string{baseos, appstream}}
}

// centosSigningKey is the key id of CentOS Stream's official package signing
// key, which names the directory of signed builds in koji.
const centosSigningKey = "8483c65d"

// kojiURL is the permanent address of a CentOS Stream kernel build. Koji keeps
// every build, but its top-level file is the unsigned one; the mirror's file,
// whose sha256 primary.xml states, is the copy signed with the CentOS key,
// which koji keeps under data/signed.
func kojiURL(p RPMPackage) string {
	return fmt.Sprintf("https://kojihub.stream.centos.org/kojifiles/packages/%s/%s/%s/data/signed/%s/%s/%s.rpm",
		kojiName(p.Name), p.Version, p.Release, centosSigningKey, p.Arch, p.NVRA())
}

// kojiName is the koji package (the SRPM name) of a binary package: kernel-core
// is built from kernel.
func kojiName(binary string) string {
	if strings.HasPrefix(binary, "kernel") {
		return "kernel"
	}
	return binary
}

// RPMSources returns the source names [NewRPMResolver] accepts.
func RPMSources() []string { return []string{"almalinux", "centos", "oracle", "rocky"} }

// RPMResolver is a [Resolver] for the RPM family: it reads repomd.xml and
// primary.xml through a [Fetcher].
type RPMResolver struct {
	source string
	target func(string) (rpmTarget, error)
	f      Fetcher
	dec    Decompress
}

var _ Resolver = (*RPMResolver)(nil)

// NewRPMResolver returns the resolver for source, one of [RPMSources]. dec
// decompresses the index files: .gz, .xz and .zst occur in the wild.
func NewRPMResolver(source string, f Fetcher, dec Decompress) (*RPMResolver, error) {
	t, ok := rpmSources[source]
	if !ok {
		return nil, fmt.Errorf("distro: %q is not an RPM source (have %s)", source, strings.Join(RPMSources(), ", "))
	}
	return &RPMResolver{source: source, target: t, f: f, dec: dec}, nil
}

// repoIndex is a repository's repomd.xml, hash and packages.
type repoIndex struct {
	repomdSHA string
	pkgs      []RPMPackage
}

// index reads the repository at base: repomd.xml (checked against wantSHA when
// not empty), then its primary.xml, checked against the checksum repomd.xml
// states. Only packages for which keep is true are decoded.
func (r *RPMResolver) index(ctx context.Context, base, wantSHA string, keep func(name, arch string) bool) (*repoIndex, error) {
	body, err := r.f.Fetch(ctx, base+"repodata/repomd.xml", wantSHA)
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(body)
	_ = body.Close()
	if err != nil {
		return nil, fmt.Errorf("%srepodata/repomd.xml: %w", base, err)
	}
	sum := sha256.Sum256(raw)
	md, err := ParseRepomd(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", base, err)
	}
	prim, ok := md.Find("primary")
	if !ok {
		return nil, fmt.Errorf("%s: repomd.xml lists no primary index", base)
	}
	if prim.ChecksumType != "sha256" || !sha256RE.MatchString(prim.Checksum) {
		return nil, fmt.Errorf("%s: primary index has checksum type %q, want sha256", base, prim.ChecksumType)
	}
	pbody, err := r.f.Fetch(ctx, base+prim.Location, prim.Checksum)
	if err != nil {
		return nil, err
	}
	defer func() { _ = pbody.Close() }()
	plain, err := r.dec(FormatOf(prim.Location), pbody)
	if err != nil {
		return nil, fmt.Errorf("%s%s: %w", base, prim.Location, err)
	}
	if c, ok := plain.(io.Closer); ok {
		defer func() { _ = c.Close() }()
	}
	pkgs, err := ParsePrimary(plain, keep)
	if err != nil {
		return nil, fmt.Errorf("%s%s: %w", base, prim.Location, err)
	}
	return &repoIndex{repomdSHA: hex.EncodeToString(sum[:]), pkgs: pkgs}, nil
}

// Resolve implements [Resolver].
func (r *RPMResolver) Resolve(ctx context.Context, cur Entry) ([]Entry, error) {
	t, err := r.target(cur.Profile)
	if err != nil {
		return nil, err
	}
	idx, err := r.index(ctx, t.kernelRepo, "", func(name, arch string) bool {
		return name == t.kernelName && arch == t.arch
	})
	if err != nil {
		return nil, err
	}
	p, ok := Newest(idx.pkgs, t.kernelName, t.arch)
	// A cross-check profile ("rhel-9.4/rocky") exists to compare rebuilds of
	// one release, so it pins the build of its base profile, which the caller
	// passes as cur.Package, when this source has it.
	if strings.Contains(cur.Profile, "/") && cur.Package != "" {
		for _, c := range idx.pkgs {
			if c.NVRA() == cur.Package {
				p, ok = c, true
			}
		}
	}
	if !ok {
		return nil, fmt.Errorf("%s: %s has no %s for %s", cur.Profile, t.kernelRepo, t.kernelName, t.arch)
	}
	if p.ChecksumType != "sha256" {
		return nil, fmt.Errorf("%s: %s is checksummed with %q, want sha256", cur.Profile, p.NVRA(), p.ChecksumType)
	}
	url := t.kernelRepo + p.Location
	if t.pinURL != nil {
		url = t.pinURL(p)
	}
	return []Entry{{Profile: cur.Profile, Source: r.source, Package: p.NVRA(), SHA256: p.Checksum, URL: url}}, nil
}

// Pins implements [Resolver].
func (r *RPMResolver) Pins(ctx context.Context, cur Entry) ([]Pin, error) {
	t, err := r.target(cur.Profile)
	if err != nil {
		return nil, err
	}
	var pins []Pin
	for _, base := range t.userspaceRepos {
		idx, err := r.index(ctx, base, "", func(string, string) bool { return false })
		if err != nil {
			return nil, err
		}
		pins = append(pins, Pin{Profile: cur.Profile, Source: r.source, URL: base + "repodata/repomd.xml", SHA256: idx.repomdSHA})
	}
	return pins, nil
}

// userspaceNames are the packages whose versions a profile records.
var userspaceNames = map[string]bool{"systemd": true, "libseccomp": true, "runc": true, "crun": true, "containers-common": true}

// containersConf is where containers-common ships the container tools'
// defaults.
const containersConf = "usr/share/containers/containers.conf"

// Userspace implements [Resolver].
func (r *RPMResolver) Userspace(ctx context.Context, pins []Pin) (Userspace, error) {
	if len(pins) == 0 {
		return Userspace{}, errors.New("distro: no userspace indexes pinned")
	}
	want := rpmArch(pins[0].Profile)
	type found struct {
		pkg  RPMPackage
		base string
	}
	best := map[string]found{}
	for _, pin := range pins {
		base, ok := strings.CutSuffix(pin.URL, "repodata/repomd.xml")
		if !ok {
			return Userspace{}, fmt.Errorf("distro: %s is not a repomd.xml URL", pin.URL)
		}
		idx, err := r.index(ctx, base, pin.SHA256, func(name, arch string) bool {
			return userspaceNames[name] && (arch == want || arch == "noarch")
		})
		if err != nil {
			return Userspace{}, err
		}
		for name := range userspaceNames {
			if p, ok := Newest(idx.pkgs, name, want); ok {
				if old, have := best[name]; !have || p.Compare(old.pkg) > 0 {
					best[name] = found{p, base}
				}
			}
		}
	}
	vr := func(name string) string {
		if f, ok := best[name]; ok {
			return f.pkg.VR()
		}
		return ""
	}
	u := Userspace{Systemd: vr("systemd"), Libseccomp: vr("libseccomp"), Runc: vr("runc"), Crun: vr("crun")}
	if cc, ok := best["containers-common"]; ok {
		conf, err := r.readFile(ctx, cc.base, cc.pkg, containersConf)
		if err != nil {
			return Userspace{}, err
		}
		u.DefaultRuntime = DefaultRuntime(conf)
	}
	return u, nil
}

// readFile fetches a package of the repository at base, checked against the
// checksum its index states, and returns one file of it.
func (r *RPMResolver) readFile(ctx context.Context, base string, p RPMPackage, file string) ([]byte, error) {
	if p.ChecksumType != "sha256" {
		return nil, fmt.Errorf("%s is checksummed with %q, want sha256", p.NVRA(), p.ChecksumType)
	}
	body, err := r.f.Fetch(ctx, base+p.Location, p.Checksum)
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	_, data, err := ReadRPMFile(body, r.dec, file)
	return data, err
}

var runtimeRE = regexp.MustCompile(`^(#?)\s*runtime\s*=\s*"([^"]+)"\s*$`)

// DefaultRuntime returns the OCI runtime a containers.conf selects: the first
// uncommented runtime = "..." line, else the value the file's commented
// default shows (containers.conf documents each default as a commented
// assignment), else "".
func DefaultRuntime(conf []byte) string {
	fallback := ""
	for _, line := range strings.Split(string(conf), "\n") {
		m := runtimeRE.FindStringSubmatch(line)
		switch {
		case m == nil:
		case m[1] == "":
			return m[2]
		case fallback == "":
			fallback = m[2]
		}
	}
	return fallback
}

// PackageFile returns the file name of a package URL.
func PackageFile(url string) string { return path.Base(url) }
