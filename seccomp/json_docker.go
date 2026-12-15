package seccomp

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf"
)

// DockerOptions selects how [ParseDocker] resolves the conditional parts of
// a Docker (moby) seccomp profile, which moby evaluates against the host and
// the container being started.
type DockerOptions struct {
	// Arch is the architecture the container runs on. It selects the
	// "archMap" entry (the architecture and its sub-architectures become
	// Policy.Arches; for an architecture without an entry, Arches is just
	// Arch) and the native name ("amd64", "arm64", ...) that "arches" in
	// includes and excludes are matched against. Required.
	Arch Arch

	// Caps is the container's bounding capability set, such as
	// "CAP_SYS_ADMIN"; see [DockerDefaultCapabilities].
	Caps []string

	// Kernel is the host kernel release. The zero value means a kernel
	// newer than any minKernel, so every minKernel requirement is met,
	// unless KernelVersion is set.
	Kernel bpf.KernelVersion

	// KernelVersion is the host kernel release as text, such as
	// "6.1.0-18-amd64", parsed with [bpf.ParseKernelVersion]; only its first
	// two numbers matter, as in moby. It is used when Kernel is the zero
	// value. Empty or "latest" means a kernel newer than any minKernel.
	KernelVersion string

	// ContainersCommon reads the profile the way containers-common (Podman,
	// CRI-O, Buildah) does instead of the way moby does:
	//
	//   - "errno" and "defaultErrno" name an errno ("EPERM", "ENOSYS") or
	//     give it in decimal, and take precedence over "errnoRet" and
	//     "defaultErrnoRet".
	//   - "minKernel" is ignored, because containers-common has no such
	//     condition: an entry with one is kept, under includes and under
	//     excludes alike.
	//   - A nil Caps means the capabilities are unknown, and then neither
	//     "includes.caps" nor "excludes.caps" is evaluated, as when a
	//     containers-common caller passes no capabilities. An empty, non-nil
	//     Caps is a container without capabilities.
	//
	// The remaining conditions, "arches" and "caps", work as for moby. See
	// [Policy.MarshalDockerWith] for the matching encoder.
	ContainersCommon bool
}

// DockerDefaultCapabilities returns the capabilities Docker grants a
// container by default (moby's oci/caps DefaultCapabilities).
func DockerDefaultCapabilities() []string {
	return []string{
		"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD",
		"CAP_NET_RAW", "CAP_SETGID", "CAP_SETUID", "CAP_SETFCAP", "CAP_SETPCAP",
		"CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE",
	}
}

type dockerProfile struct {
	DefaultAction   string       `json:"defaultAction"`
	DefaultErrnoRet *uint        `json:"defaultErrnoRet,omitempty"`
	DefaultErrno    string       `json:"defaultErrno,omitempty"`
	Architectures   []string     `json:"architectures,omitempty"`
	ArchMap         []dockerArch `json:"archMap,omitempty"`
	Syscalls        []dockerCall `json:"syscalls"`
}

type dockerArch struct {
	Architecture     string   `json:"architecture"`
	SubArchitectures []string `json:"subArchitectures"`
}

type dockerCall struct {
	Name     string        `json:"name,omitempty"`
	Names    []string      `json:"names,omitempty"`
	Action   string        `json:"action"`
	ErrnoRet *uint         `json:"errnoRet,omitempty"`
	Errno    string        `json:"errno,omitempty"`
	Args     []ociArg      `json:"args,omitempty"`
	Includes *dockerFilter `json:"includes,omitempty"`
	Excludes *dockerFilter `json:"excludes,omitempty"`
}

type dockerFilter struct {
	Caps      []string `json:"caps,omitempty"`
	Arches    []string `json:"arches,omitempty"`
	MinKernel string   `json:"minKernel,omitempty"`
}

// dockerNative maps an Arch to the libseccomp-style name moby matches
// "arches" filters against (moby's goToNative).
func dockerNative(a Arch) string {
	switch a {
	case ArchX86_64, ArchX32:
		return "amd64"
	case ArchI386:
		return "x86"
	case ArchAARCH64:
		return "arm64"
	case ArchARM:
		return "arm"
	case ArchRISCV64:
		return "riscv64"
	}
	return ""
}

// parseMinKernel parses a minKernel value, "<kernel>.<major>" as moby does.
func parseMinKernel(s string) (bpf.KernelVersion, error) {
	parts := strings.SplitN(s, ".", 3)
	if len(parts) != 2 {
		return bpf.KernelVersion{}, fmt.Errorf(`invalid kernel version %q, expected "<kernel>.<major>"`, s)
	}
	k, err1 := strconv.ParseUint(parts[0], 10, 8)
	m, err2 := strconv.ParseUint(parts[1], 10, 8)
	if err1 != nil || err2 != nil {
		return bpf.KernelVersion{}, fmt.Errorf(`invalid kernel version %q, expected "<kernel>.<major>"`, s)
	}
	if k == 0 && m == 0 {
		return bpf.KernelVersion{}, fmt.Errorf("invalid kernel version %q: cannot be 0.0", s)
	}
	return bpf.KernelVersion{Major: uint16(k), Minor: uint16(m)}, nil
}

// ParseDocker parses a Docker seccomp profile (moby's profiles/seccomp
// format, like its default.json) into a [Policy], applying the profile's
// conditions as moby's setupSeccomp does:
//
//   - "architectures" and "archMap" are mutually exclusive; archMap is
//     resolved with opts.Arch (see [DockerOptions]).
//   - "name" and "names" are mutually exclusive.
//   - A syscall entry is dropped if any of its excludes matches: opts.Arch's
//     native name is in excludes.arches, any of excludes.caps is in opts.Caps,
//     or the kernel is at least excludes.minKernel.
//   - A syscall entry with includes is dropped unless all of them hold: the
//     native name is in includes.arches (if given), every one of
//     includes.caps is in opts.Caps, and the kernel is at least
//     includes.minKernel.
//
// The architecture conditions are resolved here against opts.Arch, so the
// rules of the result have a nil [Rule.Arches]; [Policy.MarshalDocker] writes
// a rule's Arches as its "includes.arches" or "excludes.arches".
//
// A profile with neither default action nor syscalls is an error here (moby
// takes it to mean "seccomp disabled"). Actions, errnoRet, arguments and
// the remaining details follow [ParseOCI].
func ParseDocker(data []byte, opts DockerOptions) (*Policy, error) {
	var prof dockerProfile
	if err := json.Unmarshal(data, &prof); err != nil {
		return nil, fmt.Errorf("seccomp: parsing Docker profile: %w", err)
	}
	if dockerNative(opts.Arch) == "" {
		return nil, fmt.Errorf("seccomp: DockerOptions.Arch %v is not a supported architecture", opts.Arch)
	}
	if prof.DefaultAction == "" {
		return nil, fmt.Errorf("seccomp: Docker profile has no defaultAction")
	}
	if len(prof.Architectures) != 0 && len(prof.ArchMap) != 0 {
		return nil, fmt.Errorf("seccomp: both 'architectures' and 'archMap' are specified in the seccomp profile, use either 'architectures' or 'archMap'")
	}
	host := opts.Kernel
	if host.IsZero() {
		var err error
		if host, err = bpf.ParseKernelVersion(opts.KernelVersion); err != nil {
			return nil, fmt.Errorf("seccomp: cannot parse kernel version %q: %w", opts.KernelVersion, err)
		}
	}
	atLeast := host.AtLeast
	common := opts.ContainersCommon
	// containers-common evaluates capability conditions only when it is
	// given a capability set.
	checkCaps := !common || opts.Caps != nil

	p := &Policy{}
	var err error
	defErrno := prof.DefaultErrnoRet
	if opts.ContainersCommon {
		if defErrno, err = commonErrno(prof.DefaultErrno, defErrno); err != nil {
			return nil, fmt.Errorf("seccomp: default action: %w", err)
		}
	}
	if p.DefaultAction, err = ociAction(prof.DefaultAction, defErrno); err != nil {
		return nil, fmt.Errorf("seccomp: default action: %w", err)
	}
	switch {
	case len(prof.ArchMap) != 0:
		for _, m := range prof.ArchMap {
			a, err := ParseArch(m.Architecture)
			if err != nil || a != opts.Arch {
				continue
			}
			if p.Arches, err = ociArches(append([]string{m.Architecture}, m.SubArchitectures...)); err != nil {
				return nil, fmt.Errorf("seccomp: archMap: %w", err)
			}
			break
		}
		if p.Arches == nil {
			p.Arches = []Arch{opts.Arch}
		}
	case len(prof.Architectures) != 0:
		if p.Arches, err = ociArches(prof.Architectures); err != nil {
			return nil, fmt.Errorf("seccomp: %w", err)
		}
	default:
		p.Arches = []Arch{opts.Arch}
	}

	native := dockerNative(opts.Arch)
	for i, sc := range prof.Syscalls {
		names := sc.Names
		if sc.Name != "" {
			if len(sc.Names) != 0 {
				return nil, fmt.Errorf("seccomp: syscalls[%d]: both 'name' and 'names' are specified in the seccomp profile, use either 'name' or 'names'", i)
			}
			names = []string{sc.Name}
		}
		if ex := sc.Excludes; ex != nil {
			if slices.Contains(ex.Arches, native) {
				continue
			}
			if checkCaps && slices.ContainsFunc(ex.Caps, func(c string) bool { return slices.Contains(opts.Caps, c) }) {
				continue
			}
			if ex.MinKernel != "" && !common {
				min, err := parseMinKernel(ex.MinKernel)
				if err != nil {
					return nil, fmt.Errorf("seccomp: syscalls[%d]: %w", i, err)
				}
				if atLeast(min) {
					continue
				}
			}
		}
		if in := sc.Includes; in != nil {
			if len(in.Arches) > 0 && !slices.Contains(in.Arches, native) {
				continue
			}
			if checkCaps && slices.ContainsFunc(in.Caps, func(c string) bool { return !slices.Contains(opts.Caps, c) }) {
				continue
			}
			if in.MinKernel != "" && !common {
				min, err := parseMinKernel(in.MinKernel)
				if err != nil {
					return nil, fmt.Errorf("seccomp: syscalls[%d]: %w", i, err)
				}
				if !atLeast(min) {
					continue
				}
			}
		}
		errno := sc.ErrnoRet
		if common {
			if errno, err = commonErrno(sc.Errno, errno); err != nil {
				return nil, fmt.Errorf("seccomp: syscalls[%d]: %w", i, err)
			}
		}
		rules, err := ociRules(names, sc.Action, errno, sc.Args)
		if err != nil {
			return nil, fmt.Errorf("seccomp: syscalls[%d]: %w", i, err)
		}
		p.Rules = append(p.Rules, rules...)
	}
	return p, nil
}

// commonErrno is containers-common's getErrno: a non-empty errno name or
// number wins over the numeric errnoRet.
func commonErrno(errno string, def *uint) (*uint, error) {
	if errno == "" {
		return def, nil
	}
	v, err := parseErrno(errno)
	if err != nil {
		return nil, err
	}
	return &v, nil
}
