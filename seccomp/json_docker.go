package seccomp

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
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
	// KernelVersion is the host kernel release, such as "6.1.0-18-amd64";
	// only its first two numbers matter, as in moby. Empty means a kernel
	// newer than any minKernel, so every minKernel requirement is met.
	KernelVersion string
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

type kernelVersion struct{ kernel, major uint64 }

// parseMinKernel parses a minKernel value, "<kernel>.<major>" as moby does.
func parseMinKernel(s string) (kernelVersion, error) {
	parts := strings.SplitN(s, ".", 3)
	if len(parts) != 2 {
		return kernelVersion{}, fmt.Errorf(`invalid kernel version %q, expected "<kernel>.<major>"`, s)
	}
	k, err1 := strconv.ParseUint(parts[0], 10, 8)
	m, err2 := strconv.ParseUint(parts[1], 10, 8)
	if err1 != nil || err2 != nil {
		return kernelVersion{}, fmt.Errorf(`invalid kernel version %q, expected "<kernel>.<major>"`, s)
	}
	if k == 0 && m == 0 {
		return kernelVersion{}, fmt.Errorf("invalid kernel version %q: cannot be 0.0", s)
	}
	return kernelVersion{k, m}, nil
}

// parseHostKernel reads the first two numbers of a kernel release.
func parseHostKernel(s string) (kernelVersion, error) {
	var nums [2]uint64
	rest := s
	for i := range nums {
		end := 0
		for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
			end++
		}
		if end == 0 || end > 8 {
			return kernelVersion{}, fmt.Errorf("cannot parse kernel version %q", s)
		}
		nums[i], _ = strconv.ParseUint(rest[:end], 10, 64)
		rest = rest[end:]
		if i == 0 {
			if !strings.HasPrefix(rest, ".") {
				return kernelVersion{}, fmt.Errorf("cannot parse kernel version %q", s)
			}
			rest = rest[1:]
		}
	}
	return kernelVersion{nums[0], nums[1]}, nil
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
	var host kernelVersion
	haveHost := opts.KernelVersion != ""
	if haveHost {
		var err error
		if host, err = parseHostKernel(opts.KernelVersion); err != nil {
			return nil, fmt.Errorf("seccomp: %w", err)
		}
	}
	atLeast := func(min kernelVersion) bool {
		if !haveHost {
			return true
		}
		return host.kernel > min.kernel || (host.kernel == min.kernel && host.major >= min.major)
	}

	p := &Policy{}
	var err error
	if p.DefaultAction, err = ociAction(prof.DefaultAction, prof.DefaultErrnoRet); err != nil {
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
			if slices.ContainsFunc(ex.Caps, func(c string) bool { return slices.Contains(opts.Caps, c) }) {
				continue
			}
			if ex.MinKernel != "" {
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
			if slices.ContainsFunc(in.Caps, func(c string) bool { return !slices.Contains(opts.Caps, c) }) {
				continue
			}
			if in.MinKernel != "" {
				min, err := parseMinKernel(in.MinKernel)
				if err != nil {
					return nil, fmt.Errorf("seccomp: syscalls[%d]: %w", i, err)
				}
				if !atLeast(min) {
					continue
				}
			}
		}
		rules, err := ociRules(names, sc.Action, sc.ErrnoRet, sc.Args)
		if err != nil {
			return nil, fmt.Errorf("seccomp: syscalls[%d]: %w", i, err)
		}
		p.Rules = append(p.Rules, rules...)
	}
	return p, nil
}
