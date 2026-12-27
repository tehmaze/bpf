package main

import (
	"regexp"
	"slices"
	"strings"

	"github.com/tehmaze/bpf/internal/libseccomp"
	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/seccomp"
)

// libDirs are where libseccomp.so.2 is looked for, the directories of the
// native ABI first.
var libDirs = map[seccomp.Arch][]string{
	seccomp.ArchX86_64:  {"/usr/lib64", "/lib64", "/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu"},
	seccomp.ArchI386:    {"/usr/lib/i386-linux-gnu", "/lib/i386-linux-gnu"},
	seccomp.ArchAARCH64: {"/usr/lib64", "/lib64", "/usr/lib/aarch64-linux-gnu", "/lib/aarch64-linux-gnu"},
	seccomp.ArchARM:     {"/usr/lib/arm-linux-gnueabihf", "/lib/arm-linux-gnueabihf"},
	seccomp.ArchRISCV64: {"/usr/lib64", "/lib64", "/usr/lib/riscv64-linux-gnu", "/lib/riscv64-linux-gnu"},
}

var commonLibDirs = []string{"/usr/local/lib64", "/usr/local/lib", "/usr/lib", "/lib"}

var libseccompFile = regexp.MustCompile(`^libseccomp\.so\.([0-9]+\.[0-9]+\.[0-9]+)$`)

// libseccompVersion returns the version in the real file name of
// libseccomp.so.2, "" when there is none.
func (h *host) libseccompVersion() string {
	arch, _ := h.arch()

	for _, dir := range append(slices.Clone(libDirs[arch]), commonLibDirs...) {
		path, err := h.evalSymlinks(dir + "/libseccomp.so.2")
		if err != nil {
			continue
		}

		if m := libseccompFile.FindStringSubmatch(path[strings.LastIndexByte(path, '/')+1:]); m != nil {
			return m[1]
		}
	}

	return ""
}

// checkLibseccomp reports the rules that a runtime with this libseccomp
// leaves out.
func checkLibseccomp(r *report, in *checkInput, o *checkOptions, h *host) {
	if !in.given() {
		return
	}

	version, source := o.libseccomp, "flag"

	if version == "" && o.profile != "" {
		// check has resolved the profile.
		if set, err := kernel.Profile(o.profile); err == nil {
			version, source = set.Userspace().Libseccomp, "profile"
		}
	}

	if version == "" && h.os == "linux" {
		version, source = h.libseccompVersion(), "host"
	}

	if version == "" {
		r.add(kindLibseccompUnknown, sevInfo,
			"no libseccomp version is known, so dropped rules are not checked: give -libseccomp VERSION or -profile NAME")

		return
	}

	release, beyond, ok := libseccomp.Release(version)
	if !ok {
		r.add(kindLibseccompUnknown, sevInfo, "libseccomp %s is not a version from %s on, so dropped rules are not checked",
			version, libseccomp.Releases()[0])

		return
	}

	r.checked = true
	r.Host.Libseccomp, r.Host.LibseccompSource = version, source

	if beyond {
		r.add(kindLibseccompUnknown, sevInfo, "libseccomp %s is not in the table; it is judged as %s", version, release)
	}

	dropped := map[string]*drop{}
	unsupported := []string{}

	for _, v := range in.views {
		for _, rule := range v.policy.Rules {
			effect, severity := dropEffect(v.policy, rule.Action)
			if effect == "" {
				continue
			}

			for _, a := range v.arches {
				if len(rule.Arches) > 0 && !slices.Contains(rule.Arches, a) {
					continue
				}

				if _, has := a.Syscall(rule.Syscall); !has {
					continue
				}

				resolves, supported := libseccomp.Resolves(release, a.String(), rule.Syscall)

				switch {
				case !supported:
					if !slices.Contains(unsupported, a.String()) {
						unsupported = append(unsupported, a.String())
					}
				case !resolves:
					d := dropped[rule.Syscall]
					if d == nil {
						d = &drop{effect: effect, severity: severity}
						dropped[rule.Syscall] = d
					} else if severityRank[severity] < severityRank[d.severity] {
						d.effect, d.severity = effect, severity
					}

					if !slices.Contains(d.arches, a.String()) {
						d.arches = append(d.arches, a.String())
					}
				}
			}
		}
	}

	names := make([]string, 0, len(dropped))
	for n := range dropped {
		names = append(names, n)
	}

	slices.Sort(names)

	for _, n := range names {
		d := dropped[n]
		r.add(kindDrops, d.severity, "libseccomp %s cannot resolve %s (%s): %s",
			release, n, strings.Join(d.arches, ", "), d.effect).Syscalls = []string{n}
	}

	if len(unsupported) > 0 {
		r.add(kindUnavailable, sevInfo, "libseccomp %s does not support %s, so its rules are not checked there",
			release, strings.Join(unsupported, ", "))
	}
}

var severityRank = map[string]int{sevError: 0, sevWarning: 1, sevInfo: 2}

type drop struct {
	effect, severity string
	arches           []string
}

// dropEffect says what losing a rule with the action act does to its call,
// "" when nothing changes.
func dropEffect(p *seccomp.Policy, act seccomp.Action) (effect, severity string) {
	allows := act.Kind() == seccomp.ActAllow || act.Kind() == seccomp.ActLog

	switch {
	case defaultAllows(p) && !allows:
		return "the deny rule is skipped and the call stays allowed", sevError
	case !defaultAllows(p) && allows:
		return "the allow rule is skipped and the call is denied", sevWarning
	case !defaultAllows(p) && act != p.DefaultAction:
		return "the rule is skipped and the call gets the default action", sevInfo
	}

	return "", ""
}
