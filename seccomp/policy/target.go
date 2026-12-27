package policy

import (
	"slices"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/kernel"
	"github.com/tehmaze/bpf/seccomp"
	"github.com/tehmaze/bpf/seccomp/internal/i386mux"
)

// hasAction reports whether the target kernel has the action class of act.
func (e *effective) hasAction(act seccomp.Action) bool {
	if e.features != nil {
		return e.features.Action(act) != seccomp.FeatureAbsent
	}

	return e.kernel.IsZero() || e.kernel.AtLeast(seccomp.ActionSince(act))
}

// replacement is the action that FallbackDowngrade writes for act: the
// mapping of downgraded in package seccomp.
func replacement(act seccomp.Action) seccomp.Action {
	switch act.Kind() {
	case seccomp.ActKillProcess, seccomp.ActLog, seccomp.ActNotify:
		return seccomp.ActKillThread
	}

	return act
}

// onArch reports whether a rule for name applies to arch: its table has the
// call, or arch is i386 and reaches it through socketcall or ipc, which the
// library does whether or not the table has it.
func onArch(a seccomp.Arch, name string) bool {
	if muxed(a, name) {
		return true
	}

	_, ok := a.Syscall(name)

	return ok
}

// muxed reports whether a reaches name through a multiplexer.
func muxed(a seccomp.Arch, name string) bool {
	_, ok := i386mux.Calls[name]

	return ok && a == seccomp.ArchI386
}

// presentOn reports whether name is a call of arch, and for a name that was
// not written out, one that the target kernel has.
func (e *effective) presentOn(a seccomp.Arch, name string, explicit bool) bool {
	// The multiplexers are older than every kernel a target can name.
	if muxed(a, name) {
		return true
	}

	if _, ok := a.Syscall(name); !ok {
		return false
	}

	switch {
	case explicit:
		return true
	case e.features != nil:
		return e.features.Syscall(a, name) != seccomp.FeatureAbsent
	case e.kernel.IsZero():
		return true
	}

	since, ok := a.SyscallSince(name)

	return !ok || e.kernel.AtLeast(since)
}

// kernelName names the target kernel in messages.
func (e *effective) kernelName() string {
	if e.features != nil {
		return e.features.Name()
	}

	return e.kernel.String()
}

// profile resolves the name of a distribution kernel profile.
func (c *checker) profile(name, path string) *kernel.Set {
	set, err := kernel.Profile(name)
	if err == nil {
		return set
	}

	var names []string

	for _, p := range kernel.Profiles() {
		names = append(append(names, p.Name), p.Aliases...)
	}

	slices.Sort(names)

	if hint := closest(names, name); hint != "" {
		c.diag(SeverityError, CodeKernel, path, "", "unknown profile %q (did you mean %s?)", name, hint)

		return nil
	}

	c.diag(SeverityError, CodeKernel, path, "", "unknown profile %q (known, among others: rhel-9.4, debian-12, ubuntu-24.04)", name)

	return nil
}

// profileSystemd is the systemd release of the userspace of a profile, 0 when
// it has none or there is no group table for it.
func profileSystemd(set *kernel.Set) int {
	v := set.Userspace().Systemd

	end := strings.IndexFunc(v, func(r rune) bool { return r < '0' || r > '9' })
	if end >= 0 {
		v = v[:end]
	}

	n, err := strconv.Atoi(v)
	if err != nil || !slices.Contains(seccomp.SystemdReleases(), n) {
		return 0
	}

	return n
}

// profileBuild is the build of the systemd release that a profile runs: the
// Enterprise Linux one for RHEL and its relatives, "" otherwise or when the
// release has no such build.
func profileBuild(set *kernel.Set, release int) string {
	d := set.Distro()

	switch d.ID {
	case "rhel", "centos-stream", "oracle":
	default:
		return ""
	}

	major, _, _ := strings.Cut(d.Version, ".")

	if build := "el" + major; slices.Contains(seccomp.SystemdBuilds(release), build) {
		return build
	}

	return ""
}
