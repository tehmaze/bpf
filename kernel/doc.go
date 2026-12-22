// Package kernel describes what a Linux kernel has, as a value.
//
// A [Set] answers, for one kernel, whether each of its features is
// [Present], [Absent] or [Unknown]. The features are the eBPF instruction
// set features, the program, map and attach types, the map flags, the helper
// IDs (global and per program type), the BTF kinds, the verifier limits, the
// seccomp actions, filter flags and notification features, and the system
// calls of each architecture. Gating on a set rather than on a version number
// is right for kernels whose version says little about what they can do, such
// as the distribution kernels that backport the BPF subsystem.
//
// # Producers
//
// [Mainline] returns the set of a mainline release, computed from the
// tables of the kernel sources at the tags from v4.19 to v7.3. Releases older
// than 4.19 answer as 4.19. The tables date what exists, so the helpers per
// program type, the seccomp notification features and everything the tables
// do not name are [Unknown] in such a set. The capabilities of [Set.Feature]
// are dated by hand rather than by the tables. A [Builder] makes a set from
// measurements: a probe of a running kernel, or the profile of a distribution
// kernel.
//
// # Profiles
//
// Profile returns the set of a distribution kernel, measured in a virtual
// machine on the pinned kernel package: "rhel-9.4", "debian-12",
// "ubuntu-24.04-hwe", "oracle-9-uek8", and the aliases such as "rhel-9". A name
// that ends in "-arm64" is of an arm64 kernel, the others are of x86_64. The
// profiles are JSON files that are embedded in the package and refreshed by a
// workflow; see docs/profiles.md. Profiles lists them.
//
// # The nil set
//
// A nil *Set means "the latest kernel, no restrictions": every query answers
// [Present]. Options that take a set can then treat nil as "do not check".
//
// # Unknown
//
// [Unknown] is a state of its own: a feature that nobody measured, or whose
// measurement was inconclusive. The consumers decide what to do with it; the
// sets themselves never turn it into an answer.
// [Intersect] follows the rule "absent if any set says absent, else unknown if
// any set says unknown, else present", which answers "runs on all of these".
// [Set.Diff] lists what two sets answer differently.
//
// # JSON
//
// [Set.MarshalJSON] and [Set.UnmarshalJSON] encode a set in the profile
// format, version [FormatVersion]: stable key order, IDs as ranges
// ("1-9,12"), no timestamps, so that the same set always gives the same
// bytes and a diff of two sets stays small.
//
// The package depends on the root package, ebpf/maps for the map types and
// internal tables only. It never imports ebpf or seccomp, which consume it.
package kernel
