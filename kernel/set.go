package kernel

import (
	"cmp"
	"iter"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/tehmaze/bpf"
	ebpfmaps "github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/since"
)

// A category is one kind of feature in a set.
type category uint8

const (
	catISA category = iota
	catFeature
	catProg
	catMap
	catMapFlag
	catAttach     // global: id is the attach type
	catAttachProg // per program type: sub is the program type
	catHelper
	catHelperProg
	catBTF
	catSeccompAction
	catSeccompFlag
	catNotify
	catSyscall // arch and name
	numCategories
)

// A key names one feature of a set. The fields a category does not use are
// zero.
type key struct {
	cat  category
	sub  int64  // program type of the per-type categories
	id   int64  // the ID or value of the feature
	arch string // system call architecture
	name string // system call name
}

func (a key) compare(b key) int {
	return cmp.Or(
		cmp.Compare(a.cat, b.cat),
		cmp.Compare(a.sub, b.sub),
		cmp.Compare(a.id, b.id),
		strings.Compare(a.arch, b.arch),
		strings.Compare(a.name, b.name),
	)
}

// Distro identifies the distribution build of a kernel. The zero value
// belongs to mainline and measured sets.
type Distro struct {
	// ID is the distribution: "rhel", "debian", "ubuntu", "mainline".
	ID string

	// Version is the release of the distribution: "9.4", "24.04".
	Version string

	// Flavor is the kernel flavor: "", "uek8", "hwe".
	Flavor string

	// Build says where the kernel package came from: "almalinux", "rocky".
	Build string
}

// KernelPackage is the distribution package that a profile was measured on.
type KernelPackage struct {
	// Name is the file name of the package.
	Name string

	// SHA256 is the hash of the package, in hex.
	SHA256 string

	// URL is where the package was fetched from.
	URL string
}

// Userspace holds the versions of the userspace that goes with a kernel
// profile.
type Userspace struct {
	// Systemd, Libseccomp, Runc and Crun are package versions, empty when
	// the distribution does not package the program.
	Systemd, Libseccomp, Runc, Crun string

	// DefaultRuntime is the container runtime the distribution's stack uses
	// by default.
	DefaultRuntime string
}

// Set describes one kernel: what it has and what it lacks, for every
// feature a probe or a table can name. A feature that the set has no
// information on is [Unknown].
//
// A nil *Set means "the latest kernel, no restrictions": every query answers
// [Present]. Sets are immutable and safe for concurrent use; build one with
// a [Builder] or get one from [Mainline].
type Set struct {
	name     string
	aliases  []string
	kernel   bpf.KernelVersion
	mainline bool // kernel is the version of Mainline(kernel)
	release  string
	arch     string
	distro   Distro
	pkg      KernelPackage
	user     Userspace
	config   map[string]string
	sysctl   map[string]string

	states map[key]State // only Present and Absent
	limits map[Limit]uint64
	notes  map[string]string
}

// Name returns the name of the set: "mainline-6.1", "rhel-9.4", "probe".
func (s *Set) Name() string {
	if s == nil {
		return "latest"
	}
	return s.name
}

// Aliases returns the other names of a profile.
func (s *Set) Aliases() []string {
	if s == nil {
		return nil
	}
	return slices.Clone(s.aliases)
}

// Kernel returns the kernel version the set describes. It is informational
// and never used to decide anything: a distribution kernel reports the
// version of its base release, whatever it has been rebased onto.
func (s *Set) Kernel() bpf.KernelVersion {
	if s == nil {
		return bpf.KernelVersion{}
	}
	return s.kernel
}

// Release returns the kernel release string (uname -r), or "" for a mainline
// set.
func (s *Set) Release() string {
	if s == nil {
		return ""
	}
	return s.release
}

// Mainline returns the version of a set made by [Mainline], and true. The nil
// set is the latest mainline kernel: the zero version and true. Other sets
// report false.
func (s *Set) Mainline() (bpf.KernelVersion, bool) {
	if s == nil {
		return bpf.KernelVersion{}, true
	}
	return s.kernel, s.mainline
}

// Arch returns the architecture the set was measured on, or "" for a set
// that is not tied to one.
func (s *Set) Arch() string {
	if s == nil {
		return ""
	}
	return s.arch
}

// Distro returns the distribution build of a profile, the zero value for
// other sets.
func (s *Set) Distro() Distro {
	if s == nil {
		return Distro{}
	}
	return s.distro
}

// Package returns the kernel package of a profile, the zero value for other
// sets.
func (s *Set) Package() KernelPackage {
	if s == nil {
		return KernelPackage{}
	}
	return s.pkg
}

// Userspace returns the userspace versions of a profile, the zero value for
// other sets.
func (s *Set) Userspace() Userspace {
	if s == nil {
		return Userspace{}
	}
	return s.user
}

// Config returns the value of a kernel configuration option of a profile,
// without the CONFIG_ prefix: Config("BPF_LSM") is "y". It reports false for
// an option the profile does not record.
func (s *Set) Config(option string) (string, bool) {
	if s == nil {
		return "", false
	}
	v, ok := s.config[option]
	return v, ok
}

// Sysctl returns the value of a sysctl recorded in a profile, for
// information: it never gates anything.
func (s *Set) Sysctl(name string) (string, bool) {
	if s == nil {
		return "", false
	}
	v, ok := s.sysctl[name]
	return v, ok
}

// Notes returns why features are [Unknown]: the evidence a measurement left,
// by feature key such as "prog:lirc_mode2". The caller must not change the
// result.
func (s *Set) Notes() map[string]string {
	if s == nil {
		return nil
	}
	return s.notes
}

// state looks one feature up.
func (s *Set) state(k key) State {
	if s == nil {
		return Present
	}
	return s.states[k]
}

// ISA returns whether the kernel has an instruction set feature.
func (s *Set) ISA(f ISA) State { return s.state(key{cat: catISA, id: int64(f)}) }

// Feature returns whether the kernel has a capability.
func (s *Set) Feature(f Feature) State { return s.state(key{cat: catFeature, id: int64(f)}) }

// ProgramType returns whether the kernel has a program type.
func (s *Set) ProgramType(t progs.Type) State {
	return s.state(key{cat: catProg, id: int64(t)})
}

// AttachType returns whether programs of type t can have attach type a. A
// set that records the attach types per program type answers from that
// record; others answer from the attach type alone. An [Absent] program type
// has no attach types.
func (s *Set) AttachType(t progs.Type, a progs.AttachType) State {
	if s == nil {
		return Present
	}
	if s.ProgramType(t) == Absent {
		return Absent
	}
	if st := s.states[key{cat: catAttachProg, sub: int64(t), id: int64(a)}]; st != Unknown {
		return st
	}
	return s.states[key{cat: catAttach, id: int64(a)}]
}

// MapType returns whether the kernel has a map type.
func (s *Set) MapType(t ebpfmaps.Type) State { return s.state(key{cat: catMap, id: int64(t)}) }

// MapFlag returns whether BPF_MAP_CREATE accepts a flag (BPF_F_*), given as
// its value.
func (s *Set) MapFlag(flag uint32) State { return s.state(key{cat: catMapFlag, id: int64(flag)}) }

// Helper returns whether the kernel knows a helper ID (enum bpf_func_id).
// Whether a program of a given type may call it is [Set.ProgramHelper].
func (s *Set) Helper(id int32) State { return s.state(key{cat: catHelper, id: int64(id)}) }

// ProgramHelper returns whether a program of type t may call a helper. A set
// without data for the type answers as [Set.Helper]: [Mainline] has no
// per-type data, because the kernel decides in each program type's
// get_func_proto. An [Absent] program type can call nothing.
func (s *Set) ProgramHelper(t progs.Type, id int32) State {
	if s == nil {
		return Present
	}
	if s.ProgramType(t) == Absent {
		return Absent
	}
	if st := s.states[key{cat: catHelperProg, sub: int64(t), id: int64(id)}]; st != Unknown {
		return st
	}
	return s.Helper(id)
}

// BTFKind returns whether BPF_BTF_LOAD accepts a BTF kind.
func (s *Set) BTFKind(k BTFKind) State { return s.state(key{cat: catBTF, id: int64(k)}) }

// Limit returns the value of a limit, and [Present] when the set knows it,
// else zero and [Unknown]. The nil set has the limits of the latest
// mainline kernel.
func (s *Set) Limit(l Limit) (uint64, State) {
	if s == nil {
		if l >= numLimits {
			return 0, Unknown
		}
		v, ok := since.LimitAt(limitName[l].since, bpf.KernelVersion{})
		if !ok {
			return 0, Unknown
		}
		return v, Present
	}
	if v, ok := s.limits[l]; ok {
		return v, Present
	}
	return 0, Unknown
}

// SeccompAction returns whether the kernel has a seccomp action class.
func (s *Set) SeccompAction(a SeccompAction) State {
	return s.state(key{cat: catSeccompAction, id: int64(a)})
}

// SeccompFlag returns whether seccomp(2) accepts a filter flag
// (SECCOMP_FILTER_FLAG_*), given as its value.
func (s *Set) SeccompFlag(flag uint32) State {
	return s.state(key{cat: catSeccompFlag, id: int64(flag)})
}

// SeccompNotify returns whether the kernel has a user notification feature.
func (s *Set) SeccompNotify(n SeccompNotify) State {
	return s.state(key{cat: catNotify, id: int64(n)})
}

// Syscall returns whether the kernel has a system call. arch is the
// architecture: a name of seccomp.Arch (such as "x86_64", "x86" or "i386",
// "arm64" or "aarch64") is understood.
func (s *Set) Syscall(arch, name string) State {
	a, ok := canonicalArch(arch)
	if !ok {
		if s == nil {
			return Present
		}
		return Unknown
	}
	return s.state(key{cat: catSyscall, arch: a, name: name})
}

// Syscalls iterates over the system calls the set has a state for on arch,
// sorted by name. The nil set yields every call of the since tables,
// [Present].
func (s *Set) Syscalls(arch string) iter.Seq2[string, State] {
	return func(yield func(string, State) bool) {
		a, ok := canonicalArch(arch)
		if !ok {
			return
		}
		if s == nil {
			for _, name := range tableSyscalls(a) {
				if !yield(name, Present) {
					return
				}
			}
			return
		}
		for _, k := range s.sortedKeys() {
			if k.cat == catSyscall && k.arch == a && !yield(k.name, s.states[k]) {
				return
			}
		}
	}
}

// HelperSince returns the mainline release that introduced a helper, for
// error messages. It reports false for an ID the since tables do not have,
// and for a set that is not a mainline one (the nil set is).
func (s *Set) HelperSince(id int32) (bpf.KernelVersion, bool) {
	if s != nil && !s.mainline {
		return bpf.KernelVersion{}, false
	}
	h, ok := since.Helper(id)
	return h.Since, ok
}

// ISASince returns the mainline release that introduced an instruction set
// feature. It reports false for the features without a row in the since
// tables, and for a set that is not a mainline one (the nil set is).
func (s *Set) ISASince(f ISA) (bpf.KernelVersion, bool) {
	if f >= numISA || (s != nil && !s.mainline) {
		return bpf.KernelVersion{}, false
	}
	if f == ISALargePrograms {
		return largeProgramsSince, true
	}
	name := isaName[f].since
	if name == "" {
		return bpf.KernelVersion{}, false
	}
	row, ok := since.LookupISA(name)
	return row.Since, ok
}

// FeatureSince returns the mainline release that introduced a capability. It
// reports false for a set that is not a mainline one (the nil set is), and for a
// capability that no release decides, such as [FeatureBPFLSM].
func (s *Set) FeatureSince(f Feature) (bpf.KernelVersion, bool) {
	if f >= numFeatures || featureInfo[f].since.IsZero() || (s != nil && !s.mainline) {
		return bpf.KernelVersion{}, false
	}
	return featureInfo[f].since, true
}

// largeProgramsSince is the release that lifted the 4096 instruction limit
// for privileged loads, from the limits table.
var largeProgramsSince = func() bpf.KernelVersion {
	for _, l := range since.Limits {
		if l.Name == "max_insns" && l.Value > 4096 {
			return l.Since
		}
	}
	panic("kernel: no max_insns row above 4096")
}()

// sortedKeys returns the keys of the set in order.
func (s *Set) sortedKeys() []key {
	return slices.SortedFunc(maps.Keys(s.states), key.compare)
}

// Syscall architectures and tables.

// archIDs maps the names of an architecture to its since table.
var archIDs = map[string]since.Arch{
	"x86_64": since.ArchX86_64, "amd64": since.ArchX86_64,
	"x32":  since.ArchX32,
	"i386": since.ArchI386, "x86": since.ArchI386, "386": since.ArchI386,
	"arm":     since.ArchARM,
	"aarch64": since.ArchAARCH64, "arm64": since.ArchAARCH64,
	"riscv64": since.ArchRISCV64,
}

// archNames are the canonical names, in the order of since.Arch.
var archNames = [...]string{
	since.ArchX86_64:  "x86_64",
	since.ArchX32:     "x32",
	since.ArchI386:    "i386",
	since.ArchARM:     "arm",
	since.ArchAARCH64: "aarch64",
	since.ArchRISCV64: "riscv64",
}

// canonicalArch returns the canonical name of an architecture name.
func canonicalArch(name string) (string, bool) {
	a, ok := archIDs[strings.ToLower(name)]
	if !ok {
		return "", false
	}
	return archNames[a], true
}

// syscallNames holds the system calls of the since table of every
// architecture, sorted by name.
var syscallNames = sync.OnceValue(func() map[string][]string {
	m := map[string][]string{}
	for a, canonical := range archNames {
		rows := since.Syscalls(since.Arch(a))
		names := make([]string, len(rows))
		for i, r := range rows {
			names[i] = r.Name
		}
		slices.Sort(names)
		m[canonical] = names
	}
	return m
})

// tableSyscalls lists the system calls of the since table of an
// architecture, sorted by name. The caller must not change it.
func tableSyscalls(canonical string) []string { return syscallNames()[canonical] }

// Names of features for diagnostics and keys.

// progName names a program type by the table, else by number.
func progName(id int64) string {
	if e, ok := since.ByID(since.ProgTypes, id); ok {
		return e.Name
	}
	return strconv.FormatInt(id, 10)
}

// tableName names an ID of a table, else by number.
func tableName(table []since.Enum, id int64) string {
	if e, ok := since.ByID(table, id); ok {
		return e.Name
	}
	return strconv.FormatInt(id, 10)
}

// flagName names a flag value by the table, else in hex.
func flagName(table []since.Enum, v int64) string {
	if e, ok := since.ByID(table, v); ok {
		return e.Name
	}
	return "0x" + strconv.FormatInt(v, 16)
}

// String names the feature of a key as "category:name", the form that the
// differences and notes use: "helper:xdp:redirect_map", "syscall:x86_64:read".
func (k key) String() string {
	switch k.cat {
	case catISA:
		return "isa:" + ISA(k.id).String()
	case catFeature:
		return "feature:" + Feature(k.id).String()
	case catProg:
		return "prog:" + progName(k.id)
	case catMap:
		return "map:" + tableName(since.MapTypes, k.id)
	case catMapFlag:
		return "mapFlag:" + flagName(since.MapFlags, k.id)
	case catAttach:
		return "attach:" + tableName(since.AttachTypes, k.id)
	case catAttachProg:
		return "attach:" + progName(k.sub) + ":" + tableName(since.AttachTypes, k.id)
	case catHelper:
		return "helper:" + tableName(since.Helpers, k.id)
	case catHelperProg:
		return "helper:" + progName(k.sub) + ":" + tableName(since.Helpers, k.id)
	case catBTF:
		return "btf:" + BTFKind(k.id).String()
	case catSeccompAction:
		return "seccompAction:" + SeccompAction(k.id).String()
	case catSeccompFlag:
		return "seccompFlag:" + flagName(since.SeccompFlags, k.id)
	case catNotify:
		return "seccompNotify:" + SeccompNotify(k.id).String()
	case catSyscall:
		return "syscall:" + k.arch + ":" + k.name
	}
	return "?"
}
