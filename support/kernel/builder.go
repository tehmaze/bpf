package kernel

import (
	"maps"
	"slices"

	"github.com/tehmaze/bpf"
	ebpfmaps "github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// A Builder collects what is known of a kernel and makes a [Set]. It is for
// producers: the probe, the profile generator and tests. The zero Builder is
// not usable; get one from [NewBuilder]. A Builder is not safe for
// concurrent use.
//
// Setting a feature to [Unknown] forgets it.
type Builder struct {
	s Set
}

// NewBuilder returns a Builder for a set of that name. Every feature starts
// out [Unknown].
func NewBuilder(name string) *Builder {
	return &Builder{s: Set{
		name:   name,
		states: map[key]State{},
		limits: map[Limit]uint64{},
	}}
}

// SetName renames the set.
func (b *Builder) SetName(name string) { b.s.name = name }

// SetAliases sets the other names of a profile.
func (b *Builder) SetAliases(aliases ...string) { b.s.aliases = slices.Clone(aliases) }

// SetKernel sets the kernel version the set describes, which is
// informational.
func (b *Builder) SetKernel(v bpf.KernelVersion) { b.s.kernel = v }

// SetRelease sets the kernel release string (uname -r).
func (b *Builder) SetRelease(release string) { b.s.release = release }

// SetArch sets the architecture the set was measured on.
func (b *Builder) SetArch(arch string) {
	if a, ok := canonicalArch(arch); ok {
		arch = a
	}
	b.s.arch = arch
}

// SetDistro sets the distribution build of a profile.
func (b *Builder) SetDistro(d Distro) { b.s.distro = d }

// SetPackage sets the kernel package of a profile.
func (b *Builder) SetPackage(p KernelPackage) { b.s.pkg = p }

// SetUserspace sets the userspace versions of a profile.
func (b *Builder) SetUserspace(u Userspace) { b.s.user = u }

// SetConfig records the value of a kernel configuration option, without the
// CONFIG_ prefix. The empty value means the option is not set.
func (b *Builder) SetConfig(option, value string) {
	if b.s.config == nil {
		b.s.config = map[string]string{}
	}
	b.s.config[option] = value
}

// SetSysctl records the value of a sysctl, for information.
func (b *Builder) SetSysctl(name, value string) {
	if b.s.sysctl == nil {
		b.s.sysctl = map[string]string{}
	}
	b.s.sysctl[name] = value
}

// Note records why a feature is [Unknown], by the key that [Difference] and
// [Set.Notes] use: "prog:lirc_mode2".
func (b *Builder) Note(feature, why string) {
	if b.s.notes == nil {
		b.s.notes = map[string]string{}
	}
	b.s.notes[feature] = why
}

func (b *Builder) set(k key, st State) {
	if st == Unknown {
		delete(b.s.states, k)
		return
	}
	b.s.states[k] = st
}

// SetFeature records a kernel capability.
func (b *Builder) SetFeature(f Feature, st State) { b.set(key{cat: catFeature, id: int64(f)}, st) }

// SetISA records an instruction set feature.
func (b *Builder) SetISA(f ISA, st State) { b.set(key{cat: catISA, id: int64(f)}, st) }

// SetProgramType records a program type.
func (b *Builder) SetProgramType(t progs.Type, st State) {
	b.set(key{cat: catProg, id: int64(t)}, st)
}

// SetAttachType records an attach type, whatever the program type.
func (b *Builder) SetAttachType(a progs.AttachType, st State) {
	b.set(key{cat: catAttach, id: int64(a)}, st)
}

// SetProgramAttachType records an attach type for one program type. Once a
// set has such a record for a program type, [Set.AttachType] answers from it
// for that type, and the global record answers only for the attach types
// the record leaves [Unknown].
func (b *Builder) SetProgramAttachType(t progs.Type, a progs.AttachType, st State) {
	b.set(key{cat: catAttachProg, sub: int64(t), id: int64(a)}, st)
}

// SetMapType records a map type.
func (b *Builder) SetMapType(t ebpfmaps.Type, st State) {
	b.set(key{cat: catMap, id: int64(t)}, st)
}

// SetMapFlag records a map flag, given as its value.
func (b *Builder) SetMapFlag(flag uint32, st State) {
	b.set(key{cat: catMapFlag, id: int64(flag)}, st)
}

// SetHelper records whether the kernel knows a helper ID.
func (b *Builder) SetHelper(id int32, st State) { b.set(key{cat: catHelper, id: int64(id)}, st) }

// SetProgramHelper records whether programs of type t may call a helper.
func (b *Builder) SetProgramHelper(t progs.Type, id int32, st State) {
	b.set(key{cat: catHelperProg, sub: int64(t), id: int64(id)}, st)
}

// SetBTFKind records a BTF kind.
func (b *Builder) SetBTFKind(k BTFKind, st State) { b.set(key{cat: catBTF, id: int64(k)}, st) }

// SetLimit records the value of a limit. Zero forgets it.
func (b *Builder) SetLimit(l Limit, v uint64) {
	if v == 0 {
		delete(b.s.limits, l)
		return
	}
	b.s.limits[l] = v
}

// SetSeccompAction records a seccomp action class.
func (b *Builder) SetSeccompAction(a SeccompAction, st State) {
	b.set(key{cat: catSeccompAction, id: int64(a)}, st)
}

// SetSeccompFlag records a seccomp filter flag, given as its value.
func (b *Builder) SetSeccompFlag(flag uint32, st State) {
	b.set(key{cat: catSeccompFlag, id: int64(flag)}, st)
}

// SetSeccompNotify records a user notification feature.
func (b *Builder) SetSeccompNotify(n SeccompNotify, st State) {
	b.set(key{cat: catNotify, id: int64(n)}, st)
}

// SetSyscall records whether the kernel has a system call on an
// architecture. An architecture name that is not understood is kept as
// given, which the JSON codec refuses.
func (b *Builder) SetSyscall(arch, name string, st State) {
	if a, ok := canonicalArch(arch); ok {
		arch = a
	}
	b.set(key{cat: catSyscall, arch: arch, name: name}, st)
}

// Set returns the set the Builder has collected. Later changes to the
// Builder do not affect it.
func (b *Builder) Set() *Set {
	s := b.s
	s.aliases = slices.Clone(s.aliases)
	s.config = maps.Clone(s.config)
	s.sysctl = maps.Clone(s.sysctl)
	s.states = maps.Clone(s.states)
	s.limits = maps.Clone(s.limits)
	s.notes = maps.Clone(s.notes)
	return &s
}
