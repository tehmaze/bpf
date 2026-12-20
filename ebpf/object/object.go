package object

import (
	"encoding/binary"
	"errors"
	"io"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Errors reported per program in [Program.Err] and per map in [MapSpec.Err];
// test with [errors.Is].
var (
	// ErrCORE marks a program with CO-RE relocations when no target BTF was
	// given ([WithTargetBTF]), or with a relocation that the target BTF
	// cannot resolve in a way that a poisoned instruction can stand for.
	ErrCORE = errors.New("object: CO-RE relocation")

	// ErrKfunc marks a call to a kernel function (kfunc).
	ErrKfunc = errors.New("object: kfunc call")

	// ErrKsym marks a reference to a kernel symbol (a __ksym extern).
	ErrKsym = errors.New("object: ksym reference")

	// ErrKconfig marks a reference to a .kconfig extern.
	ErrKconfig = errors.New("object: kconfig extern")

	// ErrUnsupportedReloc marks a relocation of a type or shape that the
	// reader does not handle.
	ErrUnsupportedReloc = errors.New("object: unsupported relocation")

	// ErrUnsupportedMap marks a map definition that the reader does not
	// handle; programs that use the map carry it too.
	ErrUnsupportedMap = errors.New("object: unsupported map definition")

	// ErrUnknownSection marks a program in a section whose name gives no
	// program type. [Program.Type] is then [progs.TypeUnspec].
	ErrUnknownSection = errors.New("object: unknown section name")
)

// Collection is the content of one BPF ELF object: its programs, linked and
// relocated, and its maps.
type Collection struct {
	// Programs are the loadable programs, the functions outside ".text",
	// ordered by section and offset.
	Programs []*Program

	// Maps are the map definitions: legacy "maps" first, then BTF ".maps",
	// then the global data maps (.data, .rodata, .bss and their suffixed
	// variants), then jump tables. A map's index here is what the
	// instructions of [Program.Instructions] carry in Imm, with source
	// [ebpf.PseudoMapFD] or [ebpf.PseudoMapValue].
	Maps []*MapSpec

	// BTF is the object's own BTF, or nil when it has none.
	BTF *btf.Spec

	// License is the content of the "license" section, without the
	// trailing NUL; empty when there is none.
	License string

	// KernelVersion is the content of the "version" section, or 0.
	KernelVersion uint32

	// ByteOrder is the byte order of the object (bpfel or bpfeb).
	ByteOrder binary.ByteOrder
}

// Program is one loadable program of an object.
type Program struct {
	// Name is the function's symbol name.
	Name string

	// Section is the ELF section that holds the function, such as
	// "kprobe/sys_execve" or "xdp".
	Section string

	// Type and AttachType are derived from Section with the naming rules
	// that libbpf documents (SEC("xdp"), SEC("kprobe/..."), SEC("tp/...")
	// and so on).
	Type       progs.Type
	AttachType progs.AttachType

	// AttachTo is the part of Section after the prefix that names the
	// attach point, such as "sys_execve" for "kprobe/sys_execve" or
	// "syscalls/sys_enter_openat" for "tracepoint/syscalls/sys_enter_openat";
	// empty when the section names none.
	AttachTo string

	// Sleepable is set for the sleepable section variants (".s" suffix).
	Sleepable bool

	// Instructions is the runnable program, ready for [ebpf.New]: the
	// function's body with map, global data and CO-RE relocations applied,
	// followed by a copy of every subprogram it calls, transitively and once
	// each, with call and function-address immediates pointing at the
	// copies. It is nil when Err is non-nil.
	Instructions []ebpf.Instruction

	// Raw is the function's own body as compiled, with no relocation
	// applied.
	Raw []ebpf.Instruction

	// Subprograms are the names of the appended functions, in order.
	Subprograms []string

	// Maps are the indices into [Collection.Maps] that Instructions refer
	// to, sorted.
	Maps []int

	// FuncInfo are the func_info records of Instructions, InsnOff in
	// instruction slots; empty without .BTF.ext.
	FuncInfo []btf.FuncInfo

	// Lines is the line information of Instructions; empty without
	// .BTF.ext.
	Lines btf.LineTable

	// CORE are the fixups applied to Instructions, by instruction slot, for
	// explanation and tests; empty without CO-RE relocations.
	CORE []COREApplied

	// Err is nil, or the reasons the program cannot run: an errors.Join of
	// wrapped Err* values of this package, including those of the
	// subprograms it calls.
	Err error
}

// COREApplied is one CO-RE fixup as applied to a program.
type COREApplied struct {
	// Insn is the instruction slot in [Program.Instructions].
	Insn int

	// Fixup is the outcome of the relocation.
	Fixup btf.COREFixup
}

// MapSpec is a map definition: a legacy struct bpf_map_def, a BTF-defined
// map, a global data section or a jump table.
type MapSpec struct {
	Name       string
	Type       maps.Type
	KeySize    uint32
	ValueSize  uint32
	MaxEntries uint32
	Flags      uint32

	// MapExtra is the map_extra attribute (bloom filters, arenas).
	MapExtra uint64

	// Pinning is the BTF map's pinning attribute (0 none, 1 by name).
	Pinning uint32

	// Key and Value are the BTF types of key and value, 0 when unknown.
	Key, Value uint32

	// Internal marks a global data map: an array of one entry whose value is
	// the section, named after the section (".data", ".rodata.str1.1").
	Internal bool

	// ReadOnly marks a map frozen after initialisation: .rodata and jump
	// tables.
	ReadOnly bool

	// Init is the initial value of key 0 of an Internal map: the section's
	// bytes, or zeros for .bss.
	Init []byte

	// Inner is the template of the maps inside a map-in-map; nil otherwise.
	Inner *MapSpec

	// Slots are the initial entries of a program array or map-in-map.
	Slots []MapSlot

	// JumpTable holds the targets, as instruction slots of the owning
	// program, of a jump table map ([maps.TypeInsnArray]); Owner names that
	// program.
	JumpTable []uint32
	Owner     string

	// Err is non-nil when the definition could not be interpreted.
	Err error
}

// MapSlot is an initial entry of a program array or a map-in-map.
type MapSlot struct {
	// Index is the key of the entry.
	Index uint32

	// Map is the index in [Collection.Maps] of the inner map, or -1.
	Map int

	// Program is the name of the program for a program array, or empty.
	Program string
}

// Option configures [Load].
type Option func(*config)

type config struct {
	target *btf.Spec
}

// WithTargetBTF resolves CO-RE relocations against target, such as the
// result of [btf.LoadFile] on a kernel's vmlinux or [btf.LoadKernel].
// Without it a program with CO-RE relocations carries [ErrCORE].
func WithTargetBTF(target *btf.Spec) Option {
	return func(c *config) { c.target = target }
}

// Load reads a BPF ELF object.
func Load(r io.ReaderAt, opts ...Option) (*Collection, error) {
	panic("object: Load not implemented")
}

// LoadFile reads the BPF ELF object at path.
func LoadFile(path string, opts ...Option) (*Collection, error) {
	panic("object: LoadFile not implemented")
}

// Program returns the program named name, or nil.
func (c *Collection) Program(name string) *Program {
	for _, p := range c.Programs {
		if p.Name == name {
			return p
		}
	}
	return nil
}

// Map returns the map named name, or nil.
func (c *Collection) Map(name string) *MapSpec {
	for _, m := range c.Maps {
		if m.Name == name {
			return m
		}
	}
	return nil
}

// NewMaps creates a runtime map for every map of the collection, in
// [Collection.Maps] order, with global data maps holding their initial
// contents. The result is meant for [ebpf.WithMaps]. A map whose type
// ebpf/maps cannot create is nil in the result and reported in the joined
// error; the other maps are still created.
func (c *Collection) NewMaps() ([]maps.Map, error) {
	panic("object: NewMaps not implemented")
}

// NewVM is shorthand for NewMaps followed by [ebpf.New] on the program named
// name, with the maps prepended to opts.
func (c *Collection) NewVM(name string, opts ...ebpf.Option) (*ebpf.VM, error) {
	panic("object: NewVM not implemented")
}
