package maps

import "slices"

// The map flags that say what a program may do with the map, from Linux 5.2.
// User space, and so the methods of a map here, is not bound by them. The
// verifier refuses a program that breaks them; package ebpf also fails the
// run of a program that was not verified.
const (
	// FlagRdonlyProg is BPF_F_RDONLY_PROG: a program may not store into the
	// values, or update, delete, push or pop an element. libbpf sets it on
	// .rodata.
	FlagRdonlyProg uint32 = 1 << 7

	// FlagWronlyProg is BPF_F_WRONLY_PROG: a program may not load from the
	// values. It may still look an element up, and peek at a queue.
	FlagWronlyProg uint32 = 1 << 8
)

// The flags BPF_F_RDONLY and BPF_F_WRONLY limit a file descriptor of the map.
const (
	flagRdonly uint32 = 1 << 3
	flagWronly uint32 = 1 << 4
)

// mapFlags are the creation flags of a map.
type mapFlags struct{ flags uint32 }

// Flags returns the map flags the map was created with.
func (f *mapFlags) Flags() uint32 { return f.flags }

func (f *mapFlags) setFlags(v uint32) { f.flags = v }

// mapKptrs are the kptr fields of a map that holds no references: see
// [Spec.Kptrs].
type mapKptrs struct{ kptrs []KptrField }

// Kptrs returns the kptr fields of the values, sorted by offset.
func (k *mapKptrs) Kptrs() []KptrField { return slices.Clone(k.kptrs) }

func (k *mapKptrs) setKptrs(f []KptrField) { k.kptrs = f }

// checkAccessFlags returns why the kernel refuses the access flags of s, or
// "". Measured on Linux 4.19 to 7.3: 4.19 knows neither FlagRdonlyProg nor
// FlagWronlyProg; from 5.4 every release answers the same.
func checkAccessFlags(s Spec) string {
	if s.Flags&(flagRdonly|flagWronly) == flagRdonly|flagWronly {
		return "BPF_F_RDONLY and BPF_F_WRONLY exclude each other"
	}
	if s.Flags&(FlagRdonlyProg|FlagWronlyProg) == FlagRdonlyProg|FlagWronlyProg {
		return "BPF_F_RDONLY_PROG and BPF_F_WRONLY_PROG exclude each other"
	}
	switch s.Type {
	case TypeRingBuf:
		if s.Flags&(flagRdonly|flagWronly|FlagRdonlyProg|FlagWronlyProg) != 0 {
			return "the type takes no access flags"
		}
	case TypeProgArray, TypePerfEventArray, TypeStackTrace, TypeCgroupArray, TypeArrayOfMaps:
		if s.Flags&(FlagRdonlyProg|FlagWronlyProg) != 0 {
			return "the type takes neither BPF_F_RDONLY_PROG nor BPF_F_WRONLY_PROG"
		}
	}
	if s.Flags&(FlagRdonlyProg|FlagWronlyProg) != 0 && (s.HasSpinLock || s.HasTimer || len(s.Kptrs) > 0) {
		// EACCES from Linux 6.6 on. Before, some combinations were taken:
		// FlagWronlyProg with a lock or a timer, and either with a kptr.
		return "a value with a spin lock, a timer or a kptr takes neither BPF_F_RDONLY_PROG nor BPF_F_WRONLY_PROG"
	}
	return ""
}
