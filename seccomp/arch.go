package seccomp

import (
	"fmt"
	"iter"
	"strings"
)

// Arch identifies a system call ABI. For native ABIs the value is the
// kernel's AUDIT_ARCH_* constant, which is what seccomp_data.arch holds. The
// x32 ABI has no audit value of its own (it runs as AUDIT_ARCH_X86_64 with
// X32SyscallBit set in the syscall number), so ArchX32 uses libseccomp's
// SCMP_ARCH_X32 token instead.
type Arch uint32

// Supported architectures.
const (
	ArchX86_64  Arch = 0xc000003e // AUDIT_ARCH_X86_64
	ArchX32     Arch = 0x4000003e // SCMP_ARCH_X32 (not an audit value)
	ArchI386    Arch = 0x40000003 // AUDIT_ARCH_I386
	ArchAARCH64 Arch = 0xc00000b7 // AUDIT_ARCH_AARCH64
	ArchARM     Arch = 0x40000028 // AUDIT_ARCH_ARM
	ArchRISCV64 Arch = 0xc00000f3 // AUDIT_ARCH_RISCV64
)

// X32SyscallBit is set in the syscall number of every x32 system call
// (__X32_SYSCALL_BIT).
const X32SyscallBit = 0x40000000

// archNames lists each architecture's canonical name first, followed by
// accepted aliases (libseccomp and OCI spellings).
var archNames = map[Arch][]string{
	ArchX86_64:  {"x86_64", "amd64", "SCMP_ARCH_X86_64"},
	ArchX32:     {"x32", "SCMP_ARCH_X32"},
	ArchI386:    {"x86", "i386", "386", "SCMP_ARCH_X86"},
	ArchAARCH64: {"aarch64", "arm64", "SCMP_ARCH_AARCH64"},
	ArchARM:     {"arm", "SCMP_ARCH_ARM"},
	ArchRISCV64: {"riscv64", "SCMP_ARCH_RISCV64"},
}

// Arches returns every supported architecture in a stable order.
func Arches() []Arch {
	return []Arch{ArchX86_64, ArchX32, ArchI386, ArchAARCH64, ArchARM, ArchRISCV64}
}

// String returns the canonical name of a (e.g. "x86_64"), or a hex value
// for an unknown architecture.
func (a Arch) String() string {
	if n, ok := archNames[a]; ok {
		return n[0]
	}
	return fmt.Sprintf("Arch(%#x)", uint32(a))
}

// ParseArch resolves an architecture name or alias, case-insensitively.
func ParseArch(s string) (Arch, error) {
	for a, names := range archNames {
		for _, n := range names {
			if strings.EqualFold(n, s) {
				return a, nil
			}
		}
	}
	return 0, fmt.Errorf("seccomp: unknown architecture %q", s)
}

// AuditArch returns the value seccomp_data.arch holds for system calls of
// this ABI (AUDIT_ARCH_X86_64 for x32).
func (a Arch) AuditArch() uint32 {
	if a == ArchX32 {
		return uint32(ArchX86_64)
	}
	return uint32(a)
}

// registerSyscalls is called from the generated zsyscalls_*.go files. It
// takes ownership of names.
func registerSyscalls(a Arch, names map[string]int32) {
	defaultSyscalls.arch[a] = newArchSyscalls(names)
}

// Syscall resolves a system call name to its number on a.
func (a Arch) Syscall(name string) (nr int32, ok bool) {
	return defaultSyscalls.Number(a, name)
}

// SyscallName resolves a system call number on a to its name.
func (a Arch) SyscallName(nr int32) (name string, ok bool) {
	return defaultSyscalls.Name(a, nr)
}

// Syscalls iterates over the system calls of a in ascending number order.
func (a Arch) Syscalls() iter.Seq2[string, int32] {
	return defaultSyscalls.All(a)
}
