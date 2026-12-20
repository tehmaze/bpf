package ctx

import (
	"encoding/binary"
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// Arch is a CPU architecture whose struct pt_regs a kprobe program sees.
type Arch uint8

// Architectures with a pt_regs layout.
const (
	ArchX86_64 Arch = iota + 1
	ArchARM64
)

// String returns "x86_64" or "arm64".
func (a Arch) String() string {
	switch a {
	case ArchX86_64:
		return "x86_64"
	case ArchARM64:
		return "arm64"
	}
	return fmt.Sprintf("Arch(%d)", uint8(a))
}

// x86RegNames are the fields of x86_64 struct pt_regs in order, each a u64:
// r15 at offset 0 up to ss at 160, 168 bytes in all.
var x86RegNames = [...]string{
	"r15", "r14", "r13", "r12", "bp", "bx", "r11", "r10", "r9", "r8",
	"ax", "cx", "dx", "si", "di", "orig_ax", "ip", "cs", "flags", "sp", "ss",
}

// Sizes of struct pt_regs. The arm64 value is the kernel's struct pt_regs
// since Linux 5.9 (user_pt_regs is 272 bytes, then orig_x0, syscallno,
// sdei_ttbr1, pmr_save, stackframe, lockdep_hardirqs and exit_rcu), which is
// what the verifier accepts as the size of a kprobe context
// (sizeof(struct pt_regs) in kprobe_prog_is_valid_access). The tail beyond
// user_pt_regs depends on the kernel release and configuration; programs only
// use the first 272 bytes through PT_REGS_* macros.
const (
	x86RegsSize   = 168
	arm64RegsSize = 336
)

// argRegsX86 are the offsets of function arguments 1 to 6 on x86_64: di, si,
// dx, cx, r8, r9.
var argRegsX86 = [...]uint32{112, 104, 96, 88, 72, 64}

const (
	x86RetOff = 80  // ax
	x86IPOff  = 128 // ip
	x86SPOff  = 152 // sp

	arm64RetOff = 0   // x0
	arm64SPOff  = 248 // sp
	arm64IPOff  = 256 // pc
)

// RegsLayout returns the layout of struct pt_regs for a kprobe program on
// architecture a, or nil for an unknown one. Any aligned load inside the
// struct is allowed.
//
// Stores are refused before Linux 6.18. From there the x86_64 layout takes
// them in r15 to di, ip and sp (any aligned size inside the register), and
// from 6.19 to 7.2 in orig_ax, cs, flags and ss as well; 7.3 closes those
// four again. These are the rules of the oracle runs on 6.18, 6.19, 7.0 to
// 7.3; releases between 6.12 and 6.18 were not run. The wider 6.19 to 7.2
// window is what those kernels' verifiers accepted; nothing found so far
// explains it, and 7.3 narrowing it again suggests it was not intended. The
// arm64 layout is read-only: no arm64 kernel has been checked.
func RegsLayout(a Arch) *Layout {
	l := &Layout{Type: progs.TypeKprobe, Struct: "pt_regs", Direct: true}
	add := func(name string, off, size uint32) {
		l.Fields = append(l.Fields, Field{Name: name, Off: off, Size: size, Kind: KindScalar, Read: true})
	}
	switch a {
	case ArchX86_64:
		l.Size = x86RegsSize
		for i, n := range x86RegNames {
			add(n, uint32(i)*8, 8)
			f := &l.Fields[len(l.Fields)-1]
			f.Write = true
			switch n {
			case "orig_ax", "cs", "flags", "ss":
				f.WriteSince, f.WriteUntil = kprobeWriteV619, kprobeWriteV73
			default:
				f.WriteSince = kprobeWriteV618
			}
		}
	case ArchARM64:
		l.Size = arm64RegsSize
		for i := range 31 {
			add(fmt.Sprintf("regs[%d]", i), uint32(i)*8, 8)
		}
		add("sp", 248, 8)
		add("pc", 256, 8)
		add("pstate", 264, 8)
		add("orig_x0", 272, 8)
		add("syscallno", 280, 4)
		add("unused2", 284, 4)
		add("sdei_ttbr1", 288, 8)
		add("pmr_save", 296, 8)
		add("stackframe[0]", 304, 8)
		add("stackframe[1]", 312, 8)
		add("lockdep_hardirqs", 320, 8)
		add("exit_rcu", 328, 8)
	default:
		return nil
	}
	return l
}

// Regs is the context of a kprobe program: struct pt_regs of one
// architecture, plain memory that the program reads directly. The
// PT_REGS_PARM1..5, PT_REGS_RC, PT_REGS_IP and PT_REGS_SP accessors of
// libbpf's bpf_tracing.h map to [Regs.SetArg], [Regs.SetReturn] and so on.
type Regs struct {
	// Kernel is the release whose stores to pt_regs the context models.
	// Zero, the default, is a kernel that refuses all of them, which is
	// what the releases before 6.18 do; see [RegsLayout].
	Kernel bpf.KernelVersion

	arch   Arch
	layout *Layout
	b      []byte
}

var (
	_ Context   = (*Regs)(nil)
	_ Versioned = (*Regs)(nil)
)

// NewRegs returns a zeroed pt_regs of the architecture. It panics for an
// architecture without a layout.
func NewRegs(a Arch) *Regs {
	l := RegsLayout(a)
	if l == nil {
		panic(fmt.Sprintf("ctx: no pt_regs layout for %v", a))
	}
	return &Regs{arch: a, layout: l, b: make([]byte, l.Size)}
}

// Arch returns the architecture of r.
func (r *Regs) Arch() Arch { return r.arch }

// Bytes returns the struct in memory, little-endian, aliasing r.
func (r *Regs) Bytes() []byte { return r.b }

func (r *Regs) put(off uint32, v uint64) { binary.LittleEndian.PutUint64(r.b[off:], v) }

func (r *Regs) get(off uint32) uint64 { return binary.LittleEndian.Uint64(r.b[off:]) }

// argOff returns the offset of function argument n, or false if the
// architecture has no register for it.
func (r *Regs) argOff(n int) (uint32, bool) {
	switch r.arch {
	case ArchX86_64:
		if n >= 1 && n <= len(argRegsX86) {
			return argRegsX86[n-1], true
		}
	case ArchARM64:
		if n >= 1 && n <= 8 {
			return uint32(n-1) * 8, true
		}
	}
	return 0, false
}

// SetArg sets function argument n (1 to 6 on x86_64, 1 to 8 on arm64) in the
// register the calling convention uses for it. An argument without a
// register is ignored.
func (r *Regs) SetArg(n int, v uint64) {
	if off, ok := r.argOff(n); ok {
		r.put(off, v)
	}
}

// Arg returns function argument n, 0 if the architecture has no register for
// it.
func (r *Regs) Arg(n int) uint64 {
	if off, ok := r.argOff(n); ok {
		return r.get(off)
	}
	return 0
}

func (r *Regs) retOff() uint32 {
	if r.arch == ArchARM64 {
		return arm64RetOff
	}
	return x86RetOff
}

func (r *Regs) ipOff() uint32 {
	if r.arch == ArchARM64 {
		return arm64IPOff
	}
	return x86IPOff
}

func (r *Regs) spOff() uint32 {
	if r.arch == ArchARM64 {
		return arm64SPOff
	}
	return x86SPOff
}

// SetReturn sets the return value register (rax, x0), as a kretprobe sees it.
func (r *Regs) SetReturn(v uint64) { r.put(r.retOff(), v) }

// Return returns the return value register.
func (r *Regs) Return() uint64 { return r.get(r.retOff()) }

// SetIP sets the instruction pointer (rip, pc).
func (r *Regs) SetIP(v uint64) { r.put(r.ipOff(), v) }

// IP returns the instruction pointer.
func (r *Regs) IP() uint64 { return r.get(r.ipOff()) }

// SetSP sets the stack pointer.
func (r *Regs) SetSP(v uint64) { r.put(r.spOff(), v) }

// SP returns the stack pointer.
func (r *Regs) SP() uint64 { return r.get(r.spOff()) }

// Set stores v in the register or field called name ("di", "regs[3]",
// "pstate"), truncated to its size. It fails for an unknown name.
func (r *Regs) Set(name string, v uint64) error {
	f, ok := r.field(name)
	if !ok {
		return fmt.Errorf("ctx: pt_regs has no field %q", name)
	}
	return storeLE(r.b, f.Off, f.Size, v)
}

// Get returns the register or field called name, and false for an unknown
// name.
func (r *Regs) Get(name string) (uint64, bool) {
	f, ok := r.field(name)
	if !ok {
		return 0, false
	}
	v, _ := r.Load(f.Off, f.Size)
	return v.V, true
}

func (r *Regs) field(name string) (Field, bool) {
	for _, f := range r.layout.Fields {
		if f.Name == name {
			return f, true
		}
	}
	return Field{}, false
}

// Layout returns the layout of the architecture's pt_regs.
func (r *Regs) Layout() *Layout { return r.layout }

// Load returns the little-endian value of size bytes (1, 2, 4 or 8) at off.
func (r *Regs) Load(off, size uint32) (Value, error) {
	v, err := loadLE(r.b, off, size)
	return Value{Kind: KindScalar, V: v}, err
}

// KernelVersion returns [Regs.Kernel].
func (r *Regs) KernelVersion() bpf.KernelVersion { return r.Kernel }

// Store writes a register the way the kernel of release [Regs.Kernel] lets a
// program do. With no kernel set, or where that release refuses the store,
// it fails with an error that wraps [ErrAccess]. [Regs.Set] and friends are
// for the code that sets up the run.
func (r *Regs) Store(off, size uint32, v uint64) error {
	if r.Kernel.IsZero() {
		return fmt.Errorf("%w: pt_regs is read-only (%d bytes at %d)", ErrAccess, size, off)
	}
	if _, err := r.layout.Access(off, size, true, r.Kernel); err != nil {
		return err
	}
	return storeLE(r.b, off, size, v)
}

// Packet returns nil, false: a kprobe has no packet.
func (r *Regs) Packet() ([]byte, bool) { return nil, false }

// loadLE reads size (1, 2, 4 or 8) bytes at off from b, little-endian.
func loadLE(b []byte, off, size uint32) (uint64, error) {
	if uint64(off)+uint64(size) > uint64(len(b)) {
		return 0, fmt.Errorf("%w: %d bytes at %d of %d", ErrAccess, size, off, len(b))
	}
	p := b[off:]
	switch size {
	case 1:
		return uint64(p[0]), nil
	case 2:
		return uint64(binary.LittleEndian.Uint16(p)), nil
	case 4:
		return uint64(binary.LittleEndian.Uint32(p)), nil
	case 8:
		return binary.LittleEndian.Uint64(p), nil
	}
	return 0, fmt.Errorf("%w: load of %d bytes", ErrAccess, size)
}

// storeLE writes the low size (1, 2, 4 or 8) bytes of v at off in b.
func storeLE(b []byte, off, size uint32, v uint64) error {
	if uint64(off)+uint64(size) > uint64(len(b)) {
		return fmt.Errorf("%w: %d bytes at %d of %d", ErrAccess, size, off, len(b))
	}
	p := b[off:]
	switch size {
	case 1:
		p[0] = byte(v)
	case 2:
		binary.LittleEndian.PutUint16(p, uint16(v))
	case 4:
		binary.LittleEndian.PutUint32(p, uint32(v))
	case 8:
		binary.LittleEndian.PutUint64(p, v)
	default:
		return fmt.Errorf("%w: store of %d bytes", ErrAccess, size)
	}
	return nil
}
