package ctx

// Arch is a CPU architecture whose struct pt_regs a kprobe program sees.
type Arch uint8

// Architectures with a pt_regs layout.
const (
	ArchX86_64 Arch = iota + 1
	ArchARM64
)

// Regs is the context of a kprobe program: struct pt_regs of one
// architecture, plain memory that the program reads directly. The
// PT_REGS_PARM1..5, PT_REGS_RC, PT_REGS_IP and PT_REGS_SP accessors of
// libbpf's bpf_tracing.h map to [Regs.SetArg], [Regs.SetReturn] and so on.
type Regs struct {
}

// NewRegs returns a zeroed pt_regs of the architecture.
func NewRegs(a Arch) *Regs {
	panic("ctx: NewRegs not implemented")
}

// SetArg sets function argument n (1 to 6 on x86_64, 1 to 8 on arm64) in the
// register the calling convention uses for it.
func (r *Regs) SetArg(n int, v uint64) {
	panic("ctx: Regs.SetArg not implemented")
}

// SetReturn sets the return value register (rax, x0), as a kretprobe sees it.
func (r *Regs) SetReturn(v uint64) {
	panic("ctx: Regs.SetReturn not implemented")
}
