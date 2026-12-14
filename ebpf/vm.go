package ebpf

import (
	"fmt"
	"math"
	"sync"

	"github.com/tehmaze/bpf"
)

// DefaultInstructionLimit is the default number of instructions a single run
// may execute before failing with [bpf.ErrInstructionLimit].
const DefaultInstructionLimit = 1_000_000

// config holds the options of a [VM].
type config struct {
	limit uint64
}

// Option configures a [VM] created by [New].
type Option func(*config)

// WithInstructionLimit sets the maximum number of instructions a single run
// may execute. Exceeding it fails the run with [bpf.ErrInstructionLimit]. The
// default is [DefaultInstructionLimit]; 0 means unlimited.
func WithInstructionLimit(n uint64) Option {
	return func(c *config) { c.limit = n }
}

// VM is a compiled eBPF program together with its execution settings.
//
// A VM is immutable after [New] and safe for concurrent use: all per-run
// state lives in pooled machine structures.
//
// # Guest model
//
// The interpreter models a little-endian guest, independent of the host:
// multi-byte loads and stores are little endian, and the END instruction's
// "to little endian" is a no-op (apart from truncation) while "to big endian"
// swaps bytes. Legacy LD_ABS/LD_IND read the packet in network (big endian)
// byte order.
//
// # Memory model
//
// A pointer is uint64(regionID)<<32 | offset. Region 1 is the context (the
// buffer given to [VM.Run], or the ctx of [VM.RunContext]), region 2 is the
// read-only packet, and each call frame owns one stack region. Region ID 0 is
// never valid, so a NULL pointer faults. Every load, store and atomic checks
// region, bounds and writability and fails with [bpf.ErrOutOfBounds] on a
// violation. Pointer arithmetic is plain 64-bit arithmetic; an offset that
// leaves its region is caught when it is dereferenced.
type VM struct {
	ops   []op
	limit uint64
}

// New compiles a program into a VM.
//
// New performs only the structural checks needed for safe interpretation:
// known opcodes, register numbers up to r10, no writes to r10, reserved
// fields that select behavior, jump and call targets inside the program and
// not inside an LD_IMM64, a program that cannot run off its end, and calls
// that can be resolved. Failures are reported as a [*bpf.InstructionError]
// carrying the raw slot index, wrapping [bpf.ErrInvalidInstruction],
// [bpf.ErrInvalidProgram] or [bpf.ErrUnknownHelper]. The full verifier is a
// separate concern.
func New(insns []Instruction, opts ...Option) (*VM, error) {
	cfg := config{limit: DefaultInstructionLimit}
	for _, o := range opts {
		if o != nil {
			o(&cfg)
		}
	}
	ops, err := compile(insns)
	if err != nil {
		return nil, err
	}
	return &VM{ops: ops, limit: cfg.limit}, nil
}

// Run executes the program with the uBPF convention: r1 holds a pointer to
// mem (0 if mem is empty) and r2 holds len(mem). mem is the context region
// and is read-write. The packet region used by LD_ABS and LD_IND is mem too,
// read-only. Run returns the value of r0 at the outermost EXIT.
//
// Errors are [*bpf.InstructionError] values whose PC is the raw slot index of
// the failing instruction. Run is safe for concurrent use.
func (vm *VM) Run(mem []byte) (uint64, error) {
	return vm.run(mem, mem, uint64(len(clampRegion(mem))))
}

// RunContext executes the program with r1 holding a pointer to ctx (0 if ctx
// is empty); the other argument registers are zero. ctx is read-write. pkt is
// the read-only packet region read by the legacy LD_ABS and LD_IND
// instructions.
func (vm *VM) RunContext(ctx, pkt []byte) (uint64, error) {
	return vm.run(ctx, pkt, 0)
}

func clampRegion(b []byte) []byte {
	if uint64(len(b)) > maxRegionLen {
		return b[:maxRegionLen]
	}
	return b
}

var machines = sync.Pool{New: func() any { return newMachine() }}

func (vm *VM) run(ctxBuf, pkt []byte, r2 uint64) (uint64, error) {
	m := machines.Get().(*machine)
	m.regions[regionCtx] = region{buf: clampRegion(ctxBuf), writable: true}
	m.regions[regionPacket] = region{buf: clampRegion(pkt)}
	m.regs = [16]uint64{}
	if len(m.regions[regionCtx].buf) > 0 {
		m.regs[1] = uint64(regionCtx) << 32
	}
	m.regs[2] = r2
	ret, err := vm.exec(m)
	m.release()
	machines.Put(m)
	return ret, err
}

// pcError builds the error returned by a run.
func pcError(pc int, sentinel error, format string, args ...any) error {
	if format != "" {
		return &bpf.InstructionError{PC: pc, Err: fmt.Errorf("%w: "+format, append([]any{sentinel}, args...)...)}
	}
	return &bpf.InstructionError{PC: pc, Err: sentinel}
}

const maxRegionLen = math.MaxUint32
