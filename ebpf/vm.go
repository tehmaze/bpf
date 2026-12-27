package ebpf

import (
	"fmt"
	"math"
	"sync"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/kernel"
)

// DefaultInstructionLimit is the default number of instructions a single run
// may execute before failing with [bpf.ErrInstructionLimit].
const DefaultInstructionLimit = 1_000_000

// config holds the options of a [VM].
type config struct {
	limit   uint64
	maps    []maps.Map
	helpers *HelperSet

	// externs, ksyms and kfuncs resolve kfunc calls and ksym loads, see
	// WithExterns.
	externs []Extern
	ksyms   map[string]uint64
	kfuncs  *KfuncSet

	// features gates what the program may use; nil restricts nothing. strict
	// also rejects what it marks Unknown, and progType, when hasProgType is
	// set, selects the helpers of that program type.
	features    *kernel.Set
	strict      bool
	progType    progs.Type
	hasProgType bool

	// netOff is the index of the network header in the packet; hasNet says
	// it is set.
	netOff int
	hasNet bool

	// verifier is the tracking verifier of WithVerifier, or nil.
	verifier Verifier

	// load is the load information of WithLoadInfo, or nil.
	load *LoadInfo

	// timers is the table of WithTimers, or nil.
	timers *Timers
}

// Option configures a [VM] created by [New].
type Option func(*config)

// WithInstructionLimit sets the maximum number of instructions a single run
// may execute. Exceeding it fails the run with [bpf.ErrInstructionLimit]. The
// default is [DefaultInstructionLimit]; 0 means unlimited.
func WithInstructionLimit(n uint64) Option {
	return func(c *config) { c.limit = n }
}

// WithMaps makes maps available to the program. LD_IMM64 with source
// [PseudoMapFD] loads a handle to the map whose index in this list is the
// immediate; with source [PseudoMapValue] it loads a pointer to the value of
// key 0 of that array map plus the offset in the second slot; the value is
// looked up once, by [New], so the map's storage for key 0 must not move
// (it does not for [maps.Array]). For a jump table ([maps.InsnArray]) the
// pointer is to its entries, 8 bytes each and read-only, as laid out by [New].
// Map handles are passed to the map helpers.
func WithMaps(m ...maps.Map) Option {
	return func(c *config) { c.maps = append([]maps.Map(nil), m...) }
}

// WithNetworkOffset tells the legacy packet loads where the network header
// starts in the packet, the index in the bytes that [VM.Run] and
// [VM.RunRaw] take. LD_ABS and LD_IND with an offset from SKF_NET_OFF
// (-0x100000) up to -1 then read relative to it, as the kernel reads relative
// to skb_network_offset. Without the option such loads fail like those of a
// packet with no network header: they end the program with 0. Offsets from
// SKF_LL_OFF (-0x200000) up to SKF_NET_OFF are relative to the link layer
// header, the start of the packet, and need no option. A negative off is
// ignored. See also [github.com/tehmaze/bpf/cbpf.Metadata.NetworkOffset].
func WithNetworkOffset(off int) Option {
	return func(c *config) {
		if off >= 0 {
			c.netOff, c.hasNet = off, true
		}
	}
}

// WithHelpers sets the helper functions the program may call. The default is
// a set equivalent to [DefaultHelpers] with no options. The set is read when
// the VM is created; later changes to it do not affect the VM.
func WithHelpers(h *HelperSet) Option {
	return func(c *config) { c.helpers = h }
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
// buffer given to [VM.Run], or the ctx of [VM.RunRaw]), region 2 is the
// read-only packet, and each call frame owns one stack region. Region ID 0 is
// never valid, so a NULL pointer faults. Every load, store and atomic checks
// region, bounds and writability and fails with [bpf.ErrOutOfBounds] on a
// violation. Pointer arithmetic is plain 64-bit arithmetic; an offset that
// leaves its region is caught when it is dereferenced.
//
// R10 points to the top of the frame's stack, and the frame can use the 512
// bytes below it. It can use 2048 bytes when the target of [WithKernel] or
// [WithFeatures] (by default the newest kernel) is Linux 7.4 or later on
// x86_64, arm64 or no particular architecture, and the program does not call
// bpf_clone_redirect. The target of a tail call has its own limit.
type VM struct {
	ops   []op
	limit uint64
	maps  []maps.Map

	// fns are the resolved helpers; a helper CALL op's target indexes it.
	fns []HelperFunc

	// helpers resolves indirect (callx) calls at run time.
	helpers map[int32]HelperFunc

	// vals are the storage of the map values that PseudoMapValue loads
	// name, resolved once by New; such an op's target indexes it. A nil
	// entry means the map has no value for key 0.
	vals [][]byte

	// stack is the stack a frame of this program may use, see
	// since.StackBudget.
	stack int

	// netOff is the network header index, or -1.
	netOff int

	// timers is the table of the timer helpers, or nil.
	timers *Timers

	// kver is the mainline release of WithKernel, zero for the newest.
	kver bpf.KernelVersion

	// unverified is why the verifier of WithVerifier did not judge the
	// program, or nil.
	unverified error

	// ctxSize is the smallest context buffer that the verifier of
	// WithVerifier lets the program run with.
	ctxSize int

	// ksyms is the table of WithKsyms, nil when there is none.
	ksyms map[string]uint64

	// probeMem is set for the program types whose loads through BTF
	// pointers the kernel rewrites into probe loads: see probesBTFLoads.
	probeMem bool
}

// probesBTFLoads reports whether the kernel rewrites a load through a
// PTR_TO_BTF_ID register of a program of type t into a probe load
// (BPF_PROBE_MEM). Such a load never faults: when the address is not
// readable, which includes NULL, a near-NULL address and one past the
// object, the load reads 0 and the program goes on. The types are tracing
// (fentry, fexit, fmod_ret, iter and tp_btf, which is a raw tracepoint
// attach type of the tracing program type), LSM and struct_ops. A raw
// tracepoint program without BTF has scalar arguments and no such loads.
func probesBTFLoads(t progs.Type) bool {
	switch t {
	case progs.TypeTracing, progs.TypeLSM, progs.TypeStructOps:
		return true
	}
	return false
}

// New compiles a program into a VM.
//
// New runs [Validate] on the program (with the same options) and compiles it.
// With [WithFeatures] or [WithKernel] it also rejects maps whose type the
// target kernel does not have, with an error wrapping [ErrUnsupportedByKernel].
// With [WithVerifier] it then runs that verifier too.
func New(insns []Instruction, opts ...Option) (*VM, error) {
	cfg := newConfig(opts)
	if err := cfg.checkMaps(); err != nil {
		return nil, err
	}
	if err := cfg.checkLoadInfo(insns); err != nil {
		return nil, err
	}
	ops, fns, err := compile(insns, &cfg)
	if err != nil {
		return nil, err
	}
	out, reject, unverified := cfg.track(insns)
	if reject != nil {
		return nil, reject
	}
	vm := &VM{ops: ops, limit: cfg.limit, maps: cfg.maps, fns: fns, helpers: cfg.helpers.snapshot(), netOff: -1, timers: cfg.timers, ksyms: cfg.ksyms, unverified: unverified, ctxSize: out.CtxSize}
	vm.kver, _ = cfg.features.Mainline()
	vm.stack = cfg.stackBudget(insns)
	vm.probeMem = cfg.hasProgType && probesBTFLoads(cfg.progType)
	if cfg.hasNet {
		vm.netOff = cfg.netOff
	}
	vm.resolveMapValues()
	return vm, nil
}

// resolveMapValues looks up value 0 of the array map of every PseudoMapValue
// load once. Validate has established that the map is an array, whose storage
// is allocated at creation and never moves, so the slice stays valid for the
// life of the VM and the interpreter can use it without further lookups. A
// jump table has no storage of its own: its entries are laid out once, when
// the VM is created, like the table of a kernel program that is bound to its
// map.
func (vm *VM) resolveMapValues() {
	var key0 [4]byte
	tables := map[int32][]byte{}
	for i := range vm.ops {
		o := &vm.ops[i]
		if o.code != uint8(OpLdImm64) || o.src != uint8(PseudoMapValue) {
			continue
		}
		o.target = int32(len(vm.vals))
		if o.flags&opReadOnly != 0 {
			b, ok := tables[o.imm]
			if !ok {
				b = jumpTableBytes(vm.maps[o.imm].(jumpTable))
				tables[o.imm] = b
			}
			vm.vals = append(vm.vals, b)
			continue
		}
		vm.vals = append(vm.vals, vm.maps[o.imm].Lookup(key0[:]))
	}
}

// jumpTableBytes lays out a jump table as the program reads it: one 8-byte
// little-endian entry per slot, regionInsn<<32 | slot.
func jumpTableBytes(t jumpTable) []byte {
	slots := t.Slots()
	b := make([]byte, 8*len(slots))
	for i, s := range slots {
		le.PutUint64(b[8*i:], uint64(regionInsn)<<32|uint64(s))
	}
	return b
}

func newConfig(opts []Option) config {
	cfg := config{limit: DefaultInstructionLimit}
	for _, o := range opts {
		if o != nil {
			o(&cfg)
		}
	}
	if cfg.helpers == nil {
		cfg.helpers = defaultHelpers()
	}
	if cfg.kfuncs == nil {
		cfg.kfuncs = defaultKfuncSet()
	}
	return cfg
}

// Run executes the program with the uBPF convention: r1 holds a pointer to
// mem (0 if mem is empty) and r2 holds len(mem). mem is the context region
// and is read-write. The packet region used by LD_ABS and LD_IND is mem too,
// read-only. Run returns the value of r0 at the outermost EXIT.
//
// Errors are [*bpf.InstructionError] values whose PC is the raw slot index of
// the failing instruction. Run is safe for concurrent use.
//
// When the verifier of [WithVerifier] found that the program needs a longer
// context, Run fails before the first instruction with an error wrapping
// [bpf.ErrShortBuffer].
func (vm *VM) Run(mem []byte) (uint64, error) {
	return vm.run(mem, mem, uint64(len(clampRegion(mem))))
}

// RunRaw executes the program with r1 holding a pointer to ctx (0 if ctx
// is empty); the other argument registers are zero. ctx is read-write. pkt is
// the read-only packet region read by the legacy LD_ABS and LD_IND
// instructions. A ctx that is too short for a verified program is refused as
// in [VM.Run].
func (vm *VM) RunRaw(ctx, pkt []byte) (uint64, error) {
	return vm.run(ctx, pkt, 0)
}

// RunContext executes the program on a typed context, such as a [ctx.XDP] or a
// [ctx.SKB], with r1 pointing to it. Loads and stores through r1 are checked
// against the context's [ctx.Layout] and rewritten as the kernel rewrites
// them: a load of xdp_md.data yields a pointer into the packet, which the
// program can then read and, where the program type allows, write. env is
// the world the helpers see; nil means the zero [ctx.Env].
//
// A load or store through the context pointer must pass [ctx.Layout.Access];
// one that does not fails the run with an error wrapping both
// [bpf.ErrOutOfBounds] and [ctx.ErrAccess]. The packet
// region is [ctx.Context.Packet], read-only unless the context says
// otherwise; LD_ABS and LD_IND read it relative to where the context says
// the data starts.
func (vm *VM) RunContext(c ctx.Context, env *ctx.Env) (uint64, error) {
	layout := c.Layout()
	if layout == nil {
		return 0, fmt.Errorf("%w: the context has no layout", bpf.ErrInvalidProgram)
	}
	m := machines.Get().(*machine)
	m.regions[regionCtx] = region{writable: true}
	pkt, writable := c.Packet()
	m.regions[regionPacket] = region{buf: clampRegion(pkt), writable: writable}
	m.regs = [16]uint64{}
	m.tailCalls = 0
	m.regs[1] = uint64(regionCtx) << 32
	m.ctx, m.layout = c, layout
	m.hdrs, _ = c.(ctx.Headers)
	if env != nil {
		m.env = env
	}
	ret, err := vm.exec(m)
	m.release()
	machines.Put(m)
	return ret, err
}

func clampRegion(b []byte) []byte {
	if n := maxRegionLen; uint64(len(b)) > n {
		return b[:n] // a variable index keeps this compiling where int is 32 bits
	}
	return b
}

var machines = sync.Pool{New: func() any { return newMachine() }}

func (vm *VM) run(ctxBuf, pkt []byte, r2 uint64) (uint64, error) {
	if len(ctxBuf) < vm.ctxSize {
		return 0, fmt.Errorf("%w: context is %d bytes, the program needs %d", bpf.ErrShortBuffer, len(ctxBuf), vm.ctxSize)
	}
	m := machines.Get().(*machine)
	m.regions[regionCtx] = region{buf: clampRegion(ctxBuf), writable: true}
	m.regions[regionPacket] = region{buf: clampRegion(pkt)}
	m.regs = [16]uint64{}
	m.tailCalls = 0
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

const maxRegionLen uint64 = math.MaxUint32
