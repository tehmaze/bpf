package ebpf

import (
	"errors"
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// HelperKptrXchg is bpf_kptr_xchg(map_value, ptr), Linux 5.19.
const HelperKptrXchg int32 = 194

// ErrKptrUnsupported reports that a program uses a kernel object that the
// interpreter cannot model: a kptr slot that points to a type other than
// struct task_struct, a per-CPU kptr, a task that is not one of [ctx.Env]'s,
// or a map type that does not hold references. The kernel would run the
// program; the interpreter refuses to guess what the object does and stops the
// run.
var ErrKptrUnsupported = errors.New("ebpf: kernel object not modelled")

// ErrReferenceLeak reports a run that ended while it still held a reference
// that bpf_task_acquire, bpf_task_from_pid, bpf_cpumask_create or
// bpf_cpumask_acquire took and that it neither released
// nor stored in a map. The kernel's verifier refuses to load such a program.
// The interpreter fails the run and drops the references, so the counts of
// [ctx.Task.Refs] are those from before the run.
var ErrReferenceLeak = errors.New("ebpf: reference leaked")

func init() {
	registrars = append(registrars, registerKptrHelpers)
	kfuncRegistrars = append(kfuncRegistrars, func(s *KfuncSet) {
		s.Register("bpf_task_acquire", kfuncTaskAcquire)
		s.Register("bpf_task_release", kfuncTaskRelease)
		s.Register("bpf_task_from_pid", kfuncTaskFromPID)
	})
	addProtos(
		HelperProto{ID: HelperKptrXchg, Name: "kptr_xchg", Ret: RetPtrToBTFIDOrNull, Args: [5]ArgKind{ArgAnything, ArgAnything}},
	)
	addKfuncProtos(
		KfuncProto{Name: "bpf_task_acquire", Args: [5]ArgKind{ArgPtrToBTFID}, Ret: RetPtrToBTFIDOrNull, Flags: KfuncAcquire | KfuncRCUProtected | KfuncRetNull},
		KfuncProto{Name: "bpf_task_release", Args: [5]ArgKind{ArgPtrToBTFID}, Flags: KfuncRelease},
		KfuncProto{Name: "bpf_task_from_pid", Args: [5]ArgKind{ArgAnything}, Ret: RetPtrToBTFIDOrNull, Flags: KfuncAcquire | KfuncRetNull},
	)
}

// registerKptrHelpers installs bpf_kptr_xchg into a default set.
//
//	194 bpf_kptr_xchg  r1 points to a kptr slot of a map value, r2 is a
//	                   reference or NULL. The slot takes r2 and the helper
//	                   returns what it held, NULL when it was empty: the
//	                   program gives up r2 and owns the result (5.19)
//
// The slot must be a referenced kptr in the release of [WithKernel], see
// [maps.KptrField.Kind], in a map that holds references ([maps.KptrMap]:
// array, hash and LRU hash), and point to a struct task_struct, the one
// object that is modelled; the references are those of [ctx.Task]. The
// kernel's verifier rejects the program for a pointer that is not at a slot
// and for a slot that is not referenced; the interpreter fails the run with
// [bpf.ErrInvalidProgram]. A slot that the interpreter cannot model fails it
// with [ErrKptrUnsupported]. A reference that the map still holds when it is
// closed, deleted or overwritten is released, see [maps.KptrMap].
func registerKptrHelpers(h *HelperSet, _ *helperConfig) {
	h.Register(HelperKptrXchg, helperKptrXchg)
}

// taskRef is the reference to a task that a map holds.
type taskRef struct{ t *ctx.Task }

// Release drops the reference.
func (r *taskRef) Release() { r.t.Release() }

// invalidKptr is the error for what the verifier would refuse.
func invalidKptr(format string, args ...any) error {
	return fmt.Errorf("%w: kptr_xchg: "+format, append([]any{bpf.ErrInvalidProgram}, args...)...)
}

func helperKptrXchg(c *Call) (uint64, error) {
	m := c.m
	ptr, newp := c.R1, c.R2
	id := ptr >> 32
	if id >= uint64(len(m.regions)) || (id < regionDynamic && id != regionValue) || !m.regions[id].shared || !m.regions[id].writable || m.regions[id].unreadable {
		return 0, invalidKptr("%#x is not a pointer into a map value", ptr)
	}
	buf := m.regions[id].buf
	off := uint64(uint32(ptr))
	if off+maps.KptrSize > uint64(len(buf)) {
		return 0, invalidKptr("offset %d is outside the map value of %d bytes", off, len(buf))
	}
	var km maps.KptrMap
	for _, list := range [][]maps.Map{m.vm.maps, m.inner} {
		for _, mp := range list {
			if k, ok := mp.(maps.KptrMap); ok && k.KptrOwns(buf) {
				km = k
			}
		}
	}
	if km == nil {
		return 0, fmt.Errorf("%w: the map value is in a map that holds no kptr references", ErrKptrUnsupported)
	}
	f, ok := km.KptrSlot(buf, uint32(off))
	if !ok {
		return 0, invalidKptr("offset %d is not a kptr slot of the map", off)
	}
	kind, known := f.Kind(m.vm.kver)
	switch {
	case !known:
		return 0, invalidKptr("the tag %q at offset %d is not a kptr in this kernel release", f.Tag, off)
	case kind == maps.KptrUnreferenced:
		return 0, invalidKptr("the kptr at offset %d is unreferenced, only a referenced one can be exchanged", off)
	case kind == maps.KptrPercpu:
		return 0, fmt.Errorf("%w: the kptr at offset %d points to per-CPU memory", ErrKptrUnsupported, off)
	case f.Name != "task_struct":
		return 0, fmt.Errorf("%w: the kptr at offset %d points to struct %s", ErrKptrUnsupported, off, f.Name)
	}
	var ref maps.KptrRef
	if newp != 0 {
		t := m.env.FindTask(newp)
		if t == nil {
			return 0, fmt.Errorf("%w: %#x is not a task of the environment", ErrKptrUnsupported, newp)
		}
		if m.held[newp] == 0 {
			return 0, invalidKptr("%#x is not a reference that the program owns", newp)
		}
		ref = &taskRef{t}
	}
	old, oldRef, ok := km.KptrXchg(buf, uint32(off), newp, ref)
	if !ok {
		return 0, invalidKptr("the map value at %#x is not a live element", ptr)
	}
	if newp != 0 {
		m.dropHeld(newp)
	}
	switch tr, isTask := oldRef.(*taskRef); {
	case oldRef == nil && old != 0:
		return 0, fmt.Errorf("%w: the slot held a pointer that is not a reference", ErrKptrUnsupported)
	case isTask:
		m.addHeld(tr.t.Addr)
	case oldRef != nil:
		return 0, fmt.Errorf("%w: the slot held a reference to something else than a task", ErrKptrUnsupported)
	}
	return old, nil
}

// takeRef records a reference that the program now owns.
func (m *machine) takeRef(t *ctx.Task) {
	t.Acquire()
	m.addHeld(t.Addr)
}

// addHeld records a reference to the task at addr that the program owns.
func (m *machine) addHeld(addr uint64) {
	if m.held == nil {
		m.held = map[uint64]int{}
	}
	m.held[addr]++
}

// dropHeld forgets one reference that the program owned: it was released, or
// moved into a map.
func (m *machine) dropHeld(addr uint64) {
	if m.held[addr]--; m.held[addr] <= 0 {
		delete(m.held, addr)
	}
}

// settleRefs ends the reference accounting of a run: the references that the
// program still owns are dropped, and a run that succeeded with some fails
// with [ErrReferenceLeak].
func (m *machine) settleRefs(ret uint64, err error) (uint64, error) {
	if len(m.held) == 0 {
		return ret, err
	}
	n := 0
	for addr, c := range m.held {
		n += c
		if t := m.env.FindTask(addr); t != nil {
			for range c {
				t.Release()
			}
		}
	}
	clear(m.held)
	if err == nil {
		return 0, fmt.Errorf("%w: %d acquired and not released or stored", ErrReferenceLeak, n)
	}
	return ret, err
}

// kfuncTaskAcquire implements bpf_task_acquire(p), Linux 6.1: it takes a
// reference on the task p and returns p, or NULL for NULL. p must be a task
// of [ctx.Env]; any other pointer fails the run with [ErrKptrUnsupported].
// The program must release the reference with bpf_task_release or store it
// with bpf_kptr_xchg before it ends, see [ErrReferenceLeak].
func kfuncTaskAcquire(c *Call) (uint64, error) {
	if c.R1 == 0 {
		return 0, nil
	}
	t := c.Env().FindTask(c.R1)
	if t == nil {
		return 0, fmt.Errorf("%w: bpf_task_acquire of %#x, which is not a task of the environment", ErrKptrUnsupported, c.R1)
	}
	c.m.takeRef(t)
	return t.Addr, nil
}

// kfuncTaskRelease implements bpf_task_release(p), Linux 6.1: it drops a
// reference that the program owns on p. A pointer that is not a reference of
// the program fails the run with [bpf.ErrInvalidProgram], as the verifier
// would reject it.
func kfuncTaskRelease(c *Call) (uint64, error) {
	t := c.Env().FindTask(c.R1)
	if t == nil {
		return 0, fmt.Errorf("%w: bpf_task_release of %#x, which is not a task of the environment", ErrKptrUnsupported, c.R1)
	}
	if c.m.held[c.R1] == 0 {
		return 0, fmt.Errorf("%w: bpf_task_release of %#x, which the program holds no reference to", bpf.ErrInvalidProgram, c.R1)
	}
	c.m.dropHeld(c.R1)
	t.Release()
	return 0, nil
}

// kfuncTaskFromPID implements bpf_task_from_pid(pid), Linux 6.2: it finds
// the task whose [ctx.Task.PID] is pid among the current task and
// [ctx.Env.Tasks], takes a reference on it and returns its address. It
// returns NULL for an unknown PID, for PID 0 and below, and for a task
// without an [ctx.Task.Addr].
func kfuncTaskFromPID(c *Call) (uint64, error) {
	pid := int32(c.R1)
	if pid <= 0 {
		return 0, nil
	}
	env := c.Env()
	for _, t := range append([]*ctx.Task{env.Task}, env.Tasks...) {
		if t != nil && t.Addr != 0 && t.PID == uint32(pid) {
			c.m.takeRef(t)
			return t.Addr, nil
		}
	}
	return 0, nil
}
