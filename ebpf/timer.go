package ebpf

import (
	"container/heap"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// Errors of the timer support.
var (
	// ErrNoTimers reports a program that calls bpf_timer_init,
	// bpf_timer_set_callback, bpf_timer_start or bpf_timer_cancel on a VM
	// created without [WithTimers]. [New] and [Validate] refuse such a
	// program with it; an indirect call (callx) of the helpers, which they
	// cannot see, fails the run with it.
	ErrNoTimers = errors.New("ebpf: the program uses bpf_timer but the VM has no Timers (see WithTimers)")

	// ErrAdvanceBusy is what [Timers.Advance] returns when it is called
	// while another call is running, from a timer callback or from another
	// goroutine.
	ErrAdvanceBusy = errors.New("ebpf: Timers.Advance is already running")
)

// WithTimers gives the VM the table that holds the state of its
// bpf_timer helpers (169 to 172, Linux 5.15). The program's maps must have
// been created with a struct bpf_timer in their values (see
// [maps.Spec].HasTimer). Several VMs and several runs can share one table.
//
// Without it the helpers have nothing to keep a timer in, and a kernel that
// has them would not answer with an errno either: a program that calls them
// is refused by [New] and [Validate] with [ErrNoTimers], the way a kernel
// older than 5.15 refuses the unknown helper at load time (that one is
// [ErrUnsupportedByKernel] with [WithKernel] or [WithFeatures]). The check
// looks for direct calls of the helpers of [DefaultHelpers]; a [HelperSet]
// with helpers of its own under the numbers 169 to 172 is not refused.
func WithTimers(t *Timers) Option {
	return func(c *config) { c.timers = t }
}

// isTimerHelper reports whether id is one of the four timer helpers.
func isTimerHelper(id int32) bool {
	return id >= HelperTimerInit && id <= HelperTimerCancel
}

// Timers is the table of the armed timers of the VMs that were created with
// [WithTimers], and the queue that orders them by deadline. It keeps no
// goroutine and reads no clock: a host moves time forward by calling
// [Timers.Advance]. It is safe for concurrent use, so several runs, which
// can share maps, may arm and cancel timers at once.
//
// A timer is identified by the map element whose value holds its struct
// bpf_timer. The table cancels it when the element goes away: it is deleted
// or evicted, or (for a hash map, unless the update uses [maps.FlagLock])
// updated, as the kernel does. The kernel also cancels the timers of an
// array when the map is freed, which cannot be modelled here: the table
// holds a reference to the map of every armed timer, and the host drops its
// timers by deleting the elements or discarding the table.
type Timers struct {
	mu sync.Mutex

	// elems are the timers by the storage of the value that holds them.
	elems map[*byte]*timerState

	// queue orders the armed timers; an entry whose timer was cancelled or
	// armed again since is stale, and skipped.
	queue timerQueue

	// seq numbers the arming of timers, to order those with the same
	// deadline.
	seq uint64

	// armed is the number of armed timers.
	armed int

	// running maps the machine of each callback that Advance is running to
	// its timer.
	running map[*machine]*timerState

	// busy is set while Advance runs.
	busy bool

	// watching are the maps whose releases the table hears of.
	watching map[maps.Map]*sync.Once
}

// NewTimers returns an empty table.
func NewTimers() *Timers {
	return &Timers{elems: map[*byte]*timerState{}, running: map[*machine]*timerState{}, watching: map[maps.Map]*sync.Once{}}
}

// timerState is what the kernel keeps in struct bpf_hrtimer.
type timerState struct {
	// value is the storage of the map value that holds the timer; elem is
	// its first byte.
	value []byte
	elem  *byte
	mp    maps.TimerMap

	// clock is the clock ID given to bpf_timer_init.
	clock uint64

	// vm and fn are the program and the subprogram address that
	// bpf_timer_set_callback gave; vm is nil until then.
	vm *VM
	fn uint64

	armed    bool
	deadline uint64
	seq      uint64
}

type timerEntry struct {
	t        *timerState
	deadline uint64
	seq      uint64
}

// live reports whether the entry is the current arming of its timer.
func (e timerEntry) live() bool { return e.t.armed && e.t.seq == e.seq }

type timerQueue []timerEntry

func (q timerQueue) Len() int { return len(q) }
func (q timerQueue) Less(i, j int) bool {
	if q[i].deadline != q[j].deadline {
		return q[i].deadline < q[j].deadline
	}
	return q[i].seq < q[j].seq
}
func (q timerQueue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *timerQueue) Push(x any)   { *q = append(*q, x.(timerEntry)) }
func (q *timerQueue) Pop() any {
	old := *q
	e := old[len(old)-1]
	old[len(old)-1] = timerEntry{}
	*q = old[:len(old)-1]
	return e
}

// Len returns the number of armed timers.
func (t *Timers) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.armed
}

// Next returns the earliest deadline of an armed timer, and false if none is
// armed. A host can sleep until then, or until the next event, and call
// [Timers.Advance].
func (t *Timers) Next() (deadline uint64, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for len(t.queue) > 0 {
		if t.queue[0].live() {
			return t.queue[0].deadline, true
		}
		heap.Pop(&t.queue)
	}
	return 0, false
}

// Advance fires the armed timers whose deadline is at most now, earliest
// first, and those with the same deadline in the order they were armed. A
// timer fires once: it is disarmed before its callback runs, and the callback
// may arm it again. now is on the scale of the clock that the programs read
// with bpf_ktime_get_ns: [ctx.Env].Now of the run that armed the timer, or
// the clock of the helper set. The helpers use the one scale for all three
// clock IDs.
//
// Each callback runs as callback(map, key, value) on the VM whose program set
// it, as a run of its own with the instruction limit of that VM and env as
// its environment (nil means the zero [ctx.Env]). The value points to the
// element's own storage, so the callback can write the map. The callback's
// return value is ignored: the kernel's verifier makes a timer callback
// return 0 and the kernel discards it. A callback cannot tail call.
//
// Only the timers that are due when Advance starts fire in this call. A
// callback that arms its own timer, or another one, again has it fire in the
// next call, however near its deadline, so a callback that re-arms itself
// with 0 nanoseconds cannot keep Advance from returning. A callback may cancel
// the timers that are due but have not run yet; they do not fire.
//
// A callback that fails does not keep the other due timers from firing.
// Advance returns the number of callbacks that ran, failed ones included, and
// the errors of the failed ones joined with [errors.Join].
//
// Advance is not reentrant and not concurrent: a call made while another
// runs, from a callback or from another goroutine, returns [ErrAdvanceBusy]
// and fires nothing. Runs of the programs may continue to arm and cancel
// timers meanwhile.
func (t *Timers) Advance(now uint64, env *ctx.Env) (fired int, err error) {
	t.mu.Lock()
	if t.busy {
		t.mu.Unlock()
		return 0, ErrAdvanceBusy
	}
	t.busy = true
	var due []timerEntry
	for len(t.queue) > 0 && t.queue[0].deadline <= now {
		e := heap.Pop(&t.queue).(timerEntry)
		if e.live() {
			due = append(due, e)
		}
	}
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		t.busy = false
		t.mu.Unlock()
	}()

	var errs []error
	for _, e := range due {
		t.mu.Lock()
		if !e.live() {
			t.mu.Unlock()
			continue
		}
		st := e.t
		st.armed = false
		t.armed--
		vm, fn, value, mp := st.vm, st.fn, st.value, st.mp
		t.mu.Unlock()

		key, ok := mp.KeyOf(value)
		if !ok {
			continue // the element went away
		}
		fired++
		if err := vm.runTimer(t, st, fn, mp, key, value, env); err != nil {
			errs = append(errs, fmt.Errorf("timer callback at %#x: %w", uint32(fn), err))
		}
	}
	return fired, errors.Join(errs...)
}

// watch makes the table hear of the elements that mp releases.
func (t *Timers) watch(mp maps.TimerMap) {
	t.mu.Lock()
	once := t.watching[mp]
	if once == nil {
		once = new(sync.Once)
		t.watching[mp] = once
	}
	t.mu.Unlock()
	once.Do(func() { mp.WatchRelease(t.release) })
}

// release cancels the timer of an element that its map no longer holds.
func (t *Timers) release(value []byte) {
	if len(value) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.elems[&value[0]]
	if st == nil {
		return
	}
	if st.armed {
		st.armed = false
		t.armed--
	}
	delete(t.elems, st.elem)
}

// init is bpf_timer_init for the timer in value; it returns an errno.
func (t *Timers) init(value []byte, mp maps.TimerMap, clock uint64) int {
	t.watch(mp)
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.elems[&value[0]]; ok {
		return eBUSY
	}
	if _, ok := mp.KeyOf(value); !ok {
		return 0 // the element is gone; the timer could never fire
	}
	t.elems[&value[0]] = &timerState{value: value, elem: &value[0], mp: mp, clock: clock}
	return 0
}

// setCallback is bpf_timer_set_callback; it returns an errno.
func (t *Timers) setCallback(value []byte, vm *VM, fn uint64) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.elems[&value[0]]
	if st == nil {
		return eINVAL
	}
	st.vm, st.fn = vm, fn
	return 0
}

// clockOf returns the clock ID of the timer, and false if it is not
// initialised.
func (t *Timers) clockOf(value []byte) (uint64, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.elems[&value[0]]
	if st == nil {
		return 0, false
	}
	return st.clock, true
}

// start is bpf_timer_start with the deadline computed; it returns an errno.
func (t *Timers) start(value []byte, deadline uint64) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.elems[&value[0]]
	if st == nil || st.vm == nil {
		return eINVAL
	}
	if !st.armed {
		st.armed = true
		t.armed++
	}
	t.seq++
	st.seq, st.deadline = t.seq, deadline
	heap.Push(&t.queue, timerEntry{t: st, deadline: deadline, seq: t.seq})
	if n := len(t.queue); n > 64 && n > 4*t.armed {
		t.queue = slices.DeleteFunc(t.queue, func(e timerEntry) bool { return !e.live() })
		heap.Init(&t.queue)
	}
	return 0
}

// cancel is bpf_timer_cancel: it returns the value of the helper. m is the
// machine of the call; a call from the callback of the timer itself fails.
func (t *Timers) cancel(value []byte, m *machine) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.elems[&value[0]]
	if st == nil {
		return negErrno(eINVAL)
	}
	if st == t.running[m] {
		return negErrno(eDEADLK)
	}
	// The kernel drops the callback on cancel: a later bpf_timer_start
	// needs bpf_timer_set_callback first (observed on 5.15 to 7.3).
	st.vm, st.fn = nil, 0
	if !st.armed {
		return 0
	}
	st.armed = false
	t.armed--
	return 1
}

// runTimer runs the callback fn of VM vm for the timer st as a run of its
// own: callback(map, &key, &value). Its failure is the returned error.
func (vm *VM) runTimer(t *Timers, st *timerState, fn uint64, mp maps.Map, key, value []byte, env *ctx.Env) error {
	if fn>>32 != regionFunc || fn&0xffffffff >= uint64(len(vm.ops)) || vm.ops[uint32(fn)].code == opPlaceholder {
		return fmt.Errorf("%#x is not a function", fn)
	}
	m := machines.Get().(*machine)
	defer func() {
		m.release()
		machines.Put(m)
	}()
	if env != nil {
		m.env = env
	}
	m.regs = [16]uint64{}
	m.tailCalls = 0
	t.mu.Lock()
	t.running[m] = st
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		delete(t.running, m)
		t.mu.Unlock()
	}()
	m.regions[regionKey] = region{buf: key}
	m.regions[regionValue] = region{buf: value, writable: true, shared: true}
	handle := uint64(regionMap)<<32 | innerHandle
	if i := slices.Index(vm.maps, mp); i >= 0 {
		handle = uint64(regionMap)<<32 | uint64(i)
	} else {
		m.inner = append(m.inner, mp)
	}
	m.regs[1], m.regs[2], m.regs[3] = handle, uint64(regionKey)<<32, uint64(regionValue)<<32

	// Frame 0 is empty and the callback runs in frame 1, as a callback of a
	// helper does: it cannot tail call.
	m.vm = vm
	m.budget = vm.limit
	if m.budget == 0 {
		m.budget = ^uint64(0)
	}
	m.frame = 0
	m.enterFrame(0)
	m.enterFrame(1)
	m.regs[10] = stackPtr(1)
	_, err := m.settleRefs(m.loop(int(uint32(fn)), 1))
	return err
}
