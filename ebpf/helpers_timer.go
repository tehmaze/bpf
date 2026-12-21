package ebpf

import (
	"fmt"
	"math"
	"reflect"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// Helper IDs of the timer helpers in helpers_timer.go.
const (
	// HelperTimerInit is bpf_timer_init(timer, map, flags).
	HelperTimerInit int32 = 169

	// HelperTimerSetCallback is bpf_timer_set_callback(timer, callback_fn).
	HelperTimerSetCallback int32 = 170

	// HelperTimerStart is bpf_timer_start(timer, nsecs, flags).
	HelperTimerStart int32 = 171

	// HelperTimerCancel is bpf_timer_cancel(timer).
	HelperTimerCancel int32 = 172
)

// Linux errno values of the timer helpers.
const (
	eBUSY   = 16
	eDEADLK = 35
)

// Clock IDs that bpf_timer_init takes in its flags (CLOCK_*), and the flags of
// bpf_timer_start.
const (
	clockRealtime  = 0
	clockMonotonic = 1
	clockBoottime  = 7

	// maxClocks is MAX_CLOCKS: the kernel tests the flags against it
	// before the clock.
	maxClocks = 16

	// timerAbs is BPF_F_TIMER_ABS (Linux 6.7): the time of
	// bpf_timer_start is an absolute value of the timer's clock.
	timerAbs = 1

	// timerCPUPin is BPF_F_TIMER_CPU_PIN: arm the timer on the current CPU.
	// It has no effect here, as there is one scheduler.
	timerCPUPin = 2
)

func init() {
	registrars = append(registrars, registerTimerHelpers)
}

// registerTimerHelpers installs the timer helpers into a default set. They
// have no prototypes in [HelperPrototype]. They need a VM created with
// [WithTimers]; without it [New] refuses a program that calls them (see
// [ErrNoTimers]). The timer is the 16 bytes of a struct bpf_timer in a map
// value, at the offset the map was created with ([maps.Spec].HasTimer); a
// pointer that is not that timer fails the run with [bpf.ErrInvalidProgram],
// where the kernel's verifier refuses the program.
//
//	169 bpf_timer_init          binds the timer to the map and to a clock,
//	                            the flags: CLOCK_REALTIME (0),
//	                            CLOCK_MONOTONIC (1) or CLOCK_BOOTTIME (7).
//	                            -EINVAL for any other flags, checked first,
//	                            -EBUSY when the timer is already initialised;
//	                            else 0 (Linux 5.15)
//	170 bpf_timer_set_callback  stores the subprogram (an LD_IMM64 with
//	                            [PseudoFunc]) that the timer runs, replacing
//	                            an earlier one: 0, or -EINVAL when the timer
//	                            is not initialised (5.15)
//	171 bpf_timer_start         arms the timer to fire nsecs from now, or at
//	                            the absolute time nsecs with BPF_F_TIMER_ABS
//	                            (1, 6.7); BPF_F_TIMER_CPU_PIN (2) is accepted
//	                            too. Arming an armed timer moves its deadline.
//	                            -EINVAL for other flags (checked first) and
//	                            when the timer is not initialised or has no
//	                            callback; else 0 (5.15; flags had to be 0
//	                            before 6.7)
//	172 bpf_timer_cancel        disarms the timer: 1 if it was armed, 0 if
//	                            not, -EINVAL when it is not initialised,
//	                            -EDEADLK when called from the timer's own
//	                            callback (5.15)
//
// The time is that of bpf_ktime_get_ns for every clock ID: [ctx.Env].Now, else
// the clock of the helper set. Nothing fires by itself; see [Timers.Advance].
// The callback is called as callback(map, key, value) and its return value is
// ignored. A timer is cancelled when its element is deleted, evicted or
// replaced, see [Timers]. The kernel also answers -EPERM to timer_init for a
// map that user space has closed and nothing pins, and -EOPNOTSUPP in NMI
// context; neither exists here. An array element is never freed before the map,
// so an update of the value of an array leaves its timer armed.
func registerTimerHelpers(h *HelperSet, cfg *helperConfig) {
	now := func(c *Call) uint64 {
		if f := c.Env().Now; f != nil {
			return f()
		}
		return cfg.clock()
	}
	h.Register(HelperTimerInit, helperTimerInit)
	h.Register(HelperTimerSetCallback, helperTimerSetCallback)
	h.Register(HelperTimerStart, timerStartHelper(now))
	h.Register(HelperTimerCancel, helperTimerCancel)
}

// timerStartHelper returns bpf_timer_start reading the time with now.
func timerStartHelper(now func(*Call) uint64) HelperFunc {
	return func(c *Call) (uint64, error) { return helperTimerStart(c, now) }
}

// isBuiltinTimerHelper reports whether fn, registered as helper id, is one of
// the helpers of this file, as opposed to a helper of the host's own with the
// same number. It compares code addresses, which is what identifies a
// function, closures of one literal included.
func isBuiltinTimerHelper(id int32, fn HelperFunc) bool {
	if fn == nil {
		return false
	}
	var want HelperFunc
	switch id {
	case HelperTimerInit:
		want = helperTimerInit
	case HelperTimerSetCallback:
		want = helperTimerSetCallback
	case HelperTimerStart:
		want = timerStartHelper(nil)
	case HelperTimerCancel:
		want = helperTimerCancel
	default:
		return false
	}
	return reflect.ValueOf(fn).Pointer() == reflect.ValueOf(want).Pointer()
}

// timerValue resolves a pointer to a struct bpf_timer to the storage of the
// map value that holds it, and the offset of the timer in it.
func timerValue(c *Call, ptr uint64) ([]byte, uint64, error) {
	id := ptr >> 32
	if id >= uint64(len(c.m.regions)) {
		return nil, 0, fmt.Errorf("%w: %#x is not a bpf_timer", bpf.ErrInvalidProgram, ptr)
	}
	r := &c.m.regions[id]
	off := uint64(uint32(ptr))
	if !r.shared || !r.writable || len(r.buf) == 0 || off+maps.TimerSize > uint64(len(r.buf)) {
		return nil, 0, fmt.Errorf("%w: %#x is not a bpf_timer in a map value", bpf.ErrInvalidProgram, ptr)
	}
	return r.buf, off, nil
}

// timersOf returns the timer table of the running program.
func timersOf(c *Call) (*Timers, error) {
	if t := c.m.vm.timers; t != nil {
		return t, nil
	}
	return nil, ErrNoTimers
}

func helperTimerInit(c *Call) (uint64, error) {
	t, err := timersOf(c)
	if err != nil {
		return 0, err
	}
	value, off, err := timerValue(c, c.R1)
	if err != nil {
		return 0, err
	}
	mp, err := c.Map(c.R2)
	if err != nil {
		return 0, err
	}
	tm, ok := mp.(maps.TimerMap)
	if !ok {
		return 0, fmt.Errorf("%w: the map has no bpf_timer in its values", bpf.ErrInvalidProgram)
	}
	if toff, ok := tm.Timer(); !ok || uint64(toff) != off || uint64(len(value)) != uint64(mp.ValueSize()) {
		return 0, fmt.Errorf("%w: the pointer is not the bpf_timer of the map", bpf.ErrInvalidProgram)
	}
	clock := c.R3
	if clock >= maxClocks || (clock != clockMonotonic && clock != clockRealtime && clock != clockBoottime) {
		return negErrno(eINVAL), nil
	}
	return negErrno(t.init(value, tm, clock)), nil
}

func helperTimerSetCallback(c *Call) (uint64, error) {
	t, err := timersOf(c)
	if err != nil {
		return 0, err
	}
	value, _, err := timerValue(c, c.R1)
	if err != nil {
		return 0, err
	}
	vm, fn := c.m.vm, c.R2
	if fn>>32 != regionFunc || fn&0xffffffff >= uint64(len(vm.ops)) || vm.ops[uint32(fn)].code == opPlaceholder {
		return 0, fmt.Errorf("%w: %#x is not a function", bpf.ErrInvalidProgram, fn)
	}
	return negErrno(t.setCallback(value, vm, fn)), nil
}

func helperTimerStart(c *Call, now func(*Call) uint64) (uint64, error) {
	t, err := timersOf(c)
	if err != nil {
		return 0, err
	}
	value, _, err := timerValue(c, c.R1)
	if err != nil {
		return 0, err
	}
	nsecs, flags := c.R2, c.R3
	if flags&^(timerAbs|timerCPUPin) != 0 {
		return negErrno(eINVAL), nil
	}
	if _, ok := t.clockOf(value); !ok {
		return negErrno(eINVAL), nil
	}
	deadline := nsecs
	if flags&timerAbs == 0 {
		deadline = now(c) + nsecs
		if deadline < nsecs {
			deadline = math.MaxUint64
		}
	}
	return negErrno(t.start(value, deadline)), nil
}

func helperTimerCancel(c *Call) (uint64, error) {
	t, err := timersOf(c)
	if err != nil {
		return 0, err
	}
	value, _, err := timerValue(c, c.R1)
	if err != nil {
		return 0, err
	}
	return t.cancel(value, c.m), nil
}
