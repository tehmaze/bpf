package maps

import (
	"bytes"
	"fmt"
	"slices"
	"sync"

	"github.com/tehmaze/bpf"
)

const (
	// TimerSize is sizeof(struct bpf_timer), 16 bytes. The struct is 8-byte
	// aligned in C, but the kernel accepts a timer at any offset of a value
	// (observed on 5.15 to 7.3), and so does this package.
	TimerSize = 16
)

// timerField is where a map's values hold their struct bpf_timer. The zero
// value means the values have none.
type timerField struct {
	ok  bool
	off uint32
}

// check reports a timer that does not fit in a value of valueSize bytes. The
// kernel accepts a timer at any offset (observed on 5.15 to 7.3).
func (t timerField) check(valueSize uint32) error {
	if !t.ok {
		return nil
	}
	if uint64(t.off)+TimerSize > uint64(valueSize) {
		return fmt.Errorf("maps: timer at offset %d does not fit in a value of %d bytes", t.off, valueSize)
	}
	return nil
}

// clear zeroes the timer bytes of v.
func (t timerField) clear(v []byte) {
	if t.ok {
		clear(v[t.off : t.off+TimerSize])
	}
}

// specials are the fields of a value that the kernel manages itself: a
// struct bpf_spin_lock and a struct bpf_timer. A copy of a value from user
// space or a program leaves them alone.
type specials struct {
	lock  spinLock
	timer timerField

	// kptrs are the kptr slots, sorted by offset, and kp the references
	// they hold; kp is set by newSpecials.
	kptrs []KptrField
	kp    *kptrTable

	// kernel is the release whose update semantics the kptr slots follow;
	// zero means the newest, see [kptrKeepVersion].
	kernel bpf.KernelVersion
}

// newSpecials applies options and checks the result against a value size. It
// panics on a field that does not fit or overlaps the other.
func newSpecials(valueSize uint32, opts []Option) specials {
	var s specials
	for _, o := range opts {
		o(&s)
	}
	if err := s.check(valueSize); err != nil {
		panic(err.Error())
	}
	if len(s.kptrs) > 0 {
		s.kp = newKptrTable(s.kptrs)
	}
	return s
}

func (s specials) check(valueSize uint32) error {
	if err := s.lock.check(valueSize); err != nil {
		return err
	}
	if err := s.timer.check(valueSize); err != nil {
		return err
	}
	if s.lock.ok && s.timer.ok && s.lock.off < s.timer.off+TimerSize && s.timer.off < s.lock.off+spinLockSize {
		return fmt.Errorf("maps: the spin lock at offset %d overlaps the timer at offset %d", s.lock.off, s.timer.off)
	}
	return s.checkKptrs(valueSize)
}

// hole is a byte range of a value that a copy leaves alone.
type hole struct{ off, n uint32 }

// holes returns the ranges of the lock, the timer and the kptr slots in
// ascending order.
func (s specials) holes() []hole {
	var buf [4]hole
	hs := buf[:0]
	if s.lock.ok {
		hs = append(hs, hole{s.lock.off, spinLockSize})
	}
	if s.timer.ok {
		hs = append(hs, hole{s.timer.off, TimerSize})
	}
	for _, f := range s.kptrs {
		hs = append(hs, hole{f.Offset, KptrSize})
	}
	slices.SortFunc(hs, func(a, b hole) int { return int(int64(a.off) - int64(b.off)) })
	return hs
}

// copyValue copies src into dst except for the bytes of the lock, the timer
// and the kptr slots, which stay as they are in dst: what the kernel's
// copy_map_value does.
func (s specials) copyValue(dst, src []byte) {
	pos := uint32(0)
	for _, h := range s.holes() {
		copy(dst[pos:h.off], src[pos:h.off])
		pos = h.off + h.n
	}
	copy(dst[pos:], src[pos:])
}

// fresh returns a new stored value for src: a copy with zero lock, timer
// and kptr bytes.
func (s specials) fresh(src []byte) []byte {
	v := bytes.Clone(src)
	s.lock.clear(v)
	s.timer.clear(v)
	for _, f := range s.kptrs {
		clear(v[f.Offset : f.Offset+KptrSize])
	}
	return v
}

// WithTimer tells the map that every value holds a struct bpf_timer (16
// bytes) at byte offset off, which the kernel learns from the BTF of the
// value. It panics if off is not a multiple of 8, the timer does not fit in
// the value, or it overlaps a spin lock. Only [NewArray], [NewHash] and
// [NewLRUHash] accept it.
func WithTimer(off uint32) Option {
	return func(s *specials) { s.timer = timerField{ok: true, off: off} }
}

// TimerMap is implemented by the maps whose values can hold a struct
// bpf_timer: [Array], [Hash] and [LRUHash] created with [WithTimer] or a
// [Spec] with HasTimer (a map without a timer still implements it, and
// Timer reports false). The timers themselves live outside the map, in the
// table of package ebpf, which uses this interface to find the owner of a
// timer and to cancel it when its element goes away.
type TimerMap interface {
	Map

	// Timer returns the byte offset of the struct bpf_timer in a value, and
	// false if the values have none.
	Timer() (offset uint32, ok bool)

	// KeyOf returns a copy of the key of the element whose storage is
	// value, as returned by Lookup, and false if value is not the storage
	// of an element of the map.
	KeyOf(value []byte) (key []byte, ok bool)

	// WatchRelease registers fn to be called with the storage of an
	// element when the map stops holding that element's timer: the element
	// is deleted, evicted, or replaced by an update that gives the key a
	// new value (see [Hash.Update]). The map calls fn while holding its
	// own lock, so fn must not use the map. The returned function
	// unregisters fn.
	WatchRelease(fn func(value []byte)) (stop func())
}

// releaser is the list of the functions that [TimerMap.WatchRelease]
// registered.
type releaser struct {
	mu   sync.Mutex
	next int
	fns  map[int]func([]byte)
}

func (r *releaser) watch(fn func([]byte)) func() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fns == nil {
		r.fns = map[int]func([]byte){}
	}
	id := r.next
	r.next++
	r.fns[id] = fn
	return func() {
		r.mu.Lock()
		delete(r.fns, id)
		r.mu.Unlock()
	}
}

// release calls the registered functions, in registration order.
func (r *releaser) release(value []byte) {
	r.mu.Lock()
	if len(r.fns) == 0 {
		r.mu.Unlock()
		return
	}
	fns := make([]func([]byte), 0, len(r.fns))
	for id := range r.next {
		if fn, ok := r.fns[id]; ok {
			fns = append(fns, fn)
		}
	}
	r.mu.Unlock()
	for _, fn := range fns {
		fn(value)
	}
}
