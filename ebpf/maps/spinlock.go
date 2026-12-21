package maps

import (
	"bytes"
	"fmt"
)

// FlagLock is BPF_F_LOCK (Linux 5.1). On an update it makes the kernel copy
// the value while holding the spin lock of the stored value, and on a lookup
// while holding the lock of the stored value; both are accepted only for a
// map whose value holds a struct bpf_spin_lock. It combines with
// [UpdateAny], [UpdateNoExist] and [UpdateExist] as an extra bit.
const FlagLock uint64 = 4

// spinLockSize is sizeof(struct bpf_spin_lock), one u32.
const spinLockSize = 4

// spinLock is where a map's values hold their struct bpf_spin_lock. The
// zero value means the values have none.
type spinLock struct {
	ok  bool
	off uint32
}

// Option configures [NewArray] and [NewHash].
type Option func(*spinLock)

// WithSpinLock tells the map that every value holds a struct bpf_spin_lock
// at byte offset off, which the kernel learns from the BTF of the value. It
// panics if off is not a multiple of 4 or the lock does not fit in the
// value.
func WithSpinLock(off uint32) Option {
	return func(l *spinLock) { *l = spinLock{ok: true, off: off} }
}

// newSpinLock applies options and checks the result against a value size.
func newSpinLock(valueSize uint32, opts []Option) spinLock {
	var l spinLock
	for _, o := range opts {
		o(&l)
	}
	if err := l.check(valueSize); err != nil {
		panic(err.Error())
	}
	return l
}

// check reports a lock that does not fit in a value of valueSize bytes or is
// not aligned to 4 bytes.
func (l spinLock) check(valueSize uint32) error {
	if !l.ok {
		return nil
	}
	if l.off%spinLockSize != 0 {
		return fmt.Errorf("maps: spin lock offset %d is not 4-byte aligned", l.off)
	}
	if uint64(l.off)+spinLockSize > uint64(valueSize) {
		return fmt.Errorf("maps: spin lock at offset %d does not fit in a value of %d bytes", l.off, valueSize)
	}
	return nil
}

// spinLocker is implemented by the maps whose values can hold a struct
// bpf_spin_lock.
type spinLocker interface {
	// SpinLock returns the byte offset of the struct bpf_spin_lock in a
	// value, and false if the map has none.
	SpinLock() (offset uint32, ok bool)
}

// updateFlags splits the flags of an update into BPF_F_LOCK and the
// BPF_ANY/BPF_NOEXIST/BPF_EXIST part, with the kernel's checks: BPF_F_LOCK
// on a map without a spin lock and any other bit are EINVAL.
func (l spinLock) updateFlags(flags uint64) (uint64, error) {
	if flags&FlagLock != 0 && !l.ok {
		return 0, fmt.Errorf("%w: BPF_F_LOCK on a map without a spin lock", ErrInvalidFlags)
	}
	flags &^= FlagLock
	if flags > UpdateExist {
		return 0, fmt.Errorf("%w: %#x", ErrInvalidFlags, flags)
	}
	return flags, nil
}

// copyValue copies src into dst except for the lock word, which stays as it
// is in dst: what the kernel's copy_map_value does.
func (l spinLock) copyValue(dst, src []byte) {
	if !l.ok {
		copy(dst, src)
		return
	}
	copy(dst[:l.off], src[:l.off])
	end := l.off + spinLockSize
	copy(dst[end:], src[end:])
}

// clear zeroes the lock word of v.
func (l spinLock) clear(v []byte) {
	if l.ok {
		clear(v[l.off : l.off+spinLockSize])
	}
}

// fresh returns a new stored value for src: a copy with a zero lock word.
func (l spinLock) fresh(src []byte) []byte {
	v := bytes.Clone(src)
	l.clear(v)
	return v
}

// LookupElem is the lookup of the BPF_MAP_LOOKUP_ELEM syscall, the view of
// user space: it returns a copy of the value under key, never the live
// storage, and with the bytes of a spin lock zeroed, however the lock is
// held by a program at that moment. A missing key fails with
// [ErrKeyNotExist]. For a per-CPU map the copy holds the values of all CPUs
// in the layout of [PerCPU.LookupAll].
//
// flags is 0 or [FlagLock]; the kernel answers EINVAL for another bit, and
// for [FlagLock] on a map whose value has no spin lock, which is
// [ErrInvalidFlags] here.
//
// [Map.Lookup], in contrast, is the view of a program: the
// bpf_map_lookup_elem helper returns the live storage, lock word included.
func LookupElem(m Map, key []byte, flags uint64) ([]byte, error) {
	var l spinLock
	if sl, ok := m.(spinLocker); ok {
		l.off, l.ok = sl.SpinLock()
	}
	if flags&^FlagLock != 0 {
		return nil, fmt.Errorf("%w: %#x", ErrInvalidFlags, flags)
	}
	if flags&FlagLock != 0 && !l.ok {
		return nil, fmt.Errorf("%w: BPF_F_LOCK on a map without a spin lock", ErrInvalidFlags)
	}
	var v []byte
	if p, ok := m.(PerCPU); ok {
		v = p.LookupAll(key)
	} else if v = m.Lookup(key); v != nil {
		v = bytes.Clone(v)
	}
	if v == nil {
		return nil, ErrKeyNotExist
	}
	l.clear(v)
	return v, nil
}
