package ebpf

import (
	"fmt"
	"runtime"
	"sync"

	"github.com/tehmaze/bpf"
)

// Helper IDs of the spin lock helpers in helpers_lock.go.
const (
	// HelperSpinLock is bpf_spin_lock(lock).
	HelperSpinLock int32 = 93

	// HelperSpinUnlock is bpf_spin_unlock(lock).
	HelperSpinUnlock int32 = 94
)

const (
	// spinLockSize is sizeof(struct bpf_spin_lock), one u32.
	spinLockSize = 4

	// spinLockLimit bounds the attempts to take a lock that someone else
	// holds, so that a program that locks twice fails the run instead of
	// hanging it.
	spinLockLimit = 1 << 20
)

// spinLockMu serialises every change of a lock word made by the two
// helpers, so that concurrent runs on the same map value exclude each
// other.
var spinLockMu sync.Mutex

func init() {
	registrars = append(registrars, registerLockHelpers)
}

// registerLockHelpers installs the spin lock helpers into a default set.
//
//	93 bpf_spin_lock    takes the lock: the u32 lock word at the pointer,
//	                    which lies inside a map value, becomes 1. When the
//	                    word is already 1, a run on another goroutine holds
//	                    the lock and this one waits for it; if it is still
//	                    held after about a million attempts, the run
//	                    fails with [bpf.ErrInvalidProgram], which is what
//	                    a program that locks twice meets (the kernel
//	                    deadlocks and the verifier refuses such a program).
//	                    Returns 0 (Linux 5.1)
//	94 bpf_spin_unlock  releases the lock: the word becomes 0. Returns 0
//	                    (5.1)
//
// The lock word is plain memory of the map value, 4 bytes at the offset
// of the struct bpf_spin_lock that the map's BTF names; the helpers fault
// with [bpf.ErrOutOfBounds] when the pointer is not 4 writable bytes of guest
// memory. Concurrent runs that lock the same word exclude each other. The
// word is visible to the host: the kernel clears it in every value that
// user space reads and ignores it in every value that user space writes, but
// maps.Map.Lookup and maps.Map.Update treat it as data, and a host that
// copies a value while a run holds the lock sees 1. The kernel's BPF_F_LOCK
// flag of a map update is not implemented by package maps. The kernel
// also forbids helper calls, tail calls and a second lock between lock and
// unlock; the verifier checks that, the helpers do not.
func registerLockHelpers(h *HelperSet, _ *helperConfig) {
	h.Register(HelperSpinLock, helperSpinLock)
	h.Register(HelperSpinUnlock, helperSpinUnlock)
}

func lockWord(c *Call) ([]byte, error) {
	w, err := c.WritableBytes(c.R1, spinLockSize)
	if err != nil {
		return nil, err
	}
	return w, nil
}

func helperSpinLock(c *Call) (uint64, error) {
	w, err := lockWord(c)
	if err != nil {
		return 0, err
	}
	for range spinLockLimit {
		spinLockMu.Lock()
		if w[0]|w[1]|w[2]|w[3] == 0 {
			w[0] = 1
			spinLockMu.Unlock()
			return 0, nil
		}
		spinLockMu.Unlock()
		runtime.Gosched()
	}
	return 0, fmt.Errorf("%w: bpf_spin_lock: the lock is held and never released", bpf.ErrInvalidProgram)
}

func helperSpinUnlock(c *Call) (uint64, error) {
	w, err := lockWord(c)
	if err != nil {
		return 0, err
	}
	spinLockMu.Lock()
	clear(w)
	spinLockMu.Unlock()
	return 0, nil
}
