//go:build linux && !race

package loadcheck

import "sync/atomic"

// storeResult stores v in *p for a goroutine on another thread to load.
// Without the race detector atomic.StoreUint64 is an instruction, or a
// nosplit assembly function on 32-bit architectures, and makes no system
// call.
//
//go:nosplit
func storeResult(p *uint64, v uint64) {
	atomic.StoreUint64(p, v)
}
