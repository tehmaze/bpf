//go:build linux && race

package loadcheck

// storeResult stores v in *p for a goroutine on another thread to load.
// The race detector's atomics call into its runtime, which may make system
// calls, so this is a plain store: the race detector exists only on 64-bit
// architectures, where an aligned 64-bit store is not torn, and norace
// keeps it out of the detector's sight.
//
//go:nosplit
//go:norace
func storeResult(p *uint64, v uint64) {
	*p = v
}
