//go:build race

package ebpf

// raceEnabled reports whether the race detector is on. sync.Pool randomly
// drops items under it, which makes allocation counts meaningless.
const raceEnabled = true
