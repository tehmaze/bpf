// Package maps implements the eBPF map types that a program run by package
// [github.com/tehmaze/bpf/ebpf] can reach through helpers: arrays ([Array]),
// hash tables ([Hash]) and program arrays ([ProgArray]).
//
// All of them implement [Map], so the host can inspect and seed a map that a
// program uses with [Map.Lookup], [Map.Update] and [Map.Delete], and pass it
// to the interpreter with ebpf.WithMaps. Keys and values are raw bytes of the
// sizes the map reports; arrays and program arrays use a 4-byte little-endian
// index as the key.
//
// The semantics follow Linux kernel/bpf (arraymap.c, hashtab.c): the Update
// flags ([UpdateAny], [UpdateNoExist], [UpdateExist]), the full-map and
// missing-key conditions, and the errors they produce match the kernel. Each
// error corresponds to a Linux errno: [Errno] converts an error to the
// positive errno, and a helper returns its negation to the program. Test
// errors with [errors.Is] against [ErrKeyExist], [ErrKeyNotExist], [ErrFull]
// and the other sentinels.
//
// All map implementations are safe for concurrent use. The slices returned by
// Lookup alias the map storage, as in the kernel: a program that writes
// through a looked-up pointer updates the map in place. Such writes are not
// synchronised with other users of the same value, apart from the atomic
// instructions the interpreter executes. Copy a value before keeping it.
//
// [Type] names the kernel's BPF_MAP_TYPE_* numbering, but only the hash,
// array and program array types are implemented.
package maps
