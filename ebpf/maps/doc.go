// Package maps implements the BPF map types used by package ebpf.
//
// These are the maps a program run by [github.com/tehmaze/bpf/ebpf] can reach
// through helpers: arrays ([Array]), hash tables ([Hash]), program arrays
// ([ProgArray]), the jump tables of gotox ([InsnArray]), the per-CPU
// variants of arrays and hash tables ([PerCPUArray], [PerCPUHash]), the
// hash tables that evict the least recently used element ([LRUHash],
// [LRUPerCPUHash]), longest-prefix-match tries ([LPMTrie]), queues
// ([Queue]), stacks ([Stack]), Bloom filters ([BloomFilter]), the tables
// of call stacks that bpf_get_stackid fills ([StackTrace]), and arrays and
// hash tables of maps ([MapOfMaps]). Programs
// send records to the host through ring buffers ([RingBuf]) and perf event
// arrays ([PerfEventArray]), which the host reads with a [RingBufReader] or
// a [PerfReader]. Task storage ([TaskStorage]) keeps a value per task for
// the bpf_task_storage_* helpers; the syscall side keys it by a pidfd that
// the host maps to a task with [WithTaskFD]. Socket storage ([SkStorage]) is
// the same per socket for bpf_sk_storage_*, keyed by a descriptor that
// [WithSocketFD] maps to a [ctx.Socket]. Cgroup storage ([CgroupStorage],
// [PerCPUCgroupStorage]) keeps a value per cgroup for bpf_get_local_storage. [Type] names the kernel's BPF_MAP_TYPE_* numbering, but
// only these types are implemented. [New] also makes a cgroup array, which
// holds no cgroups here, so that a program that uses one can be verified.
//
// # Using maps
//
// All of the map types implement [Map], so the host can inspect and seed a map
// that a program uses with [Map.Lookup], [Map.Update] and [Map.Delete], and
// pass it to the interpreter with ebpf.WithMaps. Keys and values are raw bytes
// of the sizes the map reports. Arrays and program arrays use a 4-byte
// little-endian index as the key.
//
// # Per-CPU and LRU maps
//
// A per-CPU map keeps one value per CPU for every key, the CPU count being
// fixed when the map is created. A program sees the slot of the CPU it runs
// on; the host reaches every slot through [PerCPU]. LookupAll and UpdateAll
// use the layout of the bpf(2) syscall, CPUs() values of ValueSize rounded up
// to a multiple of 8 bytes. The plain [Map] methods act as the host: Lookup
// reads CPU 0 and Update writes every CPU.
//
// The LRU maps never fail with [ErrFull]. A full map evicts an element that
// was not used recently instead. The victim is chosen by a model of the
// kernel's second chance lists, see [LRUHash] for what matches the kernel.
//
// # Timers and spin locks in values
//
// The values of an [Array] and a [Hash] can hold a struct bpf_spin_lock, and
// those of an [Array], a [Hash] and an [LRUHash] a struct bpf_timer
// ([TimerMap]). The kernel finds them in the BTF of the value; here the map
// is told their offsets ([WithSpinLock], [WithTimer], or [Spec]). An update
// copies the value around them, [LookupElem] zeroes them, and for a timer the
// map tells the table of the timer helpers when an element goes away: on
// delete, eviction, and for a hash or an LRU map on an update that gives the
// key a new value, but not for an array, whose timers the kernel keeps
// armed across updates.
//
// # Frozen arrays
//
// [Array.Freeze] makes the values of an array with [FlagRdonlyProg] constant,
// as loaders do with .rodata. The verifier then takes the bytes that a program
// loads from it as known, so a constant in .rodata can bound an offset.
//
// # Kernel semantics
//
// The behaviour follows Linux kernel/bpf (arraymap.c, hashtab.c): the Update
// flags ([UpdateAny], [UpdateNoExist], [UpdateExist]), the full-map and
// missing-key conditions, and the errors they produce match the kernel. Each
// error corresponds to a Linux errno. [Errno] converts an error to the
// positive errno, and a helper returns its negation to the program. Test
// errors with [errors.Is] against [ErrKeyExist], [ErrKeyNotExist], [ErrFull]
// and the other sentinels. A full LPM trie answers ENOSPC ([ErrNoSpace]) where
// a hash table answers E2BIG, and a Bloom filter refuses pop with the
// kernel-internal ENOTSUPP (524, [ErrNotSupp]) and delete with EOPNOTSUPP
// ([ErrNotSupported]).
//
// # Concurrency
//
// All map implementations are safe for concurrent use. The slices returned by
// Lookup alias the map storage, as in the kernel: a program that writes
// through a looked-up pointer updates the map in place. Such writes are not
// synchronised with other users of the same value, apart from the atomic
// instructions the interpreter executes. Copy a value before keeping it.
package maps
