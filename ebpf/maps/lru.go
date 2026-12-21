package maps

import (
	"bytes"
	"container/list"
	"fmt"
	"iter"
	"slices"
	"sync"
)

// FlagNoCommonLRU is BPF_F_NO_COMMON_LRU, a map creation flag of the LRU map
// types (Linux 4.10): instead of one list for the whole map, every CPU gets
// its own list and evicts only from it.
const FlagNoCommonLRU uint32 = 1 << 1

// lruCore is the hash table with LRU eviction behind [LRUHash] and
// [LRUPerCPUHash].
//
// The model of the kernel's eviction (kernel/bpf/bpf_lru_list.c) is a second
// chance list. Every element has a reference bit that a program lookup or an
// update of an existing key sets. A new element is added without it. A full
// list makes room by scanning from the least recently added element: an
// element with the bit set loses it and moves to the most recent end, the
// first element without the bit is evicted. If all elements have the bit,
// the scan ends at the oldest one. The kernel frees elements in batches and
// protects referenced elements less reliably, so its element count and
// victims differ from this model's, see [LRUHash]. What matches is that the
// map never exceeds max_entries and never fails with E2BIG.
type lruCore struct {
	mu      sync.Mutex
	keySize uint32
	l       layout
	max     uint32

	// lists hold the elements front (oldest) to back (newest): one list, or
	// one per CPU with [FlagNoCommonLRU], each of cap elements at most.
	lists []*list.List
	cap   int

	m map[string]*lruNode

	// sp are the lock and timer bytes of the values, which an update
	// leaves alone; only plain (not per-CPU) maps have them. rel hears of
	// the elements that go away, and byBuf finds the element of a value
	// storage; byBuf is kept only when the values have a timer or kptrs.
	sp    specials
	rel   releaser
	byBuf map[*byte]*lruNode
}

type lruNode struct {
	key string
	buf []byte
	ref bool
	li  int
	el  *list.Element
}

func newLRUCore(keySize uint32, l layout, maxEntries, flags uint32, cpus int, sp specials) *lruCore {
	if keySize == 0 {
		panic("maps: hash key size must be non-zero")
	}
	if maxEntries == 0 {
		panic("maps: LRU map needs at least one entry")
	}
	if err := sp.check(l.valueSize); err != nil {
		panic(err.Error())
	}
	c := &lruCore{keySize: keySize, l: l, max: maxEntries, m: make(map[string]*lruNode), sp: sp}
	if sp.tracked() {
		c.byBuf = make(map[*byte]*lruNode)
	}
	n := 1
	if flags&FlagNoCommonLRU != 0 && cpus > 1 {
		n = cpus
		// The kernel rounds max_entries up to a multiple of the CPUs and
		// gives each CPU an equal share.
		c.max = uint32((uint64(maxEntries) + uint64(cpus) - 1) / uint64(cpus) * uint64(cpus))
	}
	c.cap = int(c.max) / n
	for range n {
		c.lists = append(c.lists, list.New())
	}
	return c
}

func (c *lruCore) check(key []byte) error {
	if uint32(len(key)) != c.keySize {
		return fmt.Errorf("%w: size %d, want %d", ErrInvalidKey, len(key), c.keySize)
	}
	return nil
}

func (c *lruCore) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// get returns the storage of key. A reference marks the element used.
func (c *lruCore) get(key []byte, ref bool) []byte {
	if uint32(len(key)) != c.keySize {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.m[string(key)]
	if n == nil {
		return nil
	}
	if ref {
		n.ref = true
	}
	return n.buf
}

// put stores value under key. The CPU selects the list of a new element with
// [FlagNoCommonLRU]. A negative slot stores value in every slot, otherwise in
// that slot only, and all means value holds the values of all slots.
func (c *lruCore) put(key, value []byte, cpu, slot int, flags uint64, all bool) error {
	if err := checkFlags(flags); err != nil {
		return err
	}
	if err := c.check(key); err != nil {
		return err
	}
	var err error
	if all {
		err = c.l.checkValues(value)
	} else {
		err = c.l.checkValue(value)
	}
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.m[string(key)]
	if n != nil {
		if flags == UpdateNoExist {
			return ErrKeyExist
		}
		n.ref = true
		if c.byBuf != nil {
			c.sp.freeValue(&c.rel, n.buf, flags == UpdateExist && c.sp.keepsOnUpdate())
		}
	} else {
		if flags == UpdateExist {
			return ErrKeyNotExist
		}
		li := 0
		if len(c.lists) > 1 {
			li = cpu % len(c.lists)
		}
		c.evict(li)
		n = &lruNode{key: string(key), buf: make([]byte, c.l.size()), li: li}
		n.el = c.lists[li].PushBack(n)
		c.m[n.key] = n
		if c.byBuf != nil {
			c.byBuf[&n.buf[0]] = n
		}
	}
	switch {
	case all:
		c.l.setAll(n.buf, value)
	case slot < 0 && (c.sp.lock.ok || c.sp.timer.ok || c.sp.kp != nil):
		c.sp.copyValue(n.buf, value)
	case slot < 0:
		c.l.fill(n.buf, value)
	default:
		copy(c.l.slot(n.buf, slot), value)
	}
	return nil
}

// evict makes room for one element in list li.
func (c *lruCore) evict(li int) {
	lst := c.lists[li]
	if lst.Len() < c.cap {
		return
	}
	for e := lst.Front(); e != nil; e = lst.Front() {
		n := e.Value.(*lruNode)
		if n.ref {
			n.ref = false
			lst.MoveToBack(e)
			continue
		}
		c.remove(n)
		return
	}
}

func (c *lruCore) remove(n *lruNode) {
	c.lists[n.li].Remove(n.el)
	delete(c.m, n.key)
	if c.byBuf != nil {
		c.sp.freeValue(&c.rel, n.buf, false)
		delete(c.byBuf, &n.buf[0])
	}
}

func (c *lruCore) delete(key []byte) error {
	if err := c.check(key); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.m[string(key)]
	if n == nil {
		return ErrKeyNotExist
	}
	c.remove(n)
	return nil
}

func (c *lruCore) keys() [][]byte {
	c.mu.Lock()
	keys := make([][]byte, 0, len(c.m))
	for k := range c.m {
		keys = append(keys, []byte(k))
	}
	c.mu.Unlock()
	slices.SortFunc(keys, bytes.Compare)
	return keys
}

// all iterates over a snapshot of the keys with the storage of slot cpu.
// Iterating does not mark elements as used.
func (c *lruCore) all(cpu uint32) iter.Seq2[[]byte, []byte] {
	if int(cpu) >= c.l.cpus {
		return func(func([]byte, []byte) bool) {}
	}
	return cpuSeq(c.keys(), func(k []byte) []byte {
		if b := c.get(k, false); b != nil {
			return c.l.slot(b, int(cpu))
		}
		return nil
	})
}

func plainLayout(valueSize uint32) layout {
	if valueSize == 0 {
		panic("maps: hash value size must be non-zero")
	}
	return layout{cpus: 1, valueSize: valueSize, stride: valueSize}
}
