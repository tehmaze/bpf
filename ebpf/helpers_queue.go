package ebpf

import (
	"github.com/tehmaze/bpf/ebpf/maps"
)

// Helper IDs of the queue, stack and Bloom filter helpers.
const (
	// HelperMapPushElem is bpf_map_push_elem(map, value, flags).
	HelperMapPushElem int32 = 87

	// HelperMapPopElem is bpf_map_pop_elem(map, value).
	HelperMapPopElem int32 = 88

	// HelperMapPeekElem is bpf_map_peek_elem(map, value).
	HelperMapPeekElem int32 = 89
)

// The helpers below work on queues ([maps.Queue]), stacks ([maps.Stack]) and,
// for push and peek, Bloom filters ([maps.BloomFilter]).
//
//	87 bpf_map_push_elem  0 or -errno: -E2BIG on a full queue or stack
//	                      unless flags is BPF_EXIST, -EINVAL for other flags
//	88 bpf_map_pop_elem   0 and the value is stored, or -ENOENT when empty
//	89 bpf_map_peek_elem  as pop without removing; on a Bloom filter the
//	                      value is the one to test: 0 if it is possibly
//	                      present, -ENOENT if it is not
//
// A map of another type, or a pop on a Bloom filter (which the kernel
// refuses with -EOPNOTSUPP), fails with -EINVAL or -EOPNOTSUPP as the map's
// own error says; the kernel's verifier would have rejected the program.
// bpf_map_lookup_elem on a queue, stack or Bloom filter, which the verifier
// also rejects, is not refused by the interpreter: on a queue or stack it
// returns a pointer to a copy of the element Peek returns, or NULL when the
// map is empty, and on a Bloom filter it returns NULL.
func init() {
	register := func(h *HelperSet, _ *helperConfig) {
		h.Register(HelperMapPushElem, helperMapPush)
		h.Register(HelperMapPopElem, helperMapPop)
		h.Register(HelperMapPeekElem, helperMapPeek)
	}
	registrars = append(registrars, register)
	// defaultHelpers is built before any init function runs, so it needs
	// the helpers added by hand.
	register(defaultHelpers, nil)
	addProtos(
		HelperProto{ID: HelperMapPushElem, Name: "map_push_elem", Args: [5]ArgKind{ArgConstMapPtr, ArgPtrToMapValue, ArgAnything}},
		HelperProto{ID: HelperMapPopElem, Name: "map_pop_elem", Args: [5]ArgKind{ArgConstMapPtr, ArgPtrToUninitMapValue}},
		HelperProto{ID: HelperMapPeekElem, Name: "map_peek_elem", Args: [5]ArgKind{ArgConstMapPtr, ArgPtrToUninitMapValue}},
	)
}

// queuer is implemented by the queue and the stack, and the Bloom filter
// has Push as well.
type queuer interface {
	Push(value []byte, flags uint64) error
	Pop() ([]byte, error)
	Peek() ([]byte, error)
}

type pusher interface {
	Push(value []byte, flags uint64) error
}

type poller interface {
	Pop() ([]byte, error)
}

// bloomPeeker is the Bloom filter's Peek, which takes the value to test.
type bloomPeeker interface {
	Peek(value []byte) error
}

func helperMapPush(c *Call) (uint64, error) {
	mp, err := c.Map(c.R1)
	if err != nil {
		return 0, err
	}
	p, ok := mp.(pusher)
	if !ok {
		return negErrno(eINVAL), nil
	}
	val, err := c.Bytes(c.R2, uint64(mp.ValueSize()))
	if err != nil {
		return 0, err
	}
	return negErrno(maps.Errno(p.Push(val, c.R3))), nil
}

func helperMapPop(c *Call) (uint64, error) {
	mp, err := c.Map(c.R1)
	if err != nil {
		return 0, err
	}
	p, ok := mp.(poller)
	if !ok {
		return negErrno(eINVAL), nil
	}
	out, err := c.WritableBytes(c.R2, uint64(mp.ValueSize()))
	if err != nil {
		return 0, err
	}
	v, err := p.Pop()
	if err != nil {
		return negErrno(maps.Errno(err)), nil
	}
	copy(out, v)
	return 0, nil
}

func helperMapPeek(c *Call) (uint64, error) {
	mp, err := c.Map(c.R1)
	if err != nil {
		return 0, err
	}
	switch p := mp.(type) {
	case bloomPeeker:
		val, err := c.Bytes(c.R2, uint64(mp.ValueSize()))
		if err != nil {
			return 0, err
		}
		return negErrno(maps.Errno(p.Peek(val))), nil
	case queuer:
		out, err := c.WritableBytes(c.R2, uint64(mp.ValueSize()))
		if err != nil {
			return 0, err
		}
		v, err := p.Peek()
		if err != nil {
			return negErrno(maps.Errno(err)), nil
		}
		copy(out, v)
		return 0, nil
	}
	return negErrno(eINVAL), nil
}
