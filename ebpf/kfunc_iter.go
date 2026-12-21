package ebpf

import "encoding/binary"

func init() {
	kfuncRegistrars = append(kfuncRegistrars, func(s *KfuncSet) {
		s.Register("bpf_iter_num_new", kfuncIterNumNew)
		s.Register("bpf_iter_num_next", kfuncIterNumNext)
		s.Register("bpf_iter_num_destroy", func(*Call) (uint64, error) { return 0, nil })
		s.Register("bpf_iter_task_vma_new", kfuncIterTaskVMANew)
		s.Register("bpf_iter_task_vma_next", func(*Call) (uint64, error) { return 0, nil })
		s.Register("bpf_iter_task_vma_destroy", func(*Call) (uint64, error) { return 0, nil })
	})
	addKfuncProtos(
		KfuncProto{Name: "bpf_iter_num_new", Args: [5]ArgKind{ArgPtrToStack, ArgAnything, ArgAnything}},
		KfuncProto{Name: "bpf_iter_num_next", Args: [5]ArgKind{ArgPtrToStack}, Ret: RetPtrToBTFIDOrNull, Flags: KfuncRetNull},
		KfuncProto{Name: "bpf_iter_num_destroy", Args: [5]ArgKind{ArgPtrToStack}, Ret: RetVoid},
		KfuncProto{Name: "bpf_iter_task_vma_new", Args: [5]ArgKind{ArgPtrToStack, ArgPtrToBTFID, ArgAnything}, Flags: KfuncRCUProtected},
		KfuncProto{Name: "bpf_iter_task_vma_next", Args: [5]ArgKind{ArgPtrToStack}, Ret: RetPtrToBTFIDOrNull, Flags: KfuncRetNull},
		KfuncProto{Name: "bpf_iter_task_vma_destroy", Args: [5]ArgKind{ArgPtrToStack}, Ret: RetVoid},
	)
}

// maxIterNum is the longest range bpf_iter_num_new accepts (BPF_MAX_LOOPS,
// 8 << 20).
const maxIterNum = 8 << 20

// kfuncIterNumNew implements bpf_iter_num_new(it, start, end), the open-coded
// numeric iterator over [start, end). The iterator is an 8-byte
// struct bpf_iter_num on the program's stack that holds two 32-bit integers:
// the last value returned and the end. start and end are signed 32-bit
// values. It returns 0; -EINVAL if start is above end and -E2BIG if the
// range is longer than 8 << 20 (BPF_MAX_LOOPS), both leaving an empty
// iterator.
func kfuncIterNumNew(c *Call) (uint64, error) {
	it, err := c.WritableBytes(c.R1, 8)
	if err != nil {
		return 0, err
	}
	start, end := int64(int32(c.R2)), int64(int32(c.R3))
	clear(it)
	switch {
	case start > end:
		return negErrno(eINVAL), nil
	case end-start > maxIterNum:
		return negErrno(e2BIG), nil
	}
	binary.LittleEndian.PutUint32(it, uint32(int32(start-1)))
	binary.LittleEndian.PutUint32(it[4:], uint32(int32(end)))
	return 0, nil
}

// kfuncIterNumNext implements bpf_iter_num_next(it): it advances the iterator
// and returns a pointer to the int that holds the new value, which is the
// iterator itself, or NULL once the range is used up (and then resets the
// iterator to empty).
func kfuncIterNumNext(c *Call) (uint64, error) {
	it, err := c.WritableBytes(c.R1, 8)
	if err != nil {
		return 0, err
	}
	cur, end := int64(int32(binary.LittleEndian.Uint32(it))), int64(int32(binary.LittleEndian.Uint32(it[4:])))
	if cur+1 >= end {
		clear(it)
		return 0, nil
	}
	binary.LittleEndian.PutUint32(it, uint32(int32(cur+1)))
	return c.R1, nil
}

// kfuncIterTaskVMANew implements bpf_iter_task_vma_new(it, task, addr). The
// interpreter models no memory mappings, so the iterator is always empty:
// new succeeds and next returns NULL.
func kfuncIterTaskVMANew(c *Call) (uint64, error) {
	if it, err := c.WritableBytes(c.R1, 8); err == nil {
		clear(it)
	}
	return 0, nil
}
