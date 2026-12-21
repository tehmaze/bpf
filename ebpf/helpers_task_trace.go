package ebpf

import (
	"encoding/binary"

	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// Helper IDs of the helpers in helpers_task_trace.go.
const (
	// HelperGetTaskStack is bpf_get_task_stack(task, buf, size, flags).
	HelperGetTaskStack int32 = 141

	// HelperDPath is bpf_d_path(path, buf, sz).
	HelperDPath int32 = 147

	// HelperFindVMA is bpf_find_vma(task, addr, callback_fn, callback_ctx,
	// flags).
	HelperFindVMA int32 = 180

	// HelperCopyFromUserTask is bpf_copy_from_user_task(dst, size,
	// user_ptr, tsk, flags).
	HelperCopyFromUserTask int32 = 191
)

// errnoNameTooLong is ENAMETOOLONG, negated on return.
const errnoNameTooLong = 36

func init() {
	registrars = append(registrars, registerTaskTraceHelpers)
	addProtos(
		HelperProto{ID: HelperGetTaskStack, Name: "get_task_stack", Args: [5]ArgKind{ArgPtrToBTFID, ArgPtrToUninitMem, ArgConstSizeOrZero, ArgAnything}},
		HelperProto{ID: HelperDPath, Name: "d_path", Args: [5]ArgKind{ArgPtrToBTFID, ArgPtrToUninitMem, ArgConstSizeOrZero}},
		HelperProto{ID: HelperFindVMA, Name: "find_vma", Args: [5]ArgKind{ArgPtrToBTFID, ArgAnything, ArgPtrToFunc, ArgPtrToStackOrNull, ArgAnything}},
		HelperProto{ID: HelperCopyFromUserTask, Name: "copy_from_user_task", GPLOnly: true, Args: [5]ArgKind{ArgPtrToUninitMem, ArgConstSizeOrZero, ArgAnything, ArgPtrToBTFID, ArgAnything}},
	)
}

// registerTaskTraceHelpers installs the helpers that take a task or a path
// of the kernel. The task is found by its address in [ctx.Env]: the current
// task or one of Env.Tasks, see [ctx.Env.FindTask].
//
//	141 bpf_get_task_stack   as bpf_get_stack for the stack of the task, taken
//	                         from [ctx.Task].KernelStack or UserStack (for the
//	                         current task, the stacks of Env when the task's
//	                         own are empty). Returns the bytes stored, the
//	                         rest of buf zeroed; -EINVAL for an unknown flag,
//	                         for BPF_F_USER_BUILD_ID without BPF_F_USER_STACK
//	                         and for a size that is not a multiple of 8 (32
//	                         with the build id flag); -EFAULT for a task that
//	                         is not known and when the stack has fewer frames
//	                         than the skip. The kernel checks the flags
//	                         first. buf is zeroed on every error (5.9)
//	147 bpf_d_path           writes the NUL-terminated path of the struct path
//	                         at the address and returns its length including
//	                         the NUL; -ENAMETOOLONG when the string and its
//	                         NUL do not fit in sz, which includes sz of 0 (5.10)
//	180 bpf_find_vma         finds the mapping of the task that holds addr,
//	                         calls callback_fn(task, vma, callback_ctx) once,
//	                         ignores what it returns and returns 0. vma is a
//	                         kernel pointer to the struct vm_area_struct that
//	                         [ctx.Kernel.AddVMA] laid out. -EINVAL for flags
//	                         other than 0; -ENOENT when no mapping holds addr,
//	                         the task has no mappings or is not known (5.17)
//	191 bpf_copy_from_user_task  copies size bytes at user_ptr of the task's
//	                         user memory to dst: 0, or -EFAULT with dst zeroed
//	                         when any byte is unmapped (a partial read counts
//	                         as a failure), -EINVAL for flags other than 0
//	                         with dst untouched. A size of 0 returns 0. Only a
//	                         sleepable program may call it (5.18)
//
// The d_path result for a path that the host has not registered is -EFAULT,
// where the kernel would read a wild pointer. A d_path that fails with
// -ENAMETOOLONG leaves buf alone; the kernel builds the path from the end of
// the buffer and leaves the part it got to. The kernel allows bpf_d_path only
// in some attach points (LSM hooks and a short list of functions such as
// vfs_truncate and filp_close), and bpf_copy_from_user_task only in sleepable
// programs; the verifier checks that, not the helper. bpf_find_vma fails with
// -EBUSY when it cannot take the mmap lock without sleeping, which a run
// here never meets. Of bpf_get_task_stack, the user stack of a task other
// than the current one is a modelled value: the kernel may refuse it.
func registerTaskTraceHelpers(h *HelperSet, _ *helperConfig) {
	h.Register(HelperGetTaskStack, helperGetTaskStack)
	h.Register(HelperDPath, helperDPath)
	h.Register(HelperFindVMA, helperFindVMA)
	h.Register(HelperCopyFromUserTask, helperCopyFromUserTask)
}

func helperGetTaskStack(c *Call) (uint64, error) {
	size, flags := uint64(uint32(c.R3)), c.R4
	buf, err := c.WritableBytes(c.R2, size)
	if err != nil {
		return 0, err
	}
	const known = StackSkipMask | StackUser | StackUserBuildID
	user, buildID := flags&StackUser != 0, flags&StackUserBuildID != 0
	elem := uint64(8)
	if buildID {
		elem = maps.StackBuildIDSize
	}
	if flags&^known != 0 || (buildID && !user) || size%elem != 0 {
		clear(buf)
		return negErrno(eINVAL), nil
	}
	env := c.Env()
	t := env.FindTask(c.R1)
	if t == nil {
		clear(buf)
		return negErrno(eFAULT), nil
	}
	stack := t.KernelStack
	if user {
		stack = t.UserStack
	}
	if len(stack) == 0 && t == env.Task {
		stack = env.KernelStack
		if user {
			stack = env.UserStack
		}
	}
	skip := int(flags & StackSkipMask)
	stack = stack[:min(len(stack), min(int(size/elem)+skip, maps.StackMaxDepth))]
	if len(stack) < skip {
		clear(buf)
		return negErrno(eFAULT), nil
	}
	n := 0
	for _, f := range stack[skip:] {
		if buildID {
			binary.LittleEndian.PutUint32(buf[n:], uint32(maps.StackBuildIDIP))
			clear(buf[n+4 : n+24])
			binary.LittleEndian.PutUint64(buf[n+24:], f)
		} else {
			binary.LittleEndian.PutUint64(buf[n:], f)
		}
		n += int(elem)
	}
	clear(buf[n:])
	return uint64(n), nil
}

func helperDPath(c *Call) (uint64, error) {
	size := uint64(uint32(c.R3))
	buf, err := c.WritableBytes(c.R2, size)
	if err != nil {
		return 0, err
	}
	s, ok := c.Env().FindPath(c.R1)
	if !ok {
		return negErrno(eFAULT), nil
	}
	if uint64(len(s))+1 > size {
		return negErrno(errnoNameTooLong), nil
	}
	n := copy(buf, s)
	buf[n] = 0
	return uint64(n + 1), nil
}

func helperFindVMA(c *Call) (uint64, error) {
	task, addr, fn, cctx, flags := c.R1, c.R2, c.R3, c.R4, c.R5
	if flags != 0 {
		return negErrno(eINVAL), nil
	}
	t := c.Env().FindTask(task)
	if t == nil {
		return negErrno(eNOENT), nil
	}
	v := t.FindVMA(addr)
	if v == nil {
		return negErrno(eNOENT), nil
	}
	if _, err := c.Callback(fn, task, v.Addr, cctx); err != nil {
		return 0, err
	}
	return 0, nil
}

func helperCopyFromUserTask(c *Call) (uint64, error) {
	size := uint64(uint32(c.R2))
	dst, err := c.WritableBytes(c.R1, size)
	if err != nil {
		return 0, err
	}
	if c.R5 != 0 {
		return negErrno(eINVAL), nil
	}
	if size == 0 {
		return 0, nil
	}
	env := c.Env()
	var mem *ctx.Memory
	if t := env.FindTask(c.R4); t != nil {
		mem = t.User
		if mem == nil && t == env.Task {
			mem = env.User
		}
	}
	tmp := make([]byte, size)
	if mem.Read(tmp, c.R3) != nil {
		clear(dst)
		return negErrno(eFAULT), nil
	}
	copy(dst, tmp)
	return 0, nil
}
