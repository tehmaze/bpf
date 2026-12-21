package ebpf

import (
	"encoding/binary"

	"github.com/tehmaze/bpf/ebpf/maps"
)

// Helper IDs of the call stack helpers, Linux 4.6 and 4.18.
const (
	// HelperGetStackID is bpf_get_stackid(ctx, map, flags).
	HelperGetStackID int32 = 27

	// HelperGetStack is bpf_get_stack(ctx, buf, size, flags).
	HelperGetStack int32 = 67
)

// Flags of bpf_get_stackid and bpf_get_stack.
const (
	// StackSkipMask selects the low byte of the flags: the number of
	// innermost frames to leave out (BPF_F_SKIP_FIELD_MASK).
	StackSkipMask uint64 = 0xff

	// StackUser asks for the user space stack (BPF_F_USER_STACK).
	StackUser uint64 = 1 << 8

	// StackFastCmp is BPF_F_FAST_STACK_CMP, see [maps.StackFastCompare].
	StackFastCmp uint64 = 1 << 9

	// StackReuseID is BPF_F_REUSE_STACKID, see [maps.StackReuseID].
	StackReuseID uint64 = 1 << 10

	// StackUserBuildID is BPF_F_USER_BUILD_ID: bpf_get_stack stores build id
	// records instead of addresses. It needs [StackUser].
	StackUserBuildID uint64 = 1 << 11
)

func init() {
	registrars = append(registrars, func(h *HelperSet, _ *helperConfig) {
		h.Register(HelperGetStackID, helperGetStackID)
		h.Register(HelperGetStack, helperGetStack)
	})
	addProtos(
		HelperProto{ID: HelperGetStackID, Name: "get_stackid", GPLOnly: true, Args: [5]ArgKind{ArgPtrToCtx, ArgConstMapPtr, ArgAnything}},
		HelperProto{ID: HelperGetStack, Name: "get_stack", GPLOnly: true, Args: [5]ArgKind{ArgPtrToCtx, ArgPtrToUninitMem, ArgConstSizeOrZero, ArgAnything}},
	)
}

// The stack helpers read the stacks from [ctx.Env]: KernelStack, or UserStack
// with [StackUser]. The kernel walks the stack to a depth of the room it has
// plus the frames to skip, at most [maps.StackMaxDepth]; the helpers do the
// same with the modelled stack.
//
//	27 bpf_get_stackid  the id of the stack in the map: -EINVAL for an
//	                    unknown flag or a map of another type, -EFAULT when
//	                    no frame is left after the skip, -EEXIST when the
//	                    bucket holds another stack and the flags lack
//	                    BPF_F_REUSE_STACKID
//	67 bpf_get_stack    the bytes stored in buf, the rest of buf zeroed:
//	                    -EINVAL for an unknown flag, for BPF_F_USER_BUILD_ID
//	                    without BPF_F_USER_STACK and for a size that is not a
//	                    multiple of 8 (32 with the build id flag), -EFAULT
//	                    when the stack has fewer frames than the skip. A size
//	                    of 0 succeeds and returns 0. buf is zeroed on every
//	                    error.
//
// Stack ids come from a hash of our own, not the kernel's.
func helperGetStackID(c *Call) (uint64, error) {
	mp, err := c.Map(c.R2)
	if err != nil {
		return 0, err
	}
	flags := c.R3
	const known = StackSkipMask | StackUser | StackFastCmp | StackReuseID
	st, ok := mp.(*maps.StackTrace)
	if flags&^known != 0 || !ok {
		return negErrno(eINVAL), nil
	}
	user := flags&StackUser != 0
	frames, _ := stackFrames(c, user, int(flags&StackSkipMask), st.Depth())
	if len(frames) == 0 {
		return negErrno(eFAULT), nil
	}
	id, err := st.Put(frames, user, flags&(maps.StackFastCompare|maps.StackReuseID))
	if err != nil {
		return negErrno(maps.Errno(err)), nil
	}
	return uint64(id), nil
}

func helperGetStack(c *Call) (uint64, error) {
	flags, size := c.R4, c.R3
	const known = StackSkipMask | StackUser | StackUserBuildID
	buf, err := c.WritableBytes(c.R2, size)
	if err != nil {
		return 0, err
	}
	if flags&^known != 0 {
		clear(buf)
		return negErrno(eINVAL), nil
	}
	user, buildID := flags&StackUser != 0, flags&StackUserBuildID != 0
	elem := uint64(8)
	if buildID {
		elem = maps.StackBuildIDSize
	}
	if (buildID && !user) || size%elem != 0 {
		clear(buf)
		return negErrno(eINVAL), nil
	}
	frames, ok := stackFrames(c, user, int(flags&StackSkipMask), int(size/elem))
	if !ok {
		clear(buf)
		return negErrno(eFAULT), nil
	}
	n := 0
	for _, f := range frames {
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

// stackFrames returns the frames that remain of the stack after skipping
// skip of them, at most room of them. ok is false when the stack has fewer
// frames than skip: a room of zero leaves no frames and is still ok.
func stackFrames(c *Call, user bool, skip, room int) (frames []uint64, ok bool) {
	env := c.Env()
	if env == nil {
		return nil, false
	}
	stack := env.KernelStack
	if user {
		stack = env.UserStack
	}
	stack = stack[:min(len(stack), min(room+skip, maps.StackMaxDepth))]
	if len(stack) < skip {
		return nil, false
	}
	return stack[skip:], true
}
