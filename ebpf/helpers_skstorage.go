package ebpf

import (
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// Helper IDs of the socket storage helpers in helpers_skstorage.go.
const (
	// HelperSkStorageGet is bpf_sk_storage_get(map, sk, value, flags).
	HelperSkStorageGet int32 = 107

	// HelperSkStorageDelete is bpf_sk_storage_delete(map, sk).
	HelperSkStorageDelete int32 = 108
)

func init() {
	registrars = append(registrars, registerSkStorageHelpers)
	// The socket argument is ArgAnything: there is no ArgKind for a
	// socket pointer yet.
	addProtos(
		HelperProto{ID: HelperSkStorageGet, Name: "sk_storage_get", Ret: RetPtrToMapValueOrNull, Args: [5]ArgKind{ArgConstMapPtr, ArgAnything, ArgPtrToMapValueOrNull, ArgAnything}},
		HelperProto{ID: HelperSkStorageDelete, Name: "sk_storage_delete", Args: [5]ArgKind{ArgConstMapPtr, ArgAnything}},
	)
}

// registerSkStorageHelpers installs the socket storage helpers into a
// default set. The socket argument is a pointer that a socket helper
// returned (bpf_sk_lookup_tcp and its relatives, bpf_sk_fullsock), which
// names a [ctx.Socket] of [ctx.Env.Sockets].
//
//	107 bpf_sk_storage_get   pointer to the value of the socket in a
//	                         [maps.SkStorage], or 0. With flags 1
//	                         (BPF_SK_STORAGE_GET_F_CREATE) a socket without
//	                         a value gets one, copied from the value argument
//	                         or zero if that is NULL; a value that exists is
//	                         returned as is. 0 for a NULL socket, a socket
//	                         that is not a full socket (a request or
//	                         time-wait socket) and flags other than 0 and 1
//	                         (5.2)
//	108 bpf_sk_storage_delete  0, -ENOENT if the socket has no value,
//	                         -EINVAL for a NULL socket or one that is not a
//	                         full socket (5.2)
//
// The kernel can also fail the two helpers with -EBUSY or NULL when a
// program on the same CPU is already inside the map (recursion) and when
// the socket's option memory is exhausted; neither is modelled.
func registerSkStorageHelpers(h *HelperSet, _ *helperConfig) {
	h.Register(HelperSkStorageGet, helperSkStorageGet)
	h.Register(HelperSkStorageDelete, helperSkStorageDelete)
}

func skStorageMap(c *Call) (*maps.SkStorage, error) {
	mp, err := c.Map(c.R1)
	if err != nil {
		return nil, err
	}
	ss, ok := mp.(*maps.SkStorage)
	if !ok {
		return nil, fmt.Errorf("%w: %v map is not a sk storage map", bpf.ErrInvalidProgram, mp.Type())
	}
	return ss, nil
}

// socketAt resolves the socket that p, a pointer returned by a socket
// helper, points to; a NULL pointer gives nil, any other pointer that is no
// socket fails the run, where the verifier would have refused the program.
func (c *Call) socketAt(p uint64) (*ctx.Socket, error) {
	if p == 0 {
		return nil, nil
	}
	saved := c.R1
	c.R1 = p
	s, _, err := c.sockArg()
	c.R1 = saved
	return s, err
}

func helperSkStorageGet(c *Call) (uint64, error) {
	ss, err := skStorageMap(c)
	if err != nil {
		return 0, err
	}
	sk, err := c.socketAt(c.R2)
	if err != nil {
		return 0, err
	}
	init, flags := c.R3, c.R4
	var initVal []byte
	if init != 0 {
		if initVal, err = c.Bytes(init, uint64(ss.ValueSize())); err != nil {
			return 0, err
		}
	}
	if flags&^maps.SkStorageGetCreate != 0 || sk == nil || !sk.IsFull() {
		return 0, nil
	}
	var v []byte
	if flags&maps.SkStorageGetCreate != 0 {
		v = ss.GetOrCreate(sk, initVal)
	} else {
		v = ss.Get(sk)
	}
	if v == nil {
		return 0, nil
	}
	return c.MapValue(v)
}

func helperSkStorageDelete(c *Call) (uint64, error) {
	ss, err := skStorageMap(c)
	if err != nil {
		return 0, err
	}
	sk, err := c.socketAt(c.R2)
	if err != nil {
		return 0, err
	}
	if sk == nil || !sk.IsFull() {
		return negErrno(eINVAL), nil
	}
	return negErrno(maps.Errno(ss.DeleteSocket(sk))), nil
}
