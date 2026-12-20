package ebpf

import (
	"fmt"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/maps"
)

// Helper IDs of the task helpers in helpers_task.go.
const (
	// HelperTaskStorageGet is bpf_task_storage_get(map, task, value,
	// flags).
	HelperTaskStorageGet int32 = 156

	// HelperTaskStorageDelete is bpf_task_storage_delete(map, task).
	HelperTaskStorageDelete int32 = 157

	// HelperGetCurrentTaskBTF is bpf_get_current_task_btf().
	HelperGetCurrentTaskBTF int32 = 158
)

func init() {
	registrars = append(registrars, registerTaskHelpers)
	addProtos(
		HelperProto{ID: HelperTaskStorageGet, Name: "task_storage_get", Ret: RetPtrToMapValueOrNull, Args: [5]ArgKind{ArgConstMapPtr, ArgPtrToBTFID, ArgPtrToMapValueOrNull, ArgAnything}},
		HelperProto{ID: HelperTaskStorageDelete, Name: "task_storage_delete", Args: [5]ArgKind{ArgConstMapPtr, ArgPtrToBTFID}},
		HelperProto{ID: HelperGetCurrentTaskBTF, Name: "get_current_task_btf", GPLOnly: true, Ret: RetPtrToBTFID},
	)
}

// registerTaskHelpers installs the task helpers into a default set.
//
//	158 bpf_get_current_task_btf  Env.Task.Addr, 0 without a task. The
//	                           kernel returns the pointer typed as
//	                           task_struct; loads through it read Env.Kernel
//	                           (Linux 5.11)
//	156 bpf_task_storage_get   pointer to the value of the task in a
//	                           [maps.TaskStorage], or 0. With flags 1
//	                           (BPF_LOCAL_STORAGE_GET_F_CREATE) a task
//	                           without a value gets one, copied from the
//	                           value argument or zero if that is NULL; a
//	                           value that exists is returned as is. 0 for a
//	                           NULL task and for flags other than 0 and 1
//	                           (5.11)
//	157 bpf_task_storage_delete  0, -ENOENT if the task has no value,
//	                           -EINVAL for a NULL task (5.11)
//
// The kernel can also fail the two storage helpers with -EBUSY or NULL when
// a program on the same CPU is already inside the map (recursion), and for
// a task that is exiting; neither is modelled.
func registerTaskHelpers(h *HelperSet, _ *helperConfig) {
	h.Register(HelperGetCurrentTaskBTF, func(c *Call) (uint64, error) {
		if t := c.Env().Task; t != nil {
			return t.Addr, nil
		}
		return 0, nil
	})
	h.Register(HelperTaskStorageGet, helperTaskStorageGet)
	h.Register(HelperTaskStorageDelete, helperTaskStorageDelete)
}

func taskStorageMap(c *Call) (*maps.TaskStorage, error) {
	mp, err := c.Map(c.R1)
	if err != nil {
		return nil, err
	}
	ts, ok := mp.(*maps.TaskStorage)
	if !ok {
		return nil, fmt.Errorf("%w: %v map is not a task storage map", bpf.ErrInvalidProgram, mp.Type())
	}
	return ts, nil
}

func helperTaskStorageGet(c *Call) (uint64, error) {
	ts, err := taskStorageMap(c)
	if err != nil {
		return 0, err
	}
	task, init, flags := c.R2, c.R3, c.R4
	var initVal []byte
	if init != 0 {
		if initVal, err = c.Bytes(init, uint64(ts.ValueSize())); err != nil {
			return 0, err
		}
	}
	if flags&^maps.TaskStorageGetCreate != 0 || task == 0 {
		return 0, nil
	}
	var v []byte
	if flags&maps.TaskStorageGetCreate != 0 {
		v = ts.GetOrCreate(task, initVal)
	} else {
		v = ts.Get(task)
	}
	if v == nil {
		return 0, nil
	}
	return c.MapValue(v)
}

func helperTaskStorageDelete(c *Call) (uint64, error) {
	ts, err := taskStorageMap(c)
	if err != nil {
		return 0, err
	}
	if c.R2 == 0 {
		return negErrno(eINVAL), nil
	}
	return negErrno(maps.Errno(ts.DeleteTask(c.R2))), nil
}
