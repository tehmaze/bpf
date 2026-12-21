package ebpf

import (
	"errors"
	"fmt"

	"github.com/tehmaze/bpf/ebpf/ctx"
)

// Errors returned by [VM.RunIter].
var (
	// ErrIterReturn reports an iterator program that returned a value other
	// than 0 or 1. The kernel's verifier refuses such a program.
	ErrIterReturn = errors.New("ebpf: iterator program returned a value other than 0 or 1")

	// ErrIterRetry reports an object that the program kept asking to see
	// again, by returning 1, more than [MaxIterRetries] times in a row.
	ErrIterRetry = errors.New("ebpf: iterator program asked to retry an object too often")
)

// MaxIterRetries is how often [VM.RunIter] runs the program again for one
// object after it returned 1, before it gives up with [ErrIterRetry]. The
// kernel has no such bound; the interpreter needs one so that a program
// that always asks for a retry ends.
const MaxIterRetries = 100

// RunIter runs an iterator program (SEC("iter/<target>")) over objs, the way
// the kernel's seq_file machinery does. it is the program's context, as built
// by [ctx.NewIter]; member names the member of the context that holds the
// object, such as "task" or "sk_common", and objs are the values to put in it
// (addresses of objects in [ctx.Iter.Kernel]). The program's output goes to
// env.Seq, and env.Kernel must be the memory of the Iter's Kernel for the
// program to read meta and the objects.
//
// RunIter resets the context, so meta->seq_num starts at 0. For each object
// it sets the member and runs the program. A program that returns 0 has
// shown the object, and seq_num counts up by one. A program that returns 1
// asks for the same object again with the same seq_num; after
// [MaxIterRetries] retries in a row the walk ends with [ErrIterRetry].
// After the last object it makes the stop call: the member is 0 and seq_num
// is the number of objects shown. The value the stop call returns is not
// looked at, and the call is made for an empty objs as well.
//
// A run that fails ends the walk and RunIter returns its error, prefixed
// with the object's index, and so does a return value other than 0 and 1
// ([ErrIterReturn]). The kernel behaves the same: a fault ends the
// iteration and the stop call, which only runs when the walk reaches the
// end, does not happen. Objects after the failing one are not visited.
//
// Unverified: whether seq_num advances on a retry. Here it does not.
func (vm *VM) RunIter(it *ctx.Iter, env *ctx.Env, member string, objs []uint64) error {
	if _, err := it.Get(member); err != nil {
		return err
	}
	if err := it.Reset(); err != nil {
		return err
	}
	for i, obj := range objs {
		if err := it.Set(member, obj); err != nil {
			return fmt.Errorf("ebpf: iterator object %d: %w", i, err)
		}
		for retries := 0; ; retries++ {
			r, err := vm.RunContext(it, env)
			if err != nil {
				return fmt.Errorf("ebpf: iterator object %d: %w", i, err)
			}
			if r == 0 {
				break
			}
			if r != 1 {
				return fmt.Errorf("ebpf: iterator object %d: %w: %d", i, ErrIterReturn, int64(r))
			}
			if retries >= MaxIterRetries {
				return fmt.Errorf("ebpf: iterator object %d: %w", i, ErrIterRetry)
			}
		}
		if err := it.Next(); err != nil {
			return err
		}
	}
	if err := it.Set(member, 0); err != nil {
		return err
	}
	if _, err := vm.RunContext(it, env); err != nil {
		return fmt.Errorf("ebpf: iterator stop call: %w", err)
	}
	return nil
}
