//go:build linux

package loadcheck

import (
	"fmt"
	"slices"
	"sort"
	"syscall"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// sockHookType is a program type with the attach type of its hook.
type sockHookType struct {
	name   string
	typ    progs.Type
	attach progs.AttachType

	// loadAttach is the expected_attach_type of the load, which differs
	// from attach for a cgroup sock program loaded without one.
	loadAttach uint32
}

// sockHookTypes lists every attach type of cgroup_sock and cgroup_sock_addr
// programs that the kernel knows, with the cgroup sock program that has no
// expected attach type.
func sockHookTypes() []sockHookType {
	var out []sockHookType
	for _, at := range []progs.AttachType{
		progs.AttachCgroupInet4Bind, progs.AttachCgroupInet6Bind,
		progs.AttachCgroupInet4Connect, progs.AttachCgroupInet6Connect,
		progs.AttachCgroupUDP4Sendmsg, progs.AttachCgroupUDP6Sendmsg,
		progs.AttachCgroupUDP4Recvmsg, progs.AttachCgroupUDP6Recvmsg,
		progs.AttachCgroupInet4Getpeername, progs.AttachCgroupInet6Getpeername,
		progs.AttachCgroupInet4Getsockname, progs.AttachCgroupInet6Getsockname,
		progs.AttachCgroupUnixConnect, progs.AttachCgroupUnixSendmsg, progs.AttachCgroupUnixRecvmsg,
		progs.AttachCgroupUnixGetpeername, progs.AttachCgroupUnixGetsockname,
	} {
		out = append(out, sockHookType{"sock_addr/" + at.String(), progs.TypeCgroupSockAddr, at, uint32(at)})
	}
	for _, at := range []progs.AttachType{
		progs.AttachCgroupInetSockCreate, progs.AttachCgroupInetSockRelease,
		progs.AttachCgroupInet4PostBind, progs.AttachCgroupInet6PostBind,
	} {
		out = append(out, sockHookType{"sock/" + at.String(), progs.TypeCgroupSock, at, uint32(at)})
	}
	// The kernel loads a cgroup sock program without an expected attach
	// type as a sock_create program; ctx.Lookup(type, 0) is that layout.
	out = append(out, sockHookType{"sock/no_attach_type", progs.TypeCgroupSock, 0, 0})
	return out
}

// sockAccessProgram makes one access through r1 and returns 1, which every
// hook accepts (recvmsg, getpeername and getsockname require it).
func sockAccessProgram(form ctxForm, off int16, size uint32) []ebpf.Instruction {
	p := ctxAccessProgram(form, off, size)
	p[len(p)-2] = ebpf.Mov64Imm(ebpf.R0, 1)
	return p
}

// sockKernelLoads loads prog for the hook and reports whether the verifier
// accepted it, and the errno of a refusal.
func sockKernelLoads(t *testing.T, ht sockHookType, prog []ebpf.Instruction) (bool, syscall.Errno) {
	t.Helper()
	p, res, err := LoadProgram(ProgramSpec{Type: ht.typ, AttachType: ht.loadAttach, Instructions: prog}, WithLogLevel(0))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if p != nil {
		_ = p.Close()
		return true, 0
	}
	return false, res.Errno
}

// TestOracleSockAddrAccess compares the verifier's accept or refuse decision
// for every access through r1 of the cgroup_sock_addr and cgroup_sock
// programs (each offset from 0 to the end of the context plus 8, sizes 1, 2,
// 4 and 8, as a load, a store of a register and a store of an immediate)
// with ctx.Layout.Access at the running kernel's release, for each attach
// type. The attach type is the one the program is loaded with; a kernel that
// does not know it refuses the baseline program with EINVAL and the row is
// skipped. The same sweep covers the cases that the verifier relies on:
//
//   - the 8-byte loads and stores of user_ip6 and msg_src_ip6, which the
//     layout models with the Wide field and gates by release;
//   - the narrow loads of user_ip4, user_port and the words of user_ip6, and
//     of src_ip4, src_port and dst_port of struct bpf_sock;
//   - the fields that exist only for one attach type (msg_src_ip4 in
//     sendmsg4, src_ip6 in post_bind6), writable or not;
//   - the cgroup sock program with no expected attach type, which loads as
//     sock_create.
//
// A disagreement is one line per row, form, size and field, with the
// offsets. Where the layout allows an access and the kernel refuses, the
// verifier would accept a program that does not load; where the layout
// refuses and the kernel accepts, a conservative gap remains to be closed
// from this output.
func TestOracleSockAddrAccess(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	for _, ht := range sockHookTypes() {
		t.Run(ht.name, func(t *testing.T) {
			l, ok := ctx.Lookup(ht.typ, ht.attach)
			if !ok {
				t.Fatalf("no layout for %s", ht.name)
			}
			if ok, errno := sockKernelLoads(t, ht, []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 1), ebpf.Exit()}); !ok {
				t.Skipf("kernel %v cannot load a %s program: %v", k, ht.name, errno)
			}
			diffs := map[string][]uint32{}
			for off := uint32(0); off < l.Size+8; off++ {
				for _, size := range []uint32{1, 2, 4, 8} {
					for _, form := range []ctxForm{ctxLoad, ctxStoreReg, ctxStoreImm} {
						var err error
						if form == ctxStoreImm {
							_, err = l.AccessImm(off, size, k)
						} else {
							_, err = l.Access(off, size, form == ctxStoreReg, k)
						}
						want := err == nil
						got, errno := sockKernelLoads(t, ht, sockAccessProgram(form, int16(off), size))
						if !got && errno != syscall.EACCES && errno != syscall.EINVAL {
							t.Fatalf("load failed with %v, want the verifier's EACCES or EINVAL", errno)
						}
						if got == want {
							continue
						}
						name := "(no field)"
						if f, ok := l.FieldAt(off); ok {
							name = f.Name
						}
						verdict := "kernel accepts, layout refuses"
						if want {
							verdict = "kernel refuses, layout accepts"
						}
						key := fmt.Sprintf("%s %s size %d, field %s: %s", ht.name, form, size, name, verdict)
						diffs[key] = append(diffs[key], off)
					}
				}
			}
			keys := make([]string, 0, len(diffs))
			for key := range diffs {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				t.Errorf("kernel %v: %s at offsets %v", k, key, diffs[key])
			}
		})
	}
}

// expectedSockReturnRange is the range of return values that the verifier
// of ebpf/verifier enforces for the hook, restated from its retval rules: 0
// to 3 for bind from 5.15 on and 0 to 1 before, exactly 1 for recvmsg,
// getpeername and getsockname, and 0 to 1 for the others.
func expectedSockReturnRange(ht sockHookType, k bpf.KernelVersion) (lo, hi int32) {
	if ht.typ == progs.TypeCgroupSock {
		return 0, 1
	}
	switch ht.attach {
	case progs.AttachCgroupInet4Bind, progs.AttachCgroupInet6Bind:
		if k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 15}) {
			return 0, 3
		}
	case progs.AttachCgroupUDP4Recvmsg, progs.AttachCgroupUDP6Recvmsg, progs.AttachCgroupUnixRecvmsg,
		progs.AttachCgroupInet4Getpeername, progs.AttachCgroupInet6Getpeername, progs.AttachCgroupUnixGetpeername,
		progs.AttachCgroupInet4Getsockname, progs.AttachCgroupInet6Getsockname, progs.AttachCgroupUnixGetsockname:
		return 1, 1
	}
	return 0, 1
}

// TestOracleSockAddrReturnRange loads, for every hook, programs that return
// the constants 0 to 4 and -1, and compares the set of accepted ones with
// the range of the verifier: the rule per release for the value a cgroup sock
// or sock_addr program may return.
func TestOracleSockAddrReturnRange(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	for _, ht := range sockHookTypes() {
		t.Run(ht.name, func(t *testing.T) {
			if ok, errno := sockKernelLoads(t, ht, []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 1), ebpf.Exit()}); !ok {
				t.Skipf("kernel %v cannot load a %s program: %v", k, ht.name, errno)
			}
			lo, hi := expectedSockReturnRange(ht, k)
			var accepted []int32
			for _, ret := range []int32{-1, 0, 1, 2, 3, 4} {
				if ok, _ := sockKernelLoads(t, ht, []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, ret), ebpf.Exit()}); ok {
					accepted = append(accepted, ret)
				}
			}
			var want []int32
			for _, ret := range []int32{-1, 0, 1, 2, 3, 4} {
				if ret >= lo && ret <= hi {
					want = append(want, ret)
				}
			}
			if !slices.Equal(accepted, want) {
				t.Errorf("kernel %v accepts the return values %v, the verifier's range is %d to %d", k, accepted, lo, hi)
			}
		})
	}
}
