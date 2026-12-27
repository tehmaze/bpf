package ebpf

import (
	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// Helper IDs of the tracing helpers in helpers_trace.go, matching enum
// bpf_func_id in the Linux UAPI.
const (
	// HelperProbeRead is bpf_probe_read(dst, size, unsafe_ptr).
	HelperProbeRead int32 = 4

	// HelperGetCurrentUIDGID is bpf_get_current_uid_gid().
	HelperGetCurrentUIDGID int32 = 15

	// HelperGetCurrentComm is bpf_get_current_comm(buf, size).
	HelperGetCurrentComm int32 = 16

	// HelperGetCurrentTask is bpf_get_current_task().
	HelperGetCurrentTask int32 = 35

	// HelperProbeReadStr is bpf_probe_read_str(dst, size, unsafe_ptr).
	HelperProbeReadStr int32 = 45

	// HelperOverrideReturn is bpf_override_return(regs, rc).
	HelperOverrideReturn int32 = 58

	// HelperGetCurrentCgroupID is bpf_get_current_cgroup_id().
	HelperGetCurrentCgroupID int32 = 80

	// HelperSendSignal is bpf_send_signal(sig).
	HelperSendSignal int32 = 109

	// HelperProbeReadUser is bpf_probe_read_user(dst, size, unsafe_ptr).
	HelperProbeReadUser int32 = 112

	// HelperProbeReadKernel is bpf_probe_read_kernel(dst, size, unsafe_ptr).
	HelperProbeReadKernel int32 = 113

	// HelperProbeReadUserStr is bpf_probe_read_user_str(dst, size,
	// unsafe_ptr).
	HelperProbeReadUserStr int32 = 114

	// HelperProbeReadKernelStr is bpf_probe_read_kernel_str(dst, size,
	// unsafe_ptr).
	HelperProbeReadKernelStr int32 = 115

	// HelperSendSignalThread is bpf_send_signal_thread(sig).
	HelperSendSignalThread int32 = 117

	// HelperJiffies64 is bpf_jiffies64().
	HelperJiffies64 int32 = 118

	// HelperGetNSCurrentPidTgid is bpf_get_ns_current_pid_tgid(dev, ino,
	// nsdata, size).
	HelperGetNSCurrentPidTgid int32 = 120

	// HelperKtimeGetBootNS is bpf_ktime_get_boot_ns().
	HelperKtimeGetBootNS int32 = 125

	// HelperCopyFromUser is bpf_copy_from_user(dst, size, user_ptr).
	HelperCopyFromUser int32 = 148

	// HelperGetFuncIP is bpf_get_func_ip(ctx).
	HelperGetFuncIP int32 = 173

	// HelperGetAttachCookie is bpf_get_attach_cookie(ctx).
	HelperGetAttachCookie int32 = 174
)

const (
	// maxSignal is _NSIG, the highest signal number valid_signal accepts.
	maxSignal = 64

	// jiffyNS is the length of a jiffy at HZ=250, the default of most
	// distribution kernels.
	jiffyNS = 1_000_000_000 / 250

	// commLen is TASK_COMM_LEN.
	commLen = 16
)

func init() {
	registrars = append(registrars, registerTraceHelpers)

	memArgs := [5]ArgKind{ArgPtrToUninitMem, ArgConstSizeOrZero, ArgAnything}
	addProtos(
		HelperProto{ID: HelperProbeRead, Name: "probe_read", GPLOnly: true, Args: memArgs},
		HelperProto{ID: HelperProbeReadStr, Name: "probe_read_str", GPLOnly: true, Args: memArgs},
		HelperProto{ID: HelperProbeReadUser, Name: "probe_read_user", GPLOnly: true, Args: memArgs},
		HelperProto{ID: HelperProbeReadKernel, Name: "probe_read_kernel", GPLOnly: true, Args: memArgs},
		HelperProto{ID: HelperProbeReadUserStr, Name: "probe_read_user_str", GPLOnly: true, Args: memArgs},
		HelperProto{ID: HelperProbeReadKernelStr, Name: "probe_read_kernel_str", GPLOnly: true, Args: memArgs},
		HelperProto{ID: HelperCopyFromUser, Name: "copy_from_user", Args: memArgs},
		HelperProto{ID: HelperGetCurrentTask, Name: "get_current_task", GPLOnly: true},
		HelperProto{ID: HelperGetCurrentUIDGID, Name: "get_current_uid_gid"},
		HelperProto{ID: HelperGetCurrentComm, Name: "get_current_comm", Args: [5]ArgKind{ArgPtrToUninitMem, ArgConstSize}},
		HelperProto{ID: HelperGetCurrentCgroupID, Name: "get_current_cgroup_id"},
		HelperProto{ID: HelperKtimeGetBootNS, Name: "ktime_get_boot_ns"},
		HelperProto{ID: HelperJiffies64, Name: "jiffies64"},
		HelperProto{ID: HelperGetFuncIP, Name: "get_func_ip", Args: [5]ArgKind{ArgPtrToCtx}},
		HelperProto{ID: HelperGetAttachCookie, Name: "get_attach_cookie", Args: [5]ArgKind{ArgPtrToCtx}},
		HelperProto{ID: HelperSendSignal, Name: "send_signal", Args: [5]ArgKind{ArgAnything}},
		HelperProto{ID: HelperSendSignalThread, Name: "send_signal_thread", Args: [5]ArgKind{ArgAnything}},
		HelperProto{ID: HelperOverrideReturn, Name: "override_return", GPLOnly: true, Args: [5]ArgKind{ArgPtrToCtx, ArgAnything}},
		HelperProto{ID: HelperGetNSCurrentPidTgid, Name: "get_ns_current_pid_tgid", Args: [5]ArgKind{ArgAnything, ArgAnything, ArgPtrToUninitMem, ArgConstSize}},
	)
}

// registerTraceHelpers installs the tracing helpers into a default set.
// They read the world from [ctx.Env]; with the zero Env the ID helpers
// return 0, the memory helpers fault and the clocks use the set's clock.
//
// Kernel behaviour that the helpers follow:
//
//	 4 bpf_probe_read          0, or -EFAULT with dst zeroed
//	45 bpf_probe_read_str      length including the NUL, or -EFAULT
//	112 bpf_probe_read_user    as 4, from Env.User only (Linux 5.5)
//	113 bpf_probe_read_kernel  as 4, from the VM's memory, then Env.Kernel (5.5)
//	114 bpf_probe_read_user_str    as 45, from Env.User (5.5)
//	115 bpf_probe_read_kernel_str  as 45, from the VM's memory, then Env.Kernel (5.5)
//	148 bpf_copy_from_user     as 112, for sleepable programs (5.10)
//
// A size of 0 reads nothing and returns 0 for all of them. The _str helpers
// copy at most size-1 bytes, add a NUL and return the number of bytes
// written including it, size for a string that was cut. The kernel-memory
// forms do not pad dst; the user-memory forms zero the rest of the word that
// holds the NUL and return 0 for an empty string on 6.12 and older (see
// userStrTail).
// A fault zeroes all size bytes of dst. The unsuffixed 4 and 45 are the
// compat helpers of Linux 5.5 and later: on the split address spaces of
// x86_64 and arm64 they read kernel or user memory by the address, which
// here means kernel memory first and, if that faults, user memory.
//
// In the kernel the program's own stack, map values and context are kernel
// memory, so 4, 45, 113 and 115 first resolve the address in the VM's
// regions: the stack, map values, the packet and the context, and only then
// in Env.Kernel. A string that runs to the end of a VM region is cut there.
// The context is read as raw bytes through [ctx.Context.Load], without the
// verifier's access rules, over the first Size bytes of a Direct layout
// (pt_regs, tracepoint records, raw tracepoint arguments; the Floor that
// keeps programs off a tracepoint's common header does not apply to raw
// memory); a context with another layout, or a range past Size, faults. The
// user-side helpers 112, 114 and copy_from_user never see the VM's regions:
// on x86_64 and arm64 they are kernel addresses, which probe_read_user
// refuses with -EFAULT.
// copy_from_user is only available to sleepable programs; the interpreter
// leaves that check to the verifier.
//
//	35 bpf_get_current_task    Task.Addr
//	14 bpf_get_current_pid_tgid  tgid<<32 | pid
//	15 bpf_get_current_uid_gid   gid<<32 | uid
//	16 bpf_get_current_comm    comm, NUL-terminated and zero-padded to size,
//	                           cut to size-1 bytes plus NUL; 0, or -EINVAL
//	                           for a size of 0 (which the verifier refuses)
//	80 bpf_get_current_cgroup_id  Task.CgroupID
//	8  bpf_get_smp_processor_id   Env.CPU
//	5, 125 bpf_ktime_get_ns, bpf_ktime_get_boot_ns  Env.Now, else the
//	                           set's clock; there is no suspend time to tell
//	                           the two apart
//	118 bpf_jiffies64          the clock divided by a jiffy of 4ms (HZ=250);
//	                           the kernel adds a boot-time offset
//	120 bpf_get_ns_current_pid_tgid  fills struct bpf_pidns_info {pid, tgid}
//	                           from Task.NSPID and NSTGID (PID and TGID when
//	                           both are 0): 0, -EINVAL for a size other than
//	                           8 or a dev above 32 bits, -ENOENT when dev and
//	                           ino are not Task.NSDev and NSIno; nsdata is
//	                           zeroed on error
//	173 bpf_get_func_ip        the instruction pointer of a [ctx.Regs]
//	                           context, else 0. The kernel returns the
//	                           address of the probed function, which is what
//	                           a kprobe on x86_64 has in pt_regs.ip
//	174 bpf_get_attach_cookie  Env.AttachCookie
//	109, 117 bpf_send_signal, bpf_send_signal_thread  0 after reporting an
//	                           action to Env.OnAction; -EINVAL above signal
//	                           64
//	58 bpf_override_return     0 after reporting an action to Env.OnAction
//	                           and setting the return register of a
//	                           [ctx.Regs] context; the kernel also moves the
//	                           instruction pointer to a function that
//	                           returns at once
//
// Not implemented: bpf_task_pt_regs (175) and
// bpf_get_current_ancestor_cgroup_id (123). The stack helpers are in
// helpers_stack.go, bpf_copy_from_user_task in helpers_task_trace.go and
// bpf_perf_event_output in helpers_ringbuf.go.
func registerTraceHelpers(h *HelperSet, cfg *helperConfig) {
	now := func(c *Call) uint64 {
		if f := c.Env().Now; f != nil {
			return f()
		}
		return cfg.clock()
	}
	task := func(c *Call) ctx.Task {
		if t := c.Env().Task; t != nil {
			return *t
		}
		return ctx.Task{}
	}

	h.Register(HelperKtimeGetNS, func(c *Call) (uint64, error) { return now(c), nil })
	h.Register(HelperKtimeGetBootNS, func(c *Call) (uint64, error) { return now(c), nil })
	h.Register(HelperJiffies64, func(c *Call) (uint64, error) { return now(c) / jiffyNS, nil })
	h.Register(HelperGetSMPProcessorID, func(c *Call) (uint64, error) { return uint64(c.CPU()), nil })
	h.Register(HelperGetCurrentPidTgid, func(c *Call) (uint64, error) {
		t := task(c)
		return uint64(t.TGID)<<32 | uint64(t.PID), nil
	})
	h.Register(HelperGetCurrentUIDGID, func(c *Call) (uint64, error) {
		t := task(c)
		return uint64(t.GID)<<32 | uint64(t.UID), nil
	})
	h.Register(HelperGetCurrentCgroupID, func(c *Call) (uint64, error) { return task(c).CgroupID, nil })
	h.Register(HelperGetCurrentTask, func(c *Call) (uint64, error) { return task(c).Addr, nil })
	h.Register(HelperGetCurrentComm, helperGetCurrentComm)
	h.Register(HelperGetNSCurrentPidTgid, helperGetNSCurrentPidTgid)
	h.Register(HelperGetAttachCookie, func(c *Call) (uint64, error) { return c.Env().AttachCookie, nil })
	h.Register(HelperGetFuncIP, func(c *Call) (uint64, error) {
		if r, ok := c.Context().(*ctx.Regs); ok {
			return r.IP(), nil
		}
		return 0, nil
	})

	h.Register(HelperProbeRead, func(c *Call) (uint64, error) { return probeRead(c, probeCompat) })
	h.Register(HelperProbeReadStr, func(c *Call) (uint64, error) { return probeReadStr(c, probeCompat) })
	h.Register(HelperProbeReadUser, func(c *Call) (uint64, error) { return probeRead(c, probeUser) })
	h.Register(HelperProbeReadKernel, func(c *Call) (uint64, error) { return probeRead(c, probeKernel) })
	h.Register(HelperProbeReadUserStr, func(c *Call) (uint64, error) { return probeReadStr(c, probeUser) })
	h.Register(HelperProbeReadKernelStr, func(c *Call) (uint64, error) { return probeReadStr(c, probeKernel) })
	h.Register(HelperCopyFromUser, func(c *Call) (uint64, error) { return probeRead(c, probeUser) })

	h.Register(HelperSendSignal, func(c *Call) (uint64, error) { return sendSignal(c, ctx.ActionSendSignal) })
	h.Register(HelperSendSignalThread, func(c *Call) (uint64, error) { return sendSignal(c, ctx.ActionSendSignalThread) })
	h.Register(HelperOverrideReturn, helperOverrideReturn)
}

// memSpaces picks the address spaces a probe_read helper reads, in order.
type memSpaces func(*ctx.Env) []*ctx.Memory

func userMem(e *ctx.Env) []*ctx.Memory   { return []*ctx.Memory{e.User} }
func kernelMem(e *ctx.Env) []*ctx.Memory { return []*ctx.Memory{e.Kernel} }
func compatMem(e *ctx.Env) []*ctx.Memory { return []*ctx.Memory{e.Kernel, e.User} }

// probeSrc says where a probe_read helper reads: vm for the VM's own regions
// first, then spaces in order. kernelOnly marks probe_read_kernel and
// probe_read_kernel_str, which refuse user-half addresses (see probeFault).
type probeSrc struct {
	vm         bool
	kernelOnly bool
	spaces     memSpaces
}

var (
	probeUser   = probeSrc{spaces: userMem}
	probeKernel = probeSrc{vm: true, kernelOnly: true, spaces: kernelMem}
	probeCompat = probeSrc{vm: true, spaces: compatMem}
)

// probeRead implements bpf_probe_read and its _user, _kernel and
// copy_from_user relatives: r1 destination, r2 size, r3 source address, read
// from the places src names.
func probeRead(c *Call, src probeSrc) (uint64, error) {
	size := uint64(uint32(c.R2))
	if size == 0 {
		return 0, nil
	}
	dst, err := c.WritableBytes(c.R1, size)
	if err != nil {
		return 0, err
	}
	if probeFetch(c, dst, c.R3, src) {
		return 0, nil
	}
	clear(dst)
	return negErrno(c.probeFault(src, c.R3)), nil
}

// probeFetch reads len(dst) bytes at addr from the places src names and
// reports whether it found them. dst may be partly written when it did not.
func probeFetch(c *Call, dst []byte, addr uint64, src probeSrc) bool {
	if src.vm && c.readVM(dst, addr) {
		return true
	}
	for _, m := range src.spaces(c.Env()) {
		if m.Read(dst, addr) == nil {
			return true
		}
	}
	return false
}

// probeReadStr implements the _str variants of probeRead.
func probeReadStr(c *Call, src probeSrc) (uint64, error) {
	size := uint64(uint32(c.R2))
	if size == 0 {
		return 0, nil
	}
	dst, err := c.WritableBytes(c.R1, size)
	if err != nil {
		return 0, err
	}
	if n, ok := probeFetchStr(c, dst, c.R3, src); ok {
		return uint64(n), nil
	}
	clear(dst)
	return negErrno(c.probeFault(src, c.R3)), nil
}

// probeFetchStr reads the string at addr into dst from the places src names,
// and returns the length that the helper reports, with true, or false when it
// found none.
func probeFetchStr(c *Call, dst []byte, addr uint64, src probeSrc) (int, bool) {
	if src.vm {
		if n, ok := c.readVMString(dst, addr); ok {
			return n, true
		}
	}
	for _, m := range src.spaces(c.Env()) {
		if n, err := m.ReadString(dst, addr); err == nil {
			if m != nil && m == c.Env().User && m != c.Env().Kernel {
				n = c.userStrTail(dst, n, addr, m)
			}
			return n, true
		}
	}
	return 0, false
}

// emptyUserStrNewest is the first release measured to return 1 for an empty
// string read from user memory again; 5.10 to 6.12 return 0.
var emptyUserStrNewest = bpf.KernelVersion{Major: 6, Minor: 18}

// userStrWordsSince is the release from which user strings are read as
// userStrTail describes, the one that added the _user_str helper. 5.4 and
// older were measured to read them as kernel memory, 5.10 and newer not; the
// releases between are not measured.
var userStrWordsSince = bpf.KernelVersion{Major: 5, Minor: 5}

// userStrTail applies what the helpers do differently on user memory, as
// measured on Linux 4.19 to 7.3: n is the count that ReadString returned, including the NUL, for
// the string at addr, and the result is what the helper returns.
//
//   - With room for a whole word (size 8 or more), the copy goes a word of
//     eight source bytes at a time and zeroes what follows the NUL up to the
//     end of that word, so a string whose terminator ends in an eight byte
//     aligned word has its destination zeroed to the end of the word
//     ("" and size 16 gives 8 zero bytes, "ab" gives 61 62 and 6 zeroes).
//     The kernel-memory helpers do not pad. Measured with sources at
//     addresses that are a multiple of 8; with 1 or 2 bytes of room nothing
//     is padded.
//   - An empty string returns 0 instead of 1 on 5.10 to 6.12 (the NUL is
//     still written), and 1 from 6.18.
//   - On 4.19 and 5.4 there is no difference: nothing is padded, and an
//     empty string returns 1.
func (c *Call) userStrTail(dst []byte, n int, addr uint64, m *ctx.Memory) int {
	if kver := c.m.vm.kver; !kver.IsZero() && !kver.AtLeast(userStrWordsSince) {
		return n
	}
	if size := uint64(len(dst)); size >= 8 {
		last := addr + uint64(n-1)
		if end := (last&^7 + 8) - addr; end <= size && end > uint64(n) {
			clear(dst[n:end])
		}
	}
	var first [1]byte
	empty := m.Read(first[:], addr) == nil && first[0] == 0
	if empty && !c.m.vm.kver.IsZero() && !c.m.vm.kver.AtLeast(emptyUserStrNewest) {
		return 0
	}
	return n
}

// userSpaceEnd is the end of the x86_64 user half of the address space.
const userSpaceEnd = 1 << 47

// probeFault returns the errno of a failed probe read of c.R3. The
// kernel-only helpers (probe_read_kernel and probe_read_kernel_str) refuse
// an address in the user half, NULL included, with -ERANGE before trying to
// read it; every other failure is -EFAULT. The VM's own regions count as
// kernel memory. Observed on Linux 5.10 to 7.3, the kernels whose test runs
// reach these helpers.
func (c *Call) probeFault(src probeSrc, addr uint64) int {
	if !src.kernelOnly || addr >= userSpaceEnd {
		return eFAULT
	}
	if id := addr >> 32; id != 0 && id < uint64(len(c.m.regions)) {
		return eFAULT
	}
	return eRANGE
}

// readVM copies len(dst) bytes at addr out of the VM's regions or, for the
// context region of a typed run, out of the context. It reports false, with
// dst untouched, when the range is not in one.
func (c *Call) readVM(dst []byte, addr uint64) bool {
	m := c.m
	if addr>>32 == regionCtx && m.ctx != nil {
		return m.ctxRead(dst, uint32(addr))
	}
	b := m.access(addr, uint64(len(dst)), false)
	if b == nil {
		// The probe helpers take any address, so the flag that keeps a
		// program from loading a map value does not stop them. Only a
		// write-only value passes this check and not the one above.
		b = m.access(addr, uint64(len(dst)), true)
	}
	if b == nil {
		return false
	}
	copy(dst, b)
	return true
}

// readVMString is readVM for the _str helpers: it copies at most len(dst)-1
// bytes up to a NUL and returns the count including the NUL. A string that
// reaches the end of its region is cut there.
func (c *Call) readVMString(dst []byte, addr uint64) (int, bool) {
	m := c.m
	room := len(dst) - 1
	if addr>>32 == regionCtx && m.ctx != nil {
		var one [1]byte
		n := 0
		for ; n < room; n++ {
			if !m.ctxRead(one[:], uint32(addr)+uint32(n)) {
				if n == 0 {
					return 0, false
				}
				break
			}
			if one[0] == 0 {
				break
			}
			dst[n] = one[0]
		}
		dst[n] = 0
		return n + 1, true
	}
	id := addr >> 32
	if id == 0 || id >= uint64(len(m.regions)) {
		return 0, false
	}
	buf := m.regions[id].buf
	off := uint64(uint32(addr))
	if off >= uint64(len(buf)) {
		return 0, false
	}
	buf = buf[off:]
	n := 0
	for n < room && n < len(buf) && buf[n] != 0 {
		dst[n] = buf[n]
		n++
	}
	dst[n] = 0
	return n + 1, true
}

// ctxRead copies len(dst) raw bytes at off of the typed context into dst. It
// is the memory view that the kernel's probe_read has of a context pointer: no
// verifier rules, only the Size of a Direct layout, or the trampoline frame
// of a [ctx.Tracing] (see [ctx.Tracing.ReadFrame]). Anything else fails.
func (m *machine) ctxRead(dst []byte, off uint32) bool {
	if f, ok := m.ctx.(interface{ ReadFrame([]byte, uint32) bool }); ok {
		return f.ReadFrame(dst, off)
	}
	l := m.layout
	if l == nil || !l.Direct || len(dst) == 0 {
		return false
	}
	end := uint64(off) + uint64(len(dst))
	if end > uint64(l.Size) {
		return false
	}
	out := make([]byte, 0, len(dst))
	for pos := off; uint64(pos) < end; {
		size := uint32(8)
		for size > 1 && (pos%size != 0 || uint64(pos)+uint64(size) > end) {
			size >>= 1
		}
		v, err := m.ctx.Load(pos, size)
		if err != nil {
			return false
		}
		for i := uint32(0); i < size; i++ {
			out = append(out, byte(v.V>>(8*i)))
		}
		pos += size
	}
	copy(dst, out)
	return true
}

// helperGetCurrentComm implements bpf_get_current_comm(buf, size).
func helperGetCurrentComm(c *Call) (uint64, error) {
	size := uint64(uint32(c.R2))
	if size == 0 {
		return negErrno(eINVAL), nil
	}
	buf, err := c.WritableBytes(c.R1, size)
	if err != nil {
		return 0, err
	}
	clear(buf)
	if t := c.Env().Task; t != nil {
		comm := t.Comm
		if len(comm) > commLen-1 {
			comm = comm[:commLen-1]
		}
		copy(buf[:len(buf)-1], comm)
	}
	return 0, nil
}

// helperGetNSCurrentPidTgid implements bpf_get_ns_current_pid_tgid(dev, ino,
// nsdata, size).
func helperGetNSCurrentPidTgid(c *Call) (uint64, error) {
	dev, ino, size := c.R1, c.R2, uint64(uint32(c.R4))
	out, err := c.WritableBytes(c.R3, size)
	if err != nil {
		return 0, err
	}
	clear(out)
	t := c.Env().Task
	switch {
	case size != 8 || dev>>32 != 0 || t == nil:
		return negErrno(eINVAL), nil
	case dev != t.NSDev || ino != t.NSIno:
		return negErrno(eNOENT), nil
	}
	pid, tgid := t.NSPID, t.NSTGID
	if pid == 0 && tgid == 0 {
		pid, tgid = t.PID, t.TGID
	}
	putU32(out, pid)
	putU32(out[4:], tgid)
	return 0, nil
}

func putU32(b []byte, v uint32) {
	b[0], b[1], b[2], b[3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
}

func sendSignal(c *Call, kind ctx.ActionKind) (uint64, error) {
	sig := uint64(uint32(c.R1))
	if sig > maxSignal {
		return negErrno(eINVAL), nil
	}
	if f := c.Env().OnAction; f != nil {
		f(ctx.Action{Kind: kind, Value: int64(sig)})
	}
	return 0, nil
}

func helperOverrideReturn(c *Call) (uint64, error) {
	if f := c.Env().OnAction; f != nil {
		f(ctx.Action{Kind: ctx.ActionOverrideReturn, Value: int64(c.R2)})
	}
	if r, ok := c.Context().(*ctx.Regs); ok {
		r.SetReturn(c.R2)
	}
	return 0, nil
}
