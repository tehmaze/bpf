package ebpf

import (
	"fmt"
	"strings"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// Helper IDs of the sysctl helpers in helpers_sysctl.go, matching enum
// bpf_func_id in the Linux UAPI. The kernel offers them to cgroup sysctl
// programs only, from Linux 5.2.
const (
	// HelperSysctlGetName is bpf_sysctl_get_name(ctx, buf, buf_len,
	// flags).
	HelperSysctlGetName int32 = 101

	// HelperSysctlGetCurrentValue is bpf_sysctl_get_current_value(ctx,
	// buf, buf_len).
	HelperSysctlGetCurrentValue int32 = 102

	// HelperSysctlGetNewValue is bpf_sysctl_get_new_value(ctx, buf,
	// buf_len).
	HelperSysctlGetNewValue int32 = 103

	// HelperSysctlSetNewValue is bpf_sysctl_set_new_value(ctx, buf,
	// buf_len).
	HelperSysctlSetNewValue int32 = 104
)

// SysctlBaseName is BPF_F_SYSCTL_BASE_NAME, the flag of bpf_sysctl_get_name
// that asks for the base name ("tcp_mem") instead of the full name
// ("net/ipv4/tcp_mem").
const SysctlBaseName = 1 << 0

// sysctlMaxNew is the longest value that bpf_sysctl_set_new_value takes,
// PAGE_SIZE - 1 bytes.
const sysctlMaxNew = 4095

func init() {
	registrars = append(registrars, registerSysctlHelpers)
	addProtos(
		HelperProto{ID: HelperSysctlGetName, Name: "sysctl_get_name", Args: [5]ArgKind{ArgPtrToCtx, ArgPtrToUninitMem, ArgConstSize, ArgAnything}},
		HelperProto{ID: HelperSysctlGetCurrentValue, Name: "sysctl_get_current_value", Args: [5]ArgKind{ArgPtrToCtx, ArgPtrToUninitMem, ArgConstSize}},
		HelperProto{ID: HelperSysctlGetNewValue, Name: "sysctl_get_new_value", Args: [5]ArgKind{ArgPtrToCtx, ArgPtrToUninitMem, ArgConstSize}},
		HelperProto{ID: HelperSysctlSetNewValue, Name: "sysctl_set_new_value", Args: [5]ArgKind{ArgPtrToCtx, ArgPtrToMem, ArgConstSize}},
	)
}

// registerSysctlHelpers installs the helpers of cgroup sysctl programs into a
// default set. They need a [ctx.Sysctl] context; with any other the run
// fails, as the kernel refuses to load a program of another type that calls
// them.
//
//	101 bpf_sysctl_get_name(ctx, buf, buf_len, flags)  copies the full name
//	    of the sysctl ("net/ipv4/tcp_mem"), or with [SysctlBaseName] the
//	    base name ("tcp_mem"), and a NUL into buf. It returns the length of
//	    the name without the NUL. A buffer that is too small gets the name
//	    truncated and a NUL at its end, and the result is -E2BIG; buf_len 0
//	    writes nothing and gives -E2BIG too. Flag bits other than the base
//	    name flag are ignored (measured on Linux 5.4 to 7.3).
//	102 bpf_sysctl_get_current_value(ctx, buf, buf_len)  copies the whole
//	    current value as /proc/sys presents it, newline included,
//	    whatever file_pos is, followed by a NUL, and returns its length. A
//	    value that fills the buffer without room for the NUL is truncated to
//	    buf_len - 1 bytes and gives -E2BIG. A value that is unavailable
//	    gives -EINVAL and a zeroed buffer.
//	103 bpf_sysctl_get_new_value(ctx, buf, buf_len)  as 102 for the value
//	    being written: the one user space wrote, or the one an earlier
//	    bpf_sysctl_set_new_value stored. For a read it gives -EINVAL and a
//	    zeroed buffer.
//	104 bpf_sysctl_set_new_value(ctx, buf, buf_len)  replaces the value
//	    being written with the buf_len bytes of buf, NULs included, and
//	    returns 0. A read gives -EINVAL, a buf_len above 4095 -E2BIG. The
//	    write goes on at file_pos, so a program replaces the whole value only
//	    when it also sets file_pos to 0.
//
// The semantics follow the helper documentation in include/uapi/linux/bpf.h;
// the oracle test TestOracleSysctl compares them with kernels.
func registerSysctlHelpers(h *HelperSet, _ *helperConfig) {
	h.Register(HelperSysctlGetName, helperSysctlGetName)
	h.Register(HelperSysctlGetCurrentValue, func(c *Call) (uint64, error) {
		s, buf, err := sysctlArgs(c, "sysctl_get_current_value")
		if err != nil {
			return 0, err
		}
		return negOrLen(copySysctlValue(buf, s.Current)), nil
	})
	h.Register(HelperSysctlGetNewValue, func(c *Call) (uint64, error) {
		s, buf, err := sysctlArgs(c, "sysctl_get_new_value")
		if err != nil {
			return 0, err
		}
		if !s.Write {
			return negOrLen(copySysctlValue(buf, nil)), nil
		}
		val, _ := s.NewValue()
		return negOrLen(copySysctlValue(buf, val)), nil
	})
	h.Register(HelperSysctlSetNewValue, func(c *Call) (uint64, error) {
		s, err := sysctlOf(c, "sysctl_set_new_value")
		if err != nil {
			return 0, err
		}
		if !s.Write {
			return negErrno(eINVAL), nil
		}
		if c.R3 > sysctlMaxNew {
			return negErrno(e2BIG), nil
		}
		from, err := c.Bytes(c.R2, c.R3)
		if err != nil {
			return 0, err
		}
		s.SetNewValue(from)
		return 0, nil
	})
}

// sysctlOf returns the sysctl context of a run, or the error of a helper
// that the program type cannot call.
func sysctlOf(c *Call, name string) (*ctx.Sysctl, error) {
	s, ok := c.Context().(*ctx.Sysctl)
	if !ok {
		return nil, fmt.Errorf("%w: bpf_%s needs a cgroup sysctl context", bpf.ErrInvalidProgram, name)
	}
	return s, nil
}

// sysctlArgs returns the context and the output buffer (r2, r3) of a helper.
func sysctlArgs(c *Call, name string) (*ctx.Sysctl, []byte, error) {
	s, err := sysctlOf(c, name)
	if err != nil {
		return nil, nil, err
	}
	buf, err := c.WritableBytes(c.R2, c.R3)
	if err != nil {
		return nil, nil, err
	}
	return s, buf, nil
}

func helperSysctlGetName(c *Call) (uint64, error) {
	s, buf, err := sysctlArgs(c, "sysctl_get_name")
	if err != nil {
		return 0, err
	}
	// The kernel tests the one flag it knows and ignores the other bits.
	name := s.Name
	if c.R4&SysctlBaseName != 0 {
		name = name[strings.LastIndexByte(name, '/')+1:]
	}
	return negOrLen(copySysctlValue(buf, []byte(name))), nil
}

// copySysctlValue copies src into dst as the sysctl helpers do: dst always
// ends in a NUL unless it is empty. It returns the length of src, or a
// negative errno: -E2BIG when src and its NUL do not fit (dst then holds the
// start of src and a NUL), -EINVAL, with dst zeroed, when src is empty.
func copySysctlValue(dst, src []byte) int {
	if len(dst) == 0 {
		return -e2BIG
	}
	if len(src) == 0 {
		clear(dst)
		return -eINVAL
	}
	n := copy(dst, src)
	if len(dst) > len(src) {
		clear(dst[n:])
		return len(src)
	}
	dst[len(dst)-1] = 0
	return -e2BIG
}

// negOrLen converts a helper's int result, a length or a negative errno, to
// the register value.
func negOrLen(n int) uint64 { return uint64(int64(n)) }
