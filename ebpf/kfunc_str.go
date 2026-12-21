package ebpf

import (
	"bytes"
)

func init() {
	kfuncRegistrars = append(kfuncRegistrars, func(s *KfuncSet) {
		s.Register("bpf_strnstr", func(c *Call) (uint64, error) { return kfuncStrSearch(c, false) })
		s.Register("bpf_strncasestr", func(c *Call) (uint64, error) { return kfuncStrSearch(c, true) })
		s.Register("bpf_copy_from_user_str", kfuncCopyFromUserStr)
	})
	strArgs := [5]ArgKind{ArgAnything, ArgAnything, ArgAnything}
	addKfuncProtos(
		KfuncProto{Name: "bpf_strnstr", Args: strArgs},
		KfuncProto{Name: "bpf_strncasestr", Args: strArgs},
		KfuncProto{
			Name:  "bpf_copy_from_user_str",
			Args:  [5]ArgKind{ArgPtrToUninitMem, ArgConstSize, ArgAnything, ArgAnything},
			Flags: KfuncSleepable,
		},
	)
}

// BPF_F_PAD_ZEROS, the one flag of bpf_copy_from_user_str.
const bpfFPadZeros = 1

// maxStrArg is the longest needle that kfuncStrSearch accepts: the kernel's
// XATTR_SIZE_MAX, the bound of its string kfuncs.
const maxStrArg = 65536

// kfuncStrSearch implements bpf_strnstr(s1, s2, len) and, with fold set,
// bpf_strncasestr: the index of the first occurrence of the NUL-terminated
// string s2 in the first len bytes of s1 (cut at a NUL), -ENOENT when there
// is none. An empty s2 is found at index 0. A pointer the program cannot read
// yields -EFAULT, and a string with no NUL in its first 65536 bytes -E2BIG.
// The case folding is ASCII only. The argument order is the kfuncs' BTF
// prototype; the kernel marks both pointers __ign, so the verifier does not
// check them.
func kfuncStrSearch(c *Call, fold bool) (uint64, error) {
	size := min(c.R3, maxStrArg)
	hay, err := c.Bytes(c.R1, size)
	if err != nil {
		// A shorter readable string is fine as long as it ends in a NUL.
		hay, err = c.CString(c.R1, size)
		if err != nil {
			return negErrno(eFAULT), nil
		}
	}
	needle, err := c.CString(c.R2, maxStrArg+1)
	if err != nil {
		return negErrno(eFAULT), nil
	}
	if len(needle) > maxStrArg {
		return negErrno(e2BIG), nil
	}
	if i := bytes.IndexByte(hay, 0); i >= 0 {
		hay = hay[:i]
	}
	if fold {
		hay, needle = lowerASCII(hay), lowerASCII(needle)
	}
	if i := bytes.Index(hay, needle); i >= 0 {
		return uint64(i), nil
	}
	return negErrno(eNOENT), nil
}

// kfuncCopyFromUserStr implements bpf_copy_from_user_str(dst, dst__sz,
// unsafe_ptr, flags): the NUL-terminated string at a user address, from
// Env.User, copied to dst, at most dst__sz-1 bytes and a NUL. It returns the
// number of bytes written including the NUL. With BPF_F_PAD_ZEROS the rest
// of dst is zeroed. Flags other than BPF_F_PAD_ZEROS give -EINVAL, a size of
// 0 gives 0, and a fault gives -EFAULT with dst zeroed.
//
// Unverified: that a fault zeroes dst, and the result for a size of 0.
func kfuncCopyFromUserStr(c *Call) (uint64, error) {
	size := uint64(uint32(c.R2))
	if c.R4&^bpfFPadZeros != 0 {
		return negErrno(eINVAL), nil
	}
	if size == 0 {
		return 0, nil
	}
	dst, err := c.WritableBytes(c.R1, size)
	if err != nil {
		return 0, err
	}
	n, err := c.Env().User.ReadString(dst, c.R3)
	if err != nil {
		clear(dst)
		return negErrno(eFAULT), nil
	}
	if c.R4&bpfFPadZeros != 0 {
		clear(dst[n:])
	}
	return uint64(n), nil
}
