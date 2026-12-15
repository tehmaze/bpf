package seccomp

import (
	"fmt"
	"strconv"
)

// errnoNames maps the errno names containers-common accepts in "errno" and
// "defaultErrno" to their Linux values. The values are the generic ones of
// x86, arm, arm64 and riscv; containers-common takes them from the build
// architecture of golang.org/x/sys/unix, which differ on mips, sparc and
// alpha only.
var errnoNames = map[string]uint{
	"EPERM": 1, "ENOENT": 2, "ESRCH": 3, "EIO": 5, "ENXIO": 6, "E2BIG": 7,
	"ENOEXEC": 8, "EBADF": 9, "ECHILD": 10, "EAGAIN": 11, "ENOMEM": 12,
	"EACCES": 13, "EFAULT": 14, "ENOTBLK": 15, "EBUSY": 16, "EEXIST": 17,
	"EXDEV": 18, "ENODEV": 19, "ENOTDIR": 20, "EISDIR": 21, "EINVAL": 22,
	"ENFILE": 23, "EMFILE": 24, "ENOTTY": 25, "ETXTBSY": 26, "EFBIG": 27,
	"ENOSPC": 28, "ESPIPE": 29, "EROFS": 30, "EMLINK": 31, "EPIPE": 32,
	"EDOM": 33, "ERANGE": 34, "EDEADLK": 35, "ENAMETOOLONG": 36, "ENOLCK": 37,
	"ENOSYS": 38, "ENOTEMPTY": 39, "ELOOP": 40, "ENOMSG": 42, "EIDRM": 43,
	"EREMOTE": 66, "EBADMSG": 74, "EOVERFLOW": 75, "EILSEQ": 84, "EUSERS": 87,
	"ENOTSOCK": 88, "EDESTADDRREQ": 89, "EMSGSIZE": 90, "EPROTOTYPE": 91,
	"ENOPROTOOPT": 92, "EPROTONOSUPPORT": 93, "ESOCKTNOSUPPORT": 94,
	"EOPNOTSUPP": 95, "ENOTSUP": 95, "EPFNOSUPPORT": 96, "EAFNOSUPPORT": 97,
	"EADDRINUSE": 98, "EADDRNOTAVAIL": 99, "ENETDOWN": 100, "ENETUNREACH": 101,
	"ENETRESET": 102, "ECONNABORTED": 103, "ECONNRESET": 104, "ENOBUFS": 105,
	"EISCONN": 106, "ENOTCONN": 107, "ESHUTDOWN": 108, "ETOOMANYREFS": 109,
	"ETIMEDOUT": 110, "ECONNREFUSED": 111, "EHOSTDOWN": 112,
	"EHOSTUNREACH": 113, "EALREADY": 114, "EINPROGRESS": 115, "ESTALE": 116,
	"EDQUOT": 122, "ENOMEDIUM": 123, "EMEDIUMTYPE": 124, "ECANCELED": 125,
	"EOWNERDEAD": 130, "ENOTRECOVERABLE": 131,
}

// errnoByValue is the name of each errno value, EOPNOTSUPP (the name libc
// and the kernel use) for the value ENOTSUP shares.
var errnoByValue = func() map[uint]string {
	m := make(map[uint]string, len(errnoNames))
	for n, v := range errnoNames {
		m[v] = n
	}
	m[95] = "EOPNOTSUPP"
	return m
}()

// parseErrno resolves an errno given as decimal text or as a name in
// errnoNames, as containers-common does (strconv.ParseUint, then the table).
func parseErrno(s string) (uint, error) {
	if v, err := strconv.ParseUint(s, 10, 32); err == nil {
		return uint(v), nil
	}
	if v, ok := errnoNames[s]; ok {
		return v, nil
	}
	return 0, fmt.Errorf("unknown errno %s", s)
}
