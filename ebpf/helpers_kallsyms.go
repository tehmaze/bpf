package ebpf

import (
	"bytes"
	"fmt"
)

// HelperKallsymsLookupName is bpf_kallsyms_lookup_name(name, name_sz, flags,
// res), matching enum bpf_func_id in the Linux UAPI. The kernel offers it to
// syscall programs only, from Linux 5.16.
const HelperKallsymsLookupName int32 = 179

func init() {
	registrars = append(registrars, registerKallsymsHelper)
	addProtos(HelperProto{ID: HelperKallsymsLookupName, Name: "kallsyms_lookup_name",
		Args: [5]ArgKind{ArgPtrToMem, ArgConstSizeOrZero, ArgAnything, ArgPtrToLong}})
}

// registerKallsymsHelper installs bpf_kallsyms_lookup_name into a default
// set. The kernel's symbol table is the one of [WithKsyms]; a run that calls
// the helper without one fails with [ErrUnresolvedKsym], since the answer
// would be a guess.
//
//	179 bpf_kallsyms_lookup_name(name, name_sz, flags, res)  stores the
//	    address of the symbol in the 8 bytes at res and returns 0. A symbol
//	    that the table does not have stores 0 and gives -ENOENT. flags other
//	    than 0, a name_sz below 2 and a name whose last byte is not NUL give
//	    -EINVAL and store 0 too. The name ends at its first NUL.
//
// The oracle test TestOracleKallsymsLookupName compares it with kernels.
func registerKallsymsHelper(h *HelperSet, _ *helperConfig) {
	h.Register(HelperKallsymsLookupName, func(c *Call) (uint64, error) {
		name, err := c.Bytes(c.R1, c.R2)
		if err != nil {
			return 0, err
		}
		res, err := c.WritableBytes(c.R4, 8)
		if err != nil {
			return 0, err
		}
		table := c.m.vm.ksyms
		if table == nil {
			return 0, fmt.Errorf("%w: bpf_kallsyms_lookup_name needs the table of WithKsyms", ErrUnresolvedKsym)
		}
		if c.R3 != 0 || len(name) < 2 || name[len(name)-1] != 0 {
			le.PutUint64(res, 0)
			return negErrno(eINVAL), nil
		}
		addr, ok := table[string(name[:bytes.IndexByte(name, 0)])]
		le.PutUint64(res, addr)
		if !ok {
			return negErrno(eNOENT), nil
		}
		return 0, nil
	})
}
