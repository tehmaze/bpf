package bpfpolicy

import (
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
)

// Helper IDs of the probe read family.
const (
	helperProbeRead          = 4
	helperProbeReadStr       = 45
	helperProbeReadUser      = 112
	helperProbeReadKernel    = 113
	helperProbeReadUserStr   = 114
	helperProbeReadKernelStr = 115

	eFAULT = 14
)

// registerProbeReads replaces the probe read helpers by ones that also read
// memory of the program itself: its stack, map values and context. The
// kernel reads those like any other kernel memory, and Tetragon's programs
// rely on it (they read a function argument back from a stack slot through
// bpf_probe_read). The default helpers read only the modelled kernel and
// user memory.
//
// Gap in ebpf (helpers 4, 45, 112-115 read only Env.Kernel and Env.User):
// drop this once they fall back to the VM's own regions.
func registerProbeReads(h *ebpf.HelperSet) {
	read := func(spaces func(*ctx.Env) []*ctx.Memory, str bool) ebpf.HelperFunc {
		return func(c *ebpf.Call) (uint64, error) {
			size := uint64(uint32(c.R2))
			if size == 0 {
				return 0, nil
			}
			dst, err := c.WritableBytes(c.R1, size)
			if err != nil {
				return 0, err
			}
			for _, m := range spaces(c.Env()) {
				if m == nil {
					continue
				}
				if str {
					if n, err := m.ReadString(dst, c.R3); err == nil {
						return uint64(n), nil
					}
				} else if m.Read(dst, c.R3) == nil {
					return 0, nil
				}
			}
			if str {
				if b, err := c.CString(c.R3, size-1); err == nil {
					n := copy(dst, b)
					clear(dst[n:])
					if n < len(dst) {
						dst[n] = 0
					}
					return uint64(n + 1), nil
				}
			} else if b, err := c.Bytes(c.R3, size); err == nil {
				copy(dst, b)
				return 0, nil
			}
			clear(dst)
			return ^uint64(eFAULT - 1), nil
		}
	}
	kernel := func(e *ctx.Env) []*ctx.Memory { return []*ctx.Memory{e.Kernel} }
	user := func(e *ctx.Env) []*ctx.Memory { return []*ctx.Memory{e.User} }
	compat := func(e *ctx.Env) []*ctx.Memory { return []*ctx.Memory{e.Kernel, e.User} }
	h.Register(helperProbeRead, read(compat, false))
	h.Register(helperProbeReadStr, read(compat, true))
	h.Register(helperProbeReadUser, read(user, false))
	h.Register(helperProbeReadKernel, read(kernel, false))
	h.Register(helperProbeReadUserStr, read(user, true))
	h.Register(helperProbeReadKernelStr, read(kernel, true))
}
