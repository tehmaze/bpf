//go:build linux && (amd64 || arm64)

package workload

// sysCall is a system call the helper makes, named as it is reported. The
// calls that exist on every architecture are made directly; unlink, open and
// dup2 differ by architecture and come from sys_amd64.go and sys_arm64.go.
type sysCall struct {
	name string
	trap uintptr
	args []uintptr
}

// do makes the call through sys, which records it, and returns sys's result.
func (c sysCall) do(sys func(name string, trap uintptr, a ...uintptr) int64) int64 {
	return sys(c.name, c.trap, c.args...)
}
