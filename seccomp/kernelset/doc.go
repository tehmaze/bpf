// Package kernelset compiles seccomp filters for a kernel set of package
// kernel.
//
// [Features] makes the [github.com/tehmaze/bpf/seccomp.Features] of a set, for
// example of a distribution kernel profile, to put in
// seccomp.CompileOptions.Features. The filter then follows what that kernel
// has, backports included, rather than what its release number suggests.
//
// Package seccomp does not import package kernel; this package is the one
// place that needs both.
package kernelset
