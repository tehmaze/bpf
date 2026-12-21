// Package ciliumdiff compares the interpreter with the kernel on programs of
// objects that a loader fills at run time, with Cilium's datapath as the
// motivating case.
//
// A scenario is a packet, a program, and the contents of the maps it reads.
// The same scenario runs twice: in the interpreter (package ebpf, through
// ebpf/object) and in a kernel, with BPF_PROG_TEST_RUN. [Compare] then
// reports every difference in the return value, the packet that comes back,
// the skb fields of ctx_out and the contents of every map.
//
// Nothing here knows an object's types. Keys and values are laid out from the
// BTF of the loaded object, by field name, with [Fields.Encode], and read back
// with [Fields.Leaves], so a scenario says "set this field of that map's value"
// and the report names the fields that differ. The BTF comes from the object
// at test time: no type definition, constant table or fixture of the object
// is kept in this repository.
//
// The plans are [ElevenSteps] over IPv4 and [IPv6Steps], which runs the same
// eleven steps over IPv6 addresses and adds the cases that only IPv6 has: a
// neighbour solicitation, an echo request and a segment behind an extension
// header. Both are built from one cast of pods, service, remote pod, node and
// world, so the maps are filled by the same code.
//
// The tests that use a real object are opt-in. They skip unless CILIUM_DIFF is
// 1 and CILIUM_DIFF_DIR names a directory with the built objects; the kernel
// side also needs LOADCHECK_DISPOSABLE_KERNEL=1, which the loadcheck VM runner
// sets, because it loads programs and fills maps.
package ciliumdiff
