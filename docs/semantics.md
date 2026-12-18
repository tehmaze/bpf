# Semantics

This table lists behaviour where the kernel or libpcap differs from a naive
implementation or from `golang.org/x/net/bpf`. The x/net column describes what
that package's source does, read from the version in `go.mod`; "-" means it
has no equivalent.

| Behaviour | Kernel / libpcap | This library | x/net/bpf |
|---|---|---|---|
| cBPF load outside the packet | verdict 0, not an error | same (`VM.Run`) | same |
| cBPF division or modulus by zero X | verdict 0 | same | same |
| cBPF division or modulus by constant 0 | rejected at attach | `Validate` rejects | `NewVM` rejects |
| cBPF shift by X | low 5 bits of X | same | Go shift: counts of 32 or more give 0 |
| cBPF shift by constant >= 32 | rejected at attach | `Validate` rejects | not rejected |
| cBPF scratch word read before written | rejected at attach | `Validate` rejects | not checked |
| `LD LEN` of a snap-truncated packet | original wire length (libpcap) | `RunPacket(pkt, wireLen)`; `Run` uses `len(pkt)` | `len(pkt)` only |
| Ancillary loads (`SKF_AD_*`) | all supported | all supported, data from `Metadata` | `ExtLen` only; others rejected |
| `IfIndex` 0 (no device) on IFINDEX/HATYPE load | program ends, verdict is A | same | - |
| `VLAN_TAG_PRESENT` | tests the 32 bits of tag and TPID | 1 if `VLANPresent` or tag or TPID non-zero | - |
| `PktType` | low 3 bits used | same | - |
| `SKF_AD_PAY_OFFSET` | flow dissector | `Metadata.PayloadOffset`, or a small built-in dissector (no tunnels, MPLS, PPPoE) | - |
| seccomp `LD W ABS` | word in target machine byte order | `seccomp.NewFilter(prog, order)`; same | - |
| seccomp `LD LEN` | `sizeof(struct seccomp_data)` = 64 | same | - |
| seccomp ALU `MOD`, `LD H/B ABS`, `LD IND`, `LDX MSH`, ancillary loads | rejected by `seccomp_check_filter` | `seccomp.ValidateFilter` rejects | - |
| eBPF division by zero | result 0 | same | - |
| eBPF modulo by zero | dst unchanged | same | - |
| eBPF signed `INT_MIN / -1` | wraps, no trap | same | - |
| eBPF shift count | masked to operand width | `& 63` (64-bit), `& 31` (32-bit) | - |
| eBPF `LD_ABS`/`LD_IND` out of bounds | program ends with r0 = 0 | same | - |
| eBPF `LD_ABS`/`LD_IND` at `SKF_LL_OFF` / `SKF_NET_OFF` | relative to the link layer / network header | same; the network header needs `ebpf.WithNetworkOffset`, else the load fails | - |
| eBPF helper failure (map ops) | negative errno in r0 | same (`maps.Errno`) | - |
| eBPF tail call failure | r0 = -ENOENT, -E2BIG or -EINVAL, continue | same | - |
| eBPF verifier | type and range tracking, loop bounds | structural only, accepts loops; safety by run-time checks | - |
| eBPF tail calls combined with bpf-to-bpf calls | restricted before Linux 5.10 on x86-64 | allowed; caller frames discarded | - |

In most rows the library matches the kernel. It deviates in three places:
the eBPF verifier and tail calls combined with bpf-to-bpf calls (the last two
rows), and the `PAY_OFFSET` dissector.

One libpcap quirk shows up in the golden files: `not vlan and tcp` matches
nothing, because libpcap applies the VLAN offset shift to the later `tcp`. The
library does what the bytecode says.

## Unknown system calls

`seccomp.CompileOptions.UnknownSyscalls` picks what a number that no rule
mentions gets. With `UnknownSyscallsNotInTable`, every number without an entry
in the syscall table of its architecture fails with `UnknownSyscallErrno`
(ENOSYS by default), whatever `DefaultAction` is. A number that a rule
resolves to counts as an entry. The x86_64 and x32 ABIs are told apart by
`X32SyscallBit`, and each is judged by the table of its own ABI. When the
policy has only one of them, the numbers of the other keep getting
`BadArchAction`. When the policy has x86_64 but not x32, number -1 gets what it
gets without this mode, as in libseccomp.
