# netprog fixtures

Six small network programs, built by clang from the C files in `src/`. Unlike
the fixtures in `../xdp`, they take the real contexts: `struct xdp_md` for XDP
and `struct __sk_buff` for tc and socket filters. They exist for two tests:

* `ebpf/object/netprog_test.go` runs them in the interpreter over every frame
  of `testdata/pcap` and compares each result and the final map contents with
  a model written in Go. No kernel is needed.
* `internal/harness/loadcheck/netprog_differential_linux_test.go` (`TestOracleNetprog`) runs the
  same objects in a kernel with `BPF_PROG_TEST_RUN` and in the interpreter and
  compares them frame by frame.

The `.o` files are committed and tests read them directly; clang is only
needed to rebuild them. `netprog.h` holds the few uapi structures and numbers
the programs need. It is written for this repository, not copied from kernel
or libbpf headers.

## Build

```sh
./gen.sh
```

`gen.sh` runs `clang -target bpfel -mcpu=v2 -O2 -g` on each source, with paths
remapped, so two runs give identical files. Set `BPF_CC` to use another clang.
`-mcpu=v2` keeps the code loadable on Linux 4.19: no 32-bit jumps, no atomics
beyond the old `xadd`, no loops. Maps are legacy `struct bpf_map_def` entries
in section `maps`, so the objects need no BTF map support.

Toolchain of the committed files: Homebrew clang 23.1.5.

## Programs

Several programs share a file and an object. A program is named by its
function; its section is `xdp`, `tc` or `socket`.

| object | program | exercises |
|---|---|---|
| `xdp_parse.o` | `xdp_parse` | bounds checks against `data_end`, array and hash maps, atomic add |
| `xdp_rewrite.o` | `xdp_ttl_diff`, `xdp_ttl_manual` | packet writes, `bpf_csum_diff`, `XDP_TX` |
| `xdp_encap.o` | `xdp_push`, `xdp_roundtrip` | `bpf_xdp_adjust_meta`, `bpf_xdp_adjust_head`, reloading the packet pointers |
| `xdp_tail.o` | `xdp_tail_shrink`, `xdp_tail_grow`, `xdp_tail_grow_raw` | `bpf_xdp_adjust_tail`, helper errno values |
| `tc_classify.o` | `tc_classify` | `__sk_buff` fields, `bpf_skb_load_bytes`, `bpf_skb_store_bytes`, writes to `mark` and `priority`, per-CPU array |
| `socket_filter.o` | `socket_filter` | `bpf_skb_load_bytes` in a socket filter, a return value that is a length |

All maps hold u64 values. Array keys are little-endian u32.

### xdp_parse

Parses Ethernet, at most one 802.1Q tag, then IPv4 or IPv6, then the first
bytes of UDP. Returns `XDP_DROP` for UDP with destination port 53 and
`XDP_PASS` for everything else.

An IPv4 header counts only if it is complete: version 4, IHL at least 5 and
all IHL * 4 bytes captured. An IPv6 header counts if its 40 bytes are
captured and the version is 6. Extension headers are not walked: the next
header is taken as is. A later IPv4 fragment (fragment offset not 0) is
counted by its protocol but never dropped. UDP needs its 8 header bytes
captured for the rule to apply.

`proto_count` (array, 16 entries):

| index | counts |
|---|---|
| 0 | every frame |
| 1 | frames with an 802.1Q tag |
| 2 | complete IPv4 headers |
| 3 | complete IPv6 headers |
| 4 | everything else, including truncated headers |
| 5 | TCP |
| 6 | UDP |
| 7 | ICMP and ICMPv6 |
| 8 | frames dropped by the rule |

`src_count` (hash, key = IPv4 source address as in the packet, 64 entries)
counts IPv4 packets per source.

### xdp_ttl_diff and xdp_ttl_manual

Swap the Ethernet addresses, decrement the IPv4 TTL or the IPv6 hop limit and
return `XDP_TX`. A TTL or hop limit of 1 or less returns `XDP_DROP`. A frame
that is neither IPv4 nor IPv6 (including a tagged frame) or whose header is
not fully captured passes unchanged.

The IPv4 checksum is updated incrementally as RFC 1624 equation 3 gives it,
HC' = ~(~HC + ~m + m'), where m is the 16-bit word holding TTL and protocol.
`xdp_ttl_diff` gets the sum from `bpf_csum_diff`, `xdp_ttl_manual` computes it
with 16-bit arithmetic. Both leave identical frames.

`frames[0]` counts the frames sent back.

### xdp_push and xdp_roundtrip

Both call `bpf_xdp_adjust_meta(-4)` and store a mark, `len * 3 + 1`, in the new
metadata area, then call `bpf_xdp_adjust_head(-8)` and write an 8-byte tag in
front of the frame: the bytes `NPG1`, the original length and `0x8000 | (len &
0xff)`, both little-endian u16.

`xdp_push` stops there and returns `XDP_TX`. Its packet out is the mark, the
tag and the frame (from Linux 5.15, where the output starts at `data_meta`).

`xdp_roundtrip` then pops the tag with `bpf_xdp_adjust_head(+8)`, reloads
`data_meta` and checks that the mark survived the two head moves. It returns
`XDP_PASS` if it did and `XDP_ABORTED` if not.

`rcs` (array, 4 entries) holds the result of the `adjust_meta` call, the push,
the pop, and the mark that was stored (`xdp_push`) or read back
(`xdp_roundtrip`). A negative result is stored as a 64-bit two's complement
number, so -22 reads as 2^64 - 22. Each run overwrites the entries it writes
and leaves the others alone.

### xdp_tail_shrink, xdp_tail_grow and xdp_tail_grow_raw

`xdp_tail_shrink` cuts a frame longer than 60 bytes to 60 with
`bpf_xdp_adjust_tail`, then asks for a cut of the whole remaining frame,
which the helper refuses with -EINVAL. `xdp_tail_grow` appends 48 bytes and,
if the helper agreed, fills them with 0xa5. `xdp_tail_grow_raw` appends
48 bytes and leaves them as the kernel provides them. Kernels before 5.10
cannot grow a frame, so on them the first result is -EINVAL. All three
return `XDP_PASS`.

`res` (array, 4 entries): the first helper result, the length after it, the
second result (`xdp_tail_shrink` only) and the final length. Entries that a
run does not write keep the value of an earlier run.

### tc_classify

Reads `len`, `protocol`, `mark`, `priority`, `ifindex`, `ingress_ifindex`,
`data_end - data` and `pkt_type`, finds the protocol and the destination port
with `bpf_skb_load_bytes` (one 802.1Q tag allowed), and classifies: 0 TCP,
1 UDP, 2 ICMP or ICMPv6, 3 anything else. A frame whose headers cannot be
loaded returns `TC_ACT_OK` before anything else happens.

Otherwise it counts the class, sets `mark` to the old mark with its low 16
bits replaced by `protocol << 8 | class`, sets `priority` to `len`, and for
TCP over IPv4 writes TOS 0x28 with `bpf_skb_store_bytes`. UDP with
destination port 53 returns `TC_ACT_SHOT`, everything else `TC_ACT_OK`.

`class_count` (per-CPU array, 4 entries) counts packets per class. Tests
compare the sum over all CPUs. `seen` (array, 8 entries) holds, in the order
above, the fields read for the latest packet.

The tests give the program a mark of 0x1234abcd and a priority of 7 as
`ctx_in`, so the read-modify-write of `mark` shows in the result.

### socket_filter

A socket filter sees the packet from the network header on. It returns how
many bytes to keep: the IP header plus 20 bytes for TCP or 8 bytes for UDP,
ICMP and ICMPv6, at most the packet length. Anything that is not IPv4 or IPv6
or carries another protocol returns 0. `hits[0]` counts the packets kept.

## What the tests expect

The model in `ebpf/object/netprog_test.go` parses each frame with
`encoding/binary` and plain slices, from the rules above. It does not use the
interpreter. Besides the six captures of `testdata/pcap` (44 frames), both
tests run a `synthetic` capture built from their first frames: a TTL of 1, a
TTL of 2, a hop limit of 1, a frame of only an Ethernet header, a 1400-byte
frame and a DNS query inside an 802.1Q tag.

The kernel test needs the fixtures and the captures in the guest. With
`bpf-loadcheck` that means `-data ebpf/testdata/netprog -data testdata/pcap`.

## Licence

The sources are MIT, like the rest of the repository. The object files are
compiler output.
