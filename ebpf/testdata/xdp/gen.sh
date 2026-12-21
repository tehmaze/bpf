#!/bin/sh
# Regenerate the xdp fixtures: protocount.o, ipbytes.o, dispatch.o (bpfel,
# -mcpu=v3) and the goldens <prog>__<pcap>.golden. The goldens come from
# tshark field extraction over ../../../testdata/pcap/*.pcap, aggregated with
# awk; no code of ours is involved. See README.md for formats and semantics.
#
# Override with BPF_CC and TSHARK. The output is deterministic.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
src=$here/src
pcaps=$(cd "$here/../../../testdata/pcap" && pwd)
. "$here/../../../scripts/lib/tools.sh"
BPF_CC=${BPF_CC:-$(find_llvm_bin)/clang}
TSHARK=${TSHARK:-$(find_tool tshark)}
export LC_ALL=C

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for prog in protocount ipbytes dispatch; do
	(cd "$src" && "$BPF_CC" -target bpfel -O2 -mcpu=v3 -g0 -Wall -Werror \
		-Wno-unused-parameter -c "$prog.c" -o "$tmp/$prog.o")
	mv "$tmp/$prog.o" "$here/$prog.o"
done

for pcap in "$pcaps"/*.pcap; do
	name=$(basename "$pcap" .pcap)

	# One row per frame: number, captured length, ethertype, IPv4 source, IPv4
	# protocol, IPv6 next header. Fragments are not reassembled (so every
	# fragment keeps its own row) and only the first occurrence of a field is
	# taken (the outer header, not one quoted inside an ICMP error).
	"$TSHARK" -r "$pcap" -o ip.defragment:FALSE -T fields -E separator=/t \
		-E occurrence=f -e frame.number -e frame.cap_len -e eth.type \
		-e ip.src -e ip.proto -e ipv6.nxt 2>/dev/null >"$tmp/rows"

	# protocount: class by ip.proto / ipv6.nxt; absent (non-IP, or truncated
	# before the byte) is class 3.
	awk -F'\t' '
	function class(p) {
		if (p == "") return 3
		p += 0
		if (p == 6) return 0
		if (p == 17) return 1
		if (p == 1 || p == 58) return 2
		return 3
	}
	{ n[class($5 != "" ? $5 : $6)]++ }
	END { for (k = 0; k < 4; k++) printf "%02x000000 %d\n", k, n[k] }
	' "$tmp/rows" >"$tmp/protocount.golden"

	# ipbytes: sum of captured bytes per IPv4 source address (hex of the
	# address bytes in packet order). Frames without ip.src are ignored.
	awk -F'\t' '
	$4 != "" {
		split($4, a, ".")
		sum[sprintf("%02x%02x%02x%02x", a[1], a[2], a[3], a[4])] += $2
	}
	END { for (k in sum) printf "%s %d\n", k, sum[k] }
	' "$tmp/rows" | sort >"$tmp/ipbytes.golden"

	# dispatch: slot 0 tcp, 1 udp, 2 other (everything not tcp/udp, including
	# icmp, non-IP and truncated); slot 3 only counts tail-call fall-through.
	# The second variant leaves prog-array index 1 (udp) empty.
	awk -F'\t' '
	function slot(p) {
		if (p == "") return 2
		p += 0
		if (p == 6) return 0
		if (p == 17) return 1
		return 2
	}
	{
		s = slot($5 != "" ? $5 : $6)
		n[s]++
	}
	END { for (k = 0; k < 4; k++) printf "%02x000000 %d\n", k, n[k] }
	' "$tmp/rows" >"$tmp/dispatch.golden"
	awk -F'\t' '
	function slot(p) {
		if (p == "") return 2
		p += 0
		if (p == 6) return 0
		if (p == 17) return 1
		return 2
	}
	{
		s = slot($5 != "" ? $5 : $6)
		if (s == 1) n[3]++; else n[s]++
	}
	END { for (k = 0; k < 4; k++) printf "%02x000000 %d\n", k, n[k] }
	' "$tmp/rows" >"$tmp/dispatchnoudp.golden"

	for prog in protocount ipbytes dispatch dispatchnoudp; do
		mv "$tmp/$prog.golden" "$here/${prog}__$name.golden"
	done
done
