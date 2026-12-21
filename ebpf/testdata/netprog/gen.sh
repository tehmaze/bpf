#!/bin/sh
# Regenerate the netprog fixtures: one .o per source in src/, built with
# clang for the little-endian BPF target. Needs clang with the BPF target
# (found by scripts/lib/tools.sh, or set BPF_CC). The output is deterministic:
# paths are remapped and clang runs on relative names.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../../../scripts/lib/tools.sh"
BPF_CC=${BPF_CC:-$(find_llvm_bin)/clang}
NAMES='xdp_parse xdp_rewrite xdp_encap xdp_tail tc_classify socket_filter'

cd "$HERE/src"
for name in $NAMES; do
	"$BPF_CC" -target bpfel -mcpu=v2 -O2 -g -fno-ident \
		-fdebug-prefix-map="$HERE=." \
		-Wall -Werror \
		-c "$name.c" -o "$HERE/$name.o"
done
