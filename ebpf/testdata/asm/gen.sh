#!/bin/sh
# Regenerate the .bin oracle files next to each .s with llvm-mc: the same
# programs, assembled by LLVM, that asm_test.go builds with ebpf.Assembler and
# compares byte for byte. Little-endian, cpu v4 (gotol needs it). Output is
# deterministic. Needs LLVM with the BPF target
# (found by scripts/lib/tools.sh, or set LLVM_BIN).
#
# llvm-mc resolves jump and call labels itself: a bpf-to-bpf call to a label in
# the same section is a direct pc-relative immediate (no relocation is left in
# the object), so the .text section contents are the whole program. The script
# fails if a relocation shows up.
set -eu

. "$(cd "$(dirname "$0")" && pwd)/../../../scripts/lib/tools.sh"
LLVM_BIN=${LLVM_BIN:-$(find_llvm_bin)}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

for s in "$HERE"/*.s; do
	name=$(basename "$s" .s)
	"$LLVM_BIN/llvm-mc" -triple=bpfel -mcpu=v4 --filetype=obj "$s" -o "$WORK/$name.o"
	if "$LLVM_BIN/llvm-objdump" -r "$WORK/$name.o" | grep -q R_BPF; then
		echo "gen.sh: $name has relocations" >&2
		exit 1
	fi
	"$LLVM_BIN/llvm-objcopy" -O binary --only-section=.text "$WORK/$name.o" "$HERE/$name.bin"
done
