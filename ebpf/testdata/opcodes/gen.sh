#!/bin/sh
# Regenerate llvm.golden and builders.golden with llvm-mc, from the assembler
# lines in mnemonics.txt and builders.txt (written by internal/mkopcodes).
# Needs LLVM with the BPF target
# (found by scripts/lib/tools.sh, or set LLVM_BIN). Output is deterministic.
#
#   llvm.golden:     ConstName 0xNN mnemonic
#   builders.golden: BuilderName <hex bytes of the full encoding> <objdump text>
set -eu

. "$(cd "$(dirname "$0")" && pwd)/../../../scripts/lib/tools.sh"
LLVM_BIN=${LLVM_BIN:-$(find_llvm_bin)}
MC=$LLVM_BIN/llvm-mc
OBJDUMP=$LLVM_BIN/llvm-objdump
HERE=$(cd "$(dirname "$0")" && pwd)
TAB=$(printf '\t')

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# encoding ASM: print the encoding bytes of one line as plain hex.
encoding() {
	printf '%s\n' "$1" | "$MC" -triple=bpfel -mcpu=v4 -show-encoding |
		sed -n 's/.*# encoding: \[\(.*\)\]/\1/p' | sed 's/0x//g' | tr -d ','
}

# text ASM: print the llvm-objdump text of the first instruction of one line.
text() {
	printf '%s\n' "$1" | "$MC" -triple=bpfel -mcpu=v4 --filetype=obj -o "$WORK/t.o"
	"$OBJDUMP" -d --print-imm-hex --no-show-raw-insn "$WORK/t.o" |
		sed -n '/^ *[0-9a-f]*:/{s/^ *[0-9a-f]*:[[:space:]]*//;s/ <[^ >]*>$//;p;q;}'
}

: >"$WORK/llvm.golden"
while IFS="$TAB" read -r name asm; do
	hex=$(encoding "$asm" | cut -c1-2)
	echo "$name 0x$hex $asm" >>"$WORK/llvm.golden"
done <"$HERE/mnemonics.txt"

: >"$WORK/builders.golden"
while IFS="$TAB" read -r name asm; do
	hex=$(encoding "$asm")
	echo "$name $hex $(text "$asm")" >>"$WORK/builders.golden"
done <"$HERE/builders.txt"

mv "$WORK/llvm.golden" "$HERE/llvm.golden"
mv "$WORK/builders.golden" "$HERE/builders.golden"
