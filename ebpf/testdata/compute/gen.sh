#!/bin/sh
# Regenerate the compute fixtures: <name>.<cpu>.bin (bpfel bytecode for
# -mcpu=v1..v4) and <name>.golden (natively computed expected results).
#
# Needs a clang with the BPF target and llvm-objcopy (found by
# scripts/lib/tools.sh) and a host C compiler. Override with BPF_CC, OBJCOPY,
# LLVM_NM and HOST_CC. The output is deterministic; the same inputs give
# identical bytes.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
src=$here/src
. "$here/../../../scripts/lib/tools.sh"
if [ -z "${BPF_CC:-}" ] || [ -z "${OBJCOPY:-}" ] || [ -z "${LLVM_NM:-}" ]; then
	LLVM_BIN=${LLVM_BIN:-$(find_llvm_bin)}
fi
BPF_CC=${BPF_CC:-$LLVM_BIN/clang}
OBJCOPY=${OBJCOPY:-$LLVM_BIN/llvm-objcopy}
LLVM_NM=${LLVM_NM:-$LLVM_BIN/llvm-nm}
HOST_CC=${HOST_CC:-$(find_tool cc)}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

programs="fib crc32 isort popcnt callchain signed"
cpus="v1 v2 v3 v4"

for prog in $programs; do
	defs=""
	case $prog in
	isort) defs="-DMODIFIES_MEM" ;;
	esac

	# The oracle: the same source, built natively, UB-checked.
	# shellcheck disable=SC2086
	"$HOST_CC" -std=c11 -O1 -Wall -Wextra -Werror -DNATIVE $defs -I"$src" \
		-fsanitize=address,undefined -fno-sanitize-recover=all \
		"$src/$prog.c" -o "$tmp/$prog.native"
	"$tmp/$prog.native" "$src/$prog.inputs" >"$tmp/$prog.golden"
	mv "$tmp/$prog.golden" "$here/$prog.golden"

	for cpu in $cpus; do
		cpudefs=""
		[ "$cpu" = v4 ] && cpudefs="-DBPF_SDIV"
		# shellcheck disable=SC2086
		"$BPF_CC" --target=bpfel -mcpu="$cpu" -O2 -ffreestanding -fno-builtin \
			-fno-stack-protector -fno-ident -fno-asynchronous-unwind-tables \
			-Wall -Wextra -Werror $defs $cpudefs -I"$src" \
			-c "$src/$prog.c" -o "$tmp/$prog.$cpu.o"
		# entry must be the first instruction of the section.
		addr=$("$LLVM_NM" "$tmp/$prog.$cpu.o" | awk '$3 == "entry" { print $1 }')
		case $addr in
		*[!0]*) echo "gen.sh: $prog.$cpu: entry is not at offset 0 ($addr)" >&2; exit 1 ;;
		esac
		"$OBJCOPY" -O binary --only-section=prog "$tmp/$prog.$cpu.o" "$tmp/$prog.$cpu.bin"
		mv "$tmp/$prog.$cpu.bin" "$here/$prog.$cpu.bin"
	done
done
