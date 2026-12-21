#!/bin/sh
# Regenerate the clang/llvm-objdump fixtures. Needs LLVM with the BPF target
# (found by scripts/lib/tools.sh, or set LLVM_BIN).
# Output is deterministic; the committed files are what the tests consume.
set -eu

. "$(cd "$(dirname "$0")" && pwd)/../../../scripts/lib/tools.sh"
LLVM_BIN=${LLVM_BIN:-$(find_llvm_bin)}
HERE=$(cd "$(dirname "$0")" && pwd)
CC=$LLVM_BIN/clang
OBJDUMP=$LLVM_BIN/llvm-objdump
OBJCOPY=$LLVM_BIN/llvm-objcopy

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# Combos clang rejects, skipped explicitly (see README.md):
#   sdiv  needs -mcpu=v4 (signed div/mod, movsx)
#   atomic needs -mcpu>=v3 (32-bit atomics, fetch variants, xchg, cmpxchg)
skip() { # src cpu
	case "$1:$2" in
	sdiv:v1 | sdiv:v2 | sdiv:v3 | atomic:v1 | atomic:v2) return 0 ;;
	esac
	return 1
}

cd "$HERE"
for src in src/*.c; do
	name=$(basename "$src" .c)
	for target in bpfel bpfeb; do
		for cpu in v1 v2 v3 v4; do
			if skip "$name" "$cpu"; then
				echo "skip $name $target $cpu"
				continue
			fi
			base=$name.$target.$cpu
			"$CC" --target=$target -mcpu=$cpu -O2 -g0 -fno-ident -c "$src" -o "$WORK/$base.o"
			# Executable sections that have content.
			secs=$("$OBJDUMP" -h "$WORK/$base.o" | awk '$1 ~ /^[0-9]+$/ && $3 != "00000000" && /TEXT/ {print $2}')
			for sec in $secs; do
				tag=$(printf '%s' "$sec" | sed 's/^\.//')
				(cd "$WORK" && "$OBJCOPY" -O binary --only-section="$sec" "$base.o" "$HERE/$base.$tag.bin")
				(cd "$WORK" && "$OBJDUMP" -d --no-show-raw-insn --print-imm-hex --section="$sec" "$base.o") \
					>"$HERE/$base.$tag.objdump"
			done
		done
	done
done
