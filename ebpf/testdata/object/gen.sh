#!/bin/sh
# Regenerate the BPF object fixtures and their goldens from src/*.c.
#
# For every source NAME and target bpfel and bpfeb, this writes next to itself:
#
#   NAME.TARGET.o             clang -target TARGET -mcpu=v3 -O2 -g -c
#   NAME.TARGET.objdump.txt   llvm-objdump -d -r --no-show-raw-insn --print-imm-hex
#   NAME.TARGET.readelf.txt   llvm-readelf -S -s -r (host-path lines dropped)
#   NAME.TARGET.btfext.txt    llvm-readelf -x .BTF.ext (hex dump of the CO-RE and line info)
#
# Needs LLVM with the BPF target (found by scripts/lib/tools.sh, or set
# LLVM_BIN). Output is deterministic: paths are remapped with
# -fdebug-prefix-map and the tools run on relative names. The committed files are what the tests consume; clang is not needed to run them.
set -eu

. "$(cd "$(dirname "$0")" && pwd)/../../../scripts/lib/tools.sh"
LLVM_BIN=${LLVM_BIN:-$(find_llvm_bin)}
CC=$LLVM_BIN/clang
OBJDUMP=$LLVM_BIN/llvm-objdump
READELF=$LLVM_BIN/llvm-readelf

NAMES='progtypes kptr maps globals core lines externs externs_typed funcs tailcall shared_writer shared_reader arena sections config hidden'
TARGETS='bpfel bpfeb'

HERE=$(cd "$(dirname "$0")" && pwd)

cd "$HERE/src"
for name in $NAMES; do
	for target in $TARGETS; do
		base=$name.$target
		"$CC" -target "$target" -mcpu=v3 -O2 -g -fno-ident \
			-fdebug-prefix-map="$HERE=." \
			-Wall -Werror -Wno-unused-variable \
			-c "$name.c" -o "$HERE/$base.o"
	done
done

# The objdump and readelf headers print the object's path, so run them from
# the output directory with the relative name.
cd "$HERE"
for name in $NAMES; do
	for target in $TARGETS; do
		base=$name.$target
		"$OBJDUMP" -d -r --no-show-raw-insn --print-imm-hex "$base.o" >"$base.objdump.txt"
		# Drop any line that still carries an absolute host path.
		"$READELF" -S -s -r "$base.o" |
			awk -v here="$HERE" 'index($0, here) == 0 && $0 !~ /\/(Users|Volumes|private|opt|tmp)\//' \
				>"$base.readelf.txt"
		"$READELF" -x .BTF.ext "$base.o" >"$base.btfext.txt"
	done
done
