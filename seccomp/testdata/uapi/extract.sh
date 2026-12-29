#!/bin/sh
# Runs inside the container of gen.sh (see there). Reads the Linux tree that
# gen.sh checked out at /src/linux and writes consts.tsv, widths.tsv and
# VERSION into /out. Nothing of the headers is kept: the output holds names and
# integer values only.
set -eu

tree=/src/linux
work=/tmp/uapi
out=/out
rm -rf "$work"
mkdir -p "$work"

# Families of constants, as one extended regular expression over the macro
# name. See the language spec, section 7.2; SCHED_* and SHM_* serve the
# RestrictRealtime= and MemoryDenyWriteExecute= recognisers, and the
# personality flags go with PER_*.
families='^(AF|SOCK|IPPROTO|O|AT|CLONE|PROT|MAP|PR|PER|F|MADV|FUTEX|SCHED|SHM|MS|MREMAP)_[A-Z0-9_]*$|^S_I[A-Z0-9_]*$|^AF_DECnet$|^(ADDR_NO_RANDOMIZE|MMAP_PAGE_ZERO|ADDR_COMPAT_LAYOUT|READ_IMPLIES_EXEC|ADDR_LIMIT_32BIT|SHORT_INODE|WHOLE_SECONDS|STICKY_TIMEOUTS|ADDR_LIMIT_3GB|UNAME26|FDPIC_FUNCPTRS)$'

# Non-uapi headers hold two families: AF_* in linux/socket.h and the socket
# types, an enum, in linux/net.h. Take their constant lines only.
grep -E '^#define[[:space:]]+AF_[A-Za-z0-9_]+[[:space:]]+[0-9]+' "$tree/include/linux/socket.h" |
	sed -E 's/^#define[[:space:]]+(AF_[A-Za-z0-9_]+)[[:space:]]+([0-9]+).*/#define \1 \2/' > "$work/af.h"
{
	sed -n '/^enum sock_type {/,/^};/p' "$tree/include/linux/net.h" | sed -E 's,/\*.*\*/,,'
	grep -E '^#define[[:space:]]+SOCK_(TYPE_MASK|CLOEXEC|NONBLOCK|MAX)[[:space:]]' "$tree/include/linux/net.h"
} > "$work/sock.h"
# Enumerators are not macros; read the names of the enums and let the compiler
# evaluate them with the rest.
enum_names=$({
	sed -n '/^enum sock_type {/,/^};/p' "$work/sock.h"
	cat "$tree/include/uapi/linux/personality.h"
} | grep -oE '^[[:space:]]*[A-Z][A-Z0-9_]*[[:space:]]*=' | sed -E 's/[[:space:]=]//g' | sort -u)

# Wrappers for the headers that "make headers_install" generates: the
# mandatory-y of asm-generic and the generic-y of the architecture.
wrappers() { # arch-dir include-dir
	adir=$1
	inc=$2
	mkdir -p "$inc/asm"
	cp "$tree/arch/$adir/include/uapi/asm/"*.h "$inc/asm/"
	for h in $(sed -n 's/^mandatory-y[[:space:]]*+=[[:space:]]*//p' "$tree/include/uapi/asm-generic/Kbuild") \
		$(sed -n 's/^generic-y[[:space:]]*+=[[:space:]]*//p' "$tree/arch/$adir/include/uapi/asm/Kbuild"); do
		[ -e "$inc/asm/$h" ] || printf '#include <asm-generic/%s>\n' "$h" > "$inc/asm/$h"
	done
}

# arch name, kernel directory, clang target
targets='x86_64 x86 x86_64-linux-gnu
x32 x86 x86_64-linux-gnux32
i386 x86 i686-linux-gnu
arm arm armv7-linux-gnueabihf
aarch64 arm64 aarch64-linux-gnu
riscv64 riscv riscv64-linux-gnu'

echo "$targets" | while read -r arch adir triple; do
	d="$work/$arch"
	mkdir -p "$d"
	wrappers "$adir" "$d/inc"

	cat > "$d/all.h" <<H
#include <linux/fcntl.h>
#include <linux/stat.h>
#include <linux/sched.h>
#include <asm/mman.h>
#include <linux/mman.h>
#include <linux/prctl.h>
#include <linux/personality.h>
#include <linux/futex.h>
#include <linux/in.h>
#include <linux/msg.h>
#include <linux/shm.h>
#include <linux/mount.h>
#include "$work/af.h"
#include "$work/sock.h"
H
	mkdir -p "$d/stub/linux"
	# headers_install deletes these includes of non-uapi headers and strips
	# the annotations; the stub defines them, and -include loads it for the
	# headers that use them without an include.
	printf '#define __user\n#define __force\n#define __attribute_const__ __attribute__((__const__))\n#define __always_inline inline\n' > "$d/stub/linux/compiler_types.h"
	: > "$d/stub/linux/compiler.h"
	: > "$d/stub/unistd.h"
	cflags="--target=$triple -nostdinc -include $d/stub/linux/compiler_types.h -I$d/inc -I$d/stub -I$tree/include/uapi -w -fno-zero-initialized-in-bss -fno-common"

	# Names: object-like macros of the families, and the enum of socket types.
	{
		clang $cflags -dM -E "$d/all.h" | sed -nE 's/^#define[[:space:]]+([A-Za-z_][A-Za-z0-9_]*)([[:space:]].*)?$/\1/p'
		echo "$enum_names"
	} | grep -E "$families" | sort -u > "$d/names"

	# One declaration per name; drop the ones that are not integer constant
	# expressions and try again.
	awk -v d="$d" '{ printf "unsigned int lo_%s = (unsigned int)((unsigned long long)(%s));\nunsigned int hi_%s = (unsigned int)(((unsigned long long)(%s)) >> 32);\n", $1, $1, $1, $1 }' "$d/names" > "$d/body.c"
	for pass in 1 2 3; do
		{ echo '#include "all.h"'; cat "$d/body.c"; } > "$d/eval.c"
		if clang $cflags -I"$d" -fsyntax-only -ferror-limit=0 "$d/eval.c" 2> "$d/err"; then
			break
		fi
		# Line numbers of eval.c minus the include line, as body.c lines.
		sed -nE 's/^[^:]*eval\.c:([0-9]+):.*error.*/\1/p' "$d/err" | sort -un | awk '{print $1-1}' > "$d/badlines"
		[ -s "$d/badlines" ] || { cat "$d/err" >&2; exit 1; }
		awk 'NR==FNR { bad[$1]=1; bad[$1+ (($1%2==1)?1:-1)]=1; next } !(FNR in bad)' "$d/badlines" "$d/body.c" > "$d/body.new"
		mv "$d/body.new" "$d/body.c"
	done
	{ echo '#include "all.h"'; cat "$d/body.c"; } > "$d/eval.c"
	clang $cflags -I"$d" -S -O0 -o - "$d/eval.c" |
		awk '
			/^(lo|hi)_[A-Za-z0-9_]+:/ { sub(/:.*/, ""); label = $0; next }
			label != "" && /^[[:space:]]+\.(long|word|4byte)[[:space:]]/ { v = $2; if (label ~ /^lo_/) lo[substr(label,4)] = v; else hi[substr(label,4)] = v; label = "" }
			END { for (n in lo) printf "%s\t%s\t%s\n", n, lo[n], hi[n] }
		' | sort > "$d/values"
	wc -l < "$d/values" | sed "s/^/$arch: /" >&2
done

# One row per name, one column per architecture; "-" when the architecture
# does not define it. Values are unsigned 64-bit, in hex.
cd "$work"
cat x86_64/values x32/values i386/values arm/values aarch64/values riscv64/values | cut -f1 | sort -u > allnames
{
	printf '# Constants of the Linux uapi headers at %s, per architecture. Generated by\n' "$TAG"
	printf '# gen.sh; do not edit. Names and integer values only, in hex (unsigned 64-bit;\n'
	printf '# a negative value is its two'"'"'s complement). "-" means the architecture does\n'
	printf '# not define the name.\n'
	printf 'name\tx86_64\tx32\ti386\tarm\taarch64\triscv64\n'
	for n in $(cat allnames); do
		printf '%s' "$n"
		for a in x86_64 x32 i386 arm aarch64 riscv64; do
			v=$(awk -v n="$n" '$1 == n { lo = $2 + 0; hi = $3 + 0; if (lo < 0) lo += 4294967296; if (hi < 0) hi += 4294967296; if (hi == 0) printf "0x%x", lo; else printf "0x%x%08x", hi, lo; exit }' "$a/values")
			printf '\t%s' "${v:--}"
		done
		printf '\n'
	done
} > "$out/consts.tsv"

# Widths of the arguments of every system call, from the prototypes.
python3 /in/widths.py "$tree/include/linux/syscalls.h" > "$out/widths.tsv"

(cd "$tree" && git rev-parse HEAD) > "$out/VERSION"
wc -l "$out/consts.tsv" "$out/widths.tsv" >&2
