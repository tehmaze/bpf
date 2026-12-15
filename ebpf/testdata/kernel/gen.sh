#!/bin/sh
# Derive the kernel-version tables from the Linux sources at every mainline
# tag from v4.19 to v7.3, and write
#
#   helpers.txt      id name since           helper IDs (enum bpf_func_id)
#   isa.txt          feature since evidence  instruction set features
#   bcc_helpers.txt  name version            bcc's docs/kernel-versions.md
#   skf_ad_v4.19.txt name value              SKF_AD_* of linux/filter.h at v4.19
#
# Raw headers are fetched into $KERNEL_CACHE (default: a temporary directory)
# and are never committed. Output is deterministic; needs curl, sed and awk.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
RAW=https://raw.githubusercontent.com/torvalds/linux
BCC_SHA=f6b1a9e30d72aa0d7d799e21cf897f0dda095fc6
TAGS="v4.19 v4.20"
for i in $(seq 0 19); do TAGS="$TAGS v5.$i"; done
for i in $(seq 0 19); do TAGS="$TAGS v6.$i"; done
for i in $(seq 0 3); do TAGS="$TAGS v7.$i"; done
# Tags whose kernel/bpf/verifier.c is consulted for features that have no uapi
# constant, oldest first: v4.19 and v6.5 bracket the cpu v4 additions at v6.6,
# and the rest are the releases since then.
VTAGS="v4.19 v6.5 v6.6"
for i in $(seq 7 19); do VTAGS="$VTAGS v6.$i"; done
for i in $(seq 0 3); do VTAGS="$VTAGS v7.$i"; done

CACHE=${KERNEL_CACHE:-}
if [ -z "$CACHE" ]; then
	CACHE=$(mktemp -d)
	trap 'rm -rf "$CACHE"' EXIT
fi

# fetch DEST URL: download once.
fetch() {
	[ -s "$1" ] && return 0
	mkdir -p "$(dirname "$1")"
	curl -sfL --retry 6 --retry-delay 2 --retry-all-errors -o "$1.part" "$2"
	mv "$1.part" "$1"
}

# Fetch in bursts of eight: more at once and the host starts refusing.
n=0
for t in $TAGS; do
	fetch "$CACHE/$t/bpf.h" "$RAW/$t/include/uapi/linux/bpf.h" &
	n=$((n + 1))
	[ $((n % 8)) -eq 0 ] && wait
done
wait
for t in $VTAGS; do
	fetch "$CACHE/$t/verifier.c" "$RAW/$t/kernel/bpf/verifier.c" &
	n=$((n + 1))
	[ $((n % 8)) -eq 0 ] && wait
done
fetch "$CACHE/v4.19/filter.h" "$RAW/v4.19/include/uapi/linux/filter.h" &
fetch "$CACHE/bcc/kernel-versions.md" \
	"https://raw.githubusercontent.com/iovisor/bcc/$BCC_SHA/docs/kernel-versions.md" &
wait
for t in $TAGS; do [ -s "$CACHE/$t/bpf.h" ] || { echo "missing $t/bpf.h" >&2; exit 1; }; done
for t in $VTAGS; do [ -s "$CACHE/$t/verifier.c" ] || { echo "missing $t/verifier.c" >&2; exit 1; }; done

# mapper TAG: "id name" for every entry of the helper mapper macro. The old
# form is FN(name), with the ID given by the position; the new one is
# FN(name, id, ##ctx).
mapper() {
	sed -n '/^#define _\{2,3\}BPF_FUNC_MAPPER(FN/,/^$/p' "$CACHE/$1/bpf.h" |
		sed -n 's/^[[:space:]]*FN(\([a-z0-9_]*\),\{0,1\} *\([0-9]*\).*/\1 \2/p' |
		awk '{ id = ($2 == "") ? NR - 1 : $2; print id, $1 }'
}

# helpers.txt: first tag that has each ID; names and IDs must never change.
for t in $TAGS; do
	mapper "$t" | sed "s/\$/ ${t#v}/"
done | awk '
	$1 == 0 { next }
	{
		if ($1 in name) {
			if (name[$1] != $2) { print "ID " $1 " renamed " name[$1] " -> " $2 " in " $3 > "/dev/stderr"; bad = 1 }
			next
		}
		if ($2 in id) { print "name " $2 " has two IDs" > "/dev/stderr"; bad = 1 }
		name[$1] = $2; id[$2] = $1; since[$1] = $3; order[++n] = $1
	}
	END {
		if (bad) exit 1
		for (i = 1; i <= n; i++) print order[i], name[order[i]], since[order[i]]
	}' | sort -n >"$HERE/helpers.txt"

# hasconst TAG NAME: is NAME #defined in the uapi header at TAG?
hasconst() { grep -q "^#define[[:space:]]$2\\b" "$CACHE/$1/bpf.h"; }
# firstconst NAME: the first tag defining NAME.
firstconst() {
	for t in $TAGS; do
		if hasconst "$t" "$1"; then echo "${t#v}"; return; fi
	done
	echo "constant $1 never defined" >&2
	exit 1
}
# firstenum NAME: the first tag whose uapi header has NAME as an enumerator.
firstenum() {
	for t in $TAGS; do
		if grep -q "^[[:space:]]*$1\\b" "$CACHE/$t/bpf.h"; then echo "${t#v}"; return; fi
	done
	echo "enumerator $1 never defined" >&2
	exit 1
}
# firstverifier REGEX: the first tag of VTAGS whose verifier.c contains REGEX.
firstverifier() {
	for t in $VTAGS; do
		if grep -q -- "$1" "$CACHE/$t/verifier.c"; then echo "${t#v}"; return; fi
	done
	echo "verifier pattern $1 not found" >&2
	exit 1
}

# Features without a uapi constant are found in the verifier; v6.5 is the last
# tag without the cpu v4 additions, so a feature first seen at v6.6 must be
# absent at v6.5.
isa() {
	printf '%s %s %s\n' "$1" "$2" "$3"
}
{
	isa jmp32 "$(firstconst BPF_JMP32)" "uapi bpf.h: first tag defining BPF_JMP32"
	isa call_local "$(firstconst BPF_PSEUDO_CALL)" "uapi bpf.h: BPF_PSEUDO_CALL already defined at v4.19 (introduced in 4.16, below the 4.19 floor)"
	isa ldimm64_map_value "$(firstconst BPF_PSEUDO_MAP_VALUE)" "uapi bpf.h: first tag defining BPF_PSEUDO_MAP_VALUE; verifier.c v5.2 resolves it"
	isa call_kfunc "$(firstconst BPF_PSEUDO_KFUNC_CALL)" "uapi bpf.h: first tag defining BPF_PSEUDO_KFUNC_CALL"
	isa atomic_add32 "$(firstverifier 'BPF_SIZE(insn->code) != BPF_W && BPF_SIZE(insn->code) != BPF_DW')" "verifier.c v4.19 check_xadd already accepts BPF_W and BPF_DW (below the 4.19 floor); 32-bit add is not new in 5.12"
	isa atomic_logic "$(firstconst BPF_ATOMIC)" "uapi bpf.h: first tag defining BPF_ATOMIC; the verifier's check_atomic at v5.12 admits BPF_AND, BPF_OR and BPF_XOR"
	isa atomic_fetch "$(firstconst BPF_FETCH)" "uapi bpf.h: first tag defining BPF_FETCH"
	isa atomic_xchg "$(firstconst BPF_XCHG)" "uapi bpf.h: first tag defining BPF_XCHG"
	isa atomic_cmpxchg "$(firstconst BPF_CMPXCHG)" "uapi bpf.h: first tag defining BPF_CMPXCHG"
	isa memsx "$(firstconst BPF_MEMSX)" "uapi bpf.h: first tag defining BPF_MEMSX; verifier.c v6.5 has no BPF_MEMSX"
	isa sdiv "$(firstverifier 'insn->off == 1 && opcode != BPF_MOD && opcode != BPF_DIV')" "verifier.c check_alu_op: off 1 on DIV/MOD (signed) absent at v6.5, present at v6.6"
	isa movsx "$(firstverifier 'sign-extension part of pointer')" "verifier.c check_alu_op: sign-extending MOV absent at v6.5, present at v6.6"
	isa bswap "$(firstverifier 'BPF_SRC(insn->code) != BPF_TO_LE')" "verifier.c check_alu_op: BPF_END in BPF_ALU64 absent at v6.5, present at v6.6"
	isa gotol "$(firstverifier 'code == (BPF_JMP32 | BPF_JA)')" "verifier.c check_cfg: BPF_JMP32|BPF_JA absent at v6.5, present at v6.6"
	isa ldimm64_func "$(firstconst BPF_PSEUDO_FUNC)" "uapi bpf.h: first tag defining BPF_PSEUDO_FUNC; verifier.c check_ld_imm resolves it to PTR_TO_FUNC"
	isa may_goto "$(firstconst BPF_JCOND)" "uapi bpf.h: first tag defining BPF_JCOND"
	isa addr_space_cast "$(firstenum BPF_ADDR_SPACE_CAST)" "uapi bpf.h: first tag with the BPF_ADDR_SPACE_CAST enumerator, the MOV offset 1"
	isa atomic_load_store "$(firstconst BPF_LOAD_ACQ)" "uapi bpf.h: first tag defining BPF_LOAD_ACQ and BPF_STORE_REL"
	isa gotox "$(firstverifier 'check_indirect_jump')" "verifier.c check_indirect_jump: the first tag that has it; the instruction arrives with the BPF_MAP_TYPE_INSN_ARRAY jump tables"
} >"$HERE/isa.txt"
# The cpu v4 features arrive together; make sure they do.
awk '$1 ~ /^(memsx|sdiv|movsx|bswap|gotol)$/ { if (v != "" && v != $2) { print "cpu v4 features disagree" > "/dev/stderr"; exit 1 } v = $2 }' "$HERE/isa.txt"

# bcc_helpers.txt: the helper table of docs/kernel-versions.md.
sed -n '/^## Helpers/,/^## Program Types/p' "$CACHE/bcc/kernel-versions.md" |
	sed -n 's/^`BPF_FUNC_\([a-z0-9_]*\)()` *| *\([0-9.]*\) *|.*/\1 \2/p' |
	sort >"$HERE/bcc_helpers.txt"

# skf_ad_v4.19.txt: the ancillary load numbers at v4.19.
sed -n 's/^#define[[:space:]]\(SKF_AD_[A-Z_]*\)[[:space:]]*\([0-9]*\)[[:space:]]*$/\1 \2/p' \
	"$CACHE/v4.19/filter.h" >"$HERE/skf_ad_v4.19.txt"

echo "wrote helpers.txt ($(wc -l <"$HERE/helpers.txt") helpers), isa.txt, bcc_helpers.txt, skf_ad_v4.19.txt"
