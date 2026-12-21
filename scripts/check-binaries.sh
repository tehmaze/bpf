#!/bin/sh
# check-binaries.sh [--all]
#
# Refuses binary files that .binary-allowlist does not name. With no argument
# it checks the files staged for the next commit (the pre-commit hook); with
# --all it checks every file in the index (make binary-check, CI). A file is
# binary when git's own diff treats it as binary.
set -eu

cd "$(git rev-parse --show-toplevel)"

empty=$(git hash-object -t tree /dev/null)
if [ "${1:-}" = --all ]; then
	base=$empty
else
	base=$(git rev-parse -q --verify HEAD || echo "$empty")
fi

# allowed reports whether .binary-allowlist has a pattern that matches $1.
allowed() {
	while IFS= read -r pat; do
		case $pat in
		'' | '#'*) continue ;;
		esac
		# shellcheck disable=SC2254 # the pattern is meant to match
		case $1 in
		$pat) return 0 ;;
		esac
	done < .binary-allowlist
	return 1
}

# outside lists the binary files of the diff that no pattern allows.
outside() {
	git -c core.quotepath=off diff --cached --numstat --no-renames --diff-filter=ACMR "$base" |
		awk -F'\t' '$1 == "-" && $2 == "-" { print $3 }' |
		while IFS= read -r path; do
			allowed "$path" || echo "$path"
		done
}

bad=$(outside)

if [ -n "$bad" ]; then
	echo "check-binaries: binary files outside .binary-allowlist:" >&2
	echo "$bad" | sed 's/^/  /' >&2
	echo "Unstage them (git rm --cached PATH), or add a pattern to .binary-allowlist if they are test data." >&2
	exit 1
fi
