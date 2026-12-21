# shellcheck shell=sh
# Locate the external tools that the fixture generators run. Source this file
# from a generator and use it for the defaults only; a variable the caller set
# (LLVM_BIN, BPF_CC, TSHARK, ...) always wins:
#
#	. "$here/../../../scripts/lib/tools.sh"
#	LLVM_BIN=${LLVM_BIN:-$(find_llvm_bin)}
#	TSHARK=${TSHARK:-$(find_tool tshark)}
#
# Both functions print one path, or print why they failed to stderr and
# return 1, which stops a generator running under set -e.

# Searched after $PATH, in this order: the user's own bin directory, Homebrew
# (Apple silicon, Intel, Linux), the sbin directories that tcpdump lives in,
# and the Wireshark app bundle on macOS. $PATH can be shorter than in a login
# shell, for example under an IDE or make, so these are tried as well.
_tools_dirs="$HOME/.local/bin /opt/homebrew/bin /usr/local/bin /home/linuxbrew/.linuxbrew/bin /usr/local/sbin /usr/sbin /sbin /Applications/Wireshark.app/Contents/MacOS"

# find_tool NAME: print the path of NAME, from $PATH or else _tools_dirs.
find_tool() {
	if _tools_p=$(command -v "$1" 2>/dev/null) && [ -x "$_tools_p" ]; then
		printf '%s\n' "$_tools_p"
		return 0
	fi
	for _tools_d in $_tools_dirs; do
		if [ -x "$_tools_d/$1" ]; then
			printf '%s\n' "$_tools_d/$1"
			return 0
		fi
	done
	echo "tools.sh: $1 is not on PATH or in $_tools_dirs; set its variable" >&2
	return 1
}

# The tools the generators take from LLVM_BIN.
_llvm_tools='clang llvm-mc llvm-nm llvm-objcopy llvm-objdump llvm-readelf'

# _llvm_ok DIR: DIR holds every tool of _llvm_tools, and they do what the
# generators ask of them: clang compiles for bpfel at -mcpu=v4 and llvm-mc
# assembles v4 instructions (gotol, sign-extending moves). Apple's clang has
# no BPF target and older LLVM has no v4, so finding a clang is not enough.
_llvm_ok() {
	for _tools_t in $_llvm_tools; do
		[ -x "$1/$_tools_t" ] || return 1
	done
	printf 'int f(void) { return 0; }\n' |
		"$1/clang" --target=bpfel -mcpu=v4 -O2 -c -x c - -o /dev/null 2>/dev/null &&
		printf 'gotol +0\nr1 = (s8)r2\n' |
		"$1/llvm-mc" -triple=bpfel -mcpu=v4 -filetype=obj -o /dev/null 2>/dev/null
}

# find_llvm_bin: print the first bin directory, in the order below, that
# passes _llvm_ok. The generators take clang and the llvm-* tools from that
# one directory, so they all come from the same release. Tried in order:
# every $PATH entry that has a clang, the directory llvm-config reports, the
# user's own bin directory, Homebrew's keg-only llvm, then Debian's
# /usr/lib/llvm-N, newest first.
find_llvm_bin() {
	_tools_cands=
	_tools_ifs=$IFS
	IFS=:
	for _tools_d in $PATH; do
		[ -n "$_tools_d" ] && [ -x "$_tools_d/clang" ] &&
			_tools_cands="$_tools_cands $_tools_d"
	done
	IFS=$_tools_ifs
	if _tools_p=$(llvm-config --bindir 2>/dev/null); then
		_tools_cands="$_tools_cands $_tools_p"
	fi
	_tools_cands="$_tools_cands $HOME/.local/bin /opt/homebrew/opt/llvm/bin /usr/local/opt/llvm/bin /home/linuxbrew/.linuxbrew/opt/llvm/bin"
	_tools_cands="$_tools_cands $(printf '%s\n' /usr/lib/llvm-*/bin | sort -t- -k2 -rn | tr '\n' ' ')"
	_tools_seen=' '
	for _tools_d in $_tools_cands; do
		case $_tools_seen in *" $_tools_d "*) continue ;; esac
		_tools_seen="$_tools_seen$_tools_d "
		if _llvm_ok "$_tools_d"; then
			printf '%s\n' "$_tools_d"
			return 0
		fi
	done
	echo "tools.sh: no directory has $_llvm_tools with BPF v4 support; tried:$_tools_seen; set LLVM_BIN" >&2
	return 1
}
