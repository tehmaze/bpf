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

# Searched after $PATH, in this order: Homebrew (Apple silicon, Intel,
# Linux), the sbin directories that tcpdump lives in, and the Wireshark app
# bundle on macOS.
_tools_dirs='/opt/homebrew/bin /usr/local/bin /home/linuxbrew/.linuxbrew/bin /usr/local/sbin /usr/sbin /sbin /Applications/Wireshark.app/Contents/MacOS'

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

# _llvm_ok DIR: DIR has a clang with the BPF target and the llvm-* tools next
# to it. Apple's clang has no BPF target, so finding a clang is not enough.
_llvm_ok() {
	[ -x "$1/clang" ] && [ -x "$1/llvm-objdump" ] && [ -x "$1/llvm-mc" ] &&
		"$1/clang" -print-targets 2>/dev/null | grep -q '^ *bpfel '
}

# find_llvm_bin: print the bin directory of an LLVM with the BPF target. The
# generators take clang and the llvm-* tools from one directory, so they all
# come from the same release. Tried in order: the clang on $PATH, llvm-config
# on $PATH, Homebrew's keg-only llvm, then Debian's /usr/lib/llvm-N, newest
# first.
find_llvm_bin() {
	_tools_cands=
	if _tools_p=$(command -v clang 2>/dev/null); then
		_tools_cands=$(dirname "$_tools_p")
	fi
	if _tools_p=$(llvm-config --bindir 2>/dev/null); then
		_tools_cands="$_tools_cands $_tools_p"
	fi
	_tools_cands="$_tools_cands /opt/homebrew/opt/llvm/bin /usr/local/opt/llvm/bin /home/linuxbrew/.linuxbrew/opt/llvm/bin"
	_tools_cands="$_tools_cands $(printf '%s\n' /usr/lib/llvm-*/bin | sort -t- -k2 -rn | tr '\n' ' ')"
	for _tools_d in $_tools_cands; do
		if _llvm_ok "$_tools_d"; then
			printf '%s\n' "$_tools_d"
			return 0
		fi
	done
	echo "tools.sh: no LLVM with the BPF target found (tried:$_tools_cands); set LLVM_BIN" >&2
	return 1
}
