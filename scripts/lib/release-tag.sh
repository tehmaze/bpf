# shellcheck shell=sh
# shellcheck disable=SC2034 # the variables are for the script that sources this
# Tell which module a release tag belongs to. Source this file from a script
# that runs in the repository root:
#
#	. "$(dirname "$0")/lib/release-tag.sh"
#	release_tag "$1"
#
# The repository releases two modules, each with its commands:
#
#	vX.Y.Z           the library, with bpf-seccomp and bpf-verify
#	tetragon/vX.Y.Z  the Tetragon module, with bpf-tracing

# release_tag TAG: set the variables below, or say what is wrong with TAG on
# stderr and exit with status 2.
#
#	release_version    X.Y.Z
#	release_dir        directory of the module, "." for the library
#	release_module     import path of the module
#	release_commands   names of the commands, in $release_dir/cmd
#	release_changelog  changelog whose section is the release notes
release_tag() {
	case $1 in
	tetragon/v*)
		release_version=${1#tetragon/v}
		release_dir=tetragon
		release_module=github.com/tehmaze/bpf/tetragon
		release_commands=bpf-tracing
		release_changelog=tetragon/CHANGELOG.md
		;;
	v*)
		release_version=${1#v}
		release_dir=.
		release_module=github.com/tehmaze/bpf
		release_commands="bpf-seccomp bpf-verify"
		release_changelog=CHANGELOG.md
		;;
	*)
		release_version=
		;;
	esac
	if ! printf '%s\n' "$release_version" | grep -Eqx '(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}'; then
		echo "release-tag: \"$1\" is not a release tag such as v1.2.3 or tetragon/v1.2.3" >&2
		exit 2
	fi
}
