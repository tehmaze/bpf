#!/bin/sh
# release-check.sh VERSION
#
# Checks that the tree is ready to be tagged vVERSION, and prints the release
# notes (the CHANGELOG section of VERSION) on success. make release-check runs
# it before a tag is made, and the release workflow runs it again on the
# tagged commit, so a tag that skipped a step publishes nothing.
#
# The checks:
#
#   - VERSION looks like 1.2.3.
#   - CHANGELOG.md has a section "## [VERSION] - YYYY-MM-DD" with entries.
#   - The documentation site has version VERSION, first in versions.json
#     (make docs-version VERSION=...).
#   - The current docs pin this release: `@vVERSION` in the getting started
#     page of seccomp and BPF_REF: vVERSION in the example CI workflow.
#   - No page says that the module has no release.
#   - go.mod has no replace directive.
#   - The tetragon module builds and passes its tests.
#
# Run from the repository root.

set -eu

version=${1:?usage: release-check.sh VERSION}
tag=v$version
fail=0

err() {
	echo "release-check: $*" >&2
	fail=1
}

case $version in
*[!0-9.]* | .* | *. | *..* | '') echo "release-check: version must look like 1.2.3, not \"$version\"" >&2; exit 2 ;;
esac

# The CHANGELOG section of the release, up to the next section.
notes=$(awk -v v="$version" '
	$0 ~ "^## \\[" v "\\] - [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$" { on = 1; next }
	on && /^## \[/ { exit }
	on { print }
' CHANGELOG.md)
if [ -z "$(printf '%s' "$notes" | tr -d '[:space:]')" ]; then
	err "CHANGELOG.md has no section \"## [$version] - YYYY-MM-DD\" with entries"
fi

first=$(sed -n 's/^ *"\([^"]*\)".*/\1/p' docs/pages/versions.json 2>/dev/null | head -n 1)
if [ "$first" != "$version" ]; then
	err "docs/pages/versions.json starts with \"$first\", not \"$version\": run make docs-version VERSION=$version"
fi
if [ ! -d "docs/pages/versioned_docs/version-$version" ]; then
	err "docs/pages/versioned_docs/version-$version is missing: run make docs-version VERSION=$version"
fi

if ! grep -q "\`@$tag\`" docs/pages/docs/seccomp/getting-started.mdx; then
	err "docs/pages/docs/seccomp/getting-started.mdx does not name \`@$tag\`"
fi
if ! grep -q "BPF_REF: $tag\$" docs/pages/examples/testing/seccomp-workflow.yml; then
	err "docs/pages/examples/testing/seccomp-workflow.yml does not set BPF_REF: $tag"
fi
if [ -d "docs/pages/versioned_docs/version-$version" ] &&
	! grep -q "\`@$tag\`" "docs/pages/versioned_docs/version-$version/seccomp/getting-started.mdx"; then
	err "the $version snapshot was made before the pins were updated: remove it and run make docs-version again"
fi

stale=$(grep -rlE 'no tagged release|has no release' docs/pages/docs README.md docs/*.md 2>/dev/null || true)
if [ -n "$stale" ]; then
	err "these files still say there is no release: $stale"
fi

if grep -qE '^[[:space:]]*replace[[:space:](]' go.mod; then
	err "go.mod has a replace directive"
fi

# The tetragon module builds against the checkout; a root release must not be
# cut while it is broken. Its own replace directive stays until its own tag.
if ! (cd tetragon && GOWORK=off go build ./... && GOWORK=off go test ./...); then
	err "the tetragon module does not build and pass its tests"
fi

if [ "$fail" -ne 0 ]; then
	exit 1
fi
printf '%s\n' "$notes"
