# Releasing

A release is a `vX.Y.Z` tag on `main`. Pushing the tag starts two workflows:
`release` builds the binaries and publishes the GitHub release, and `pages`
deploys the documentation site. Both work from the tagged commit, so prepare
everything on `main` first.

## Prepare the release

For version 1.2.3:

1. Rename `## [Unreleased]` in `CHANGELOG.md` to `## [1.2.3] - YYYY-MM-DD`
   and add an empty `## [Unreleased]` above it. The entries of that section
   are the release notes, so read them as a reader of the release would: one
   or two lines per user-visible change, plain sentences, no design notes.
2. Point the docs at the release: `` `@v1.2.3` `` in
   `website/docs/seccomp/getting-started.mdx` and `BPF_REF: v1.2.3` in
   `website/examples/testing/seccomp-workflow.yml`.
3. Freeze the documentation as version 1.2.3:

   ```bash
   make docs-version VERSION=1.2.3
   ```

4. Check the tree:

   ```bash
   make release-check VERSION=1.2.3
   ```

   It prints the release notes when everything is in place, and otherwise
   lists what is missing.
5. Commit, push `main` and wait for CI to pass.

## Tag it

```bash
git tag -a v1.2.3 -m v1.2.3
git push origin v1.2.3
```

The `release` workflow runs `make release-check` again on the tag and stops
there if it fails, before anything is published. It then tests the commit,
builds the archives and publishes the release with:

- `bpf_1.2.3_OS_ARCH.tar.gz` (`.zip` for Windows) for Linux (amd64, arm64,
  386, arm, riscv64), macOS (amd64, arm64), Windows (amd64, arm64) and
  FreeBSD (amd64, arm64). Each holds `bpf-seccomp`, `bpf-loadcheck`,
  `LICENSE.md` and `README.md`.
- `SHA256SUMS`, the SHA-256 of every archive.

The binaries carry the release version, which `go version -m bpf-seccomp`
shows. `make dist VERSION=1.2.3` builds the same archives locally into
`dist/`.

## Check a download

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

On macOS, use `shasum -a 256 --check --ignore-missing SHA256SUMS`.
