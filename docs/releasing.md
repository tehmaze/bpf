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
builds the binaries and publishes the release with:

- `bpf-seccomp-OS-ARCH` for Linux (amd64, arm64, 386, arm, riscv64), macOS
  (amd64, arm64) and FreeBSD (amd64, arm64), and `bpf-seccomp-windows-ARCH.exe`
  for Windows (amd64, arm64).
- `SHA256SUMS` and `SHA3-256SUMS`, the SHA-256 and SHA3-256 of every
  binary. SHA-3 has a different construction from SHA-2, so a break of one
  family leaves the other.
- A build provenance attestation for every binary, which ties it to the
  `release` workflow and the tagged commit.

The binaries carry the release version, which `go version -m` shows.
`make dist VERSION=1.2.3` builds the same files locally into `dist/`.

## Check a download

The SHA-256 sums:

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

On macOS, use `shasum -a 256 --check --ignore-missing SHA256SUMS`. In
PowerShell, compare the output of `Get-FileHash bpf-seccomp-windows-amd64.exe`
with the line in `SHA256SUMS`.

The SHA3-256 sum of one binary, to compare with its line in `SHA3-256SUMS`:

```bash
openssl dgst -sha3-256 -r bpf-seccomp-linux-amd64
```

The `openssl` of macOS (LibreSSL) has no SHA-3. Python does, on any system:

```bash
python3 -c 'import hashlib, sys; print(hashlib.sha3_256(open(sys.argv[1], "rb").read()).hexdigest())' bpf-seccomp-darwin-arm64
```

Both files sit next to the binaries on the release page, so they show a
damaged download, not a replaced one. The attestation shows where a binary
was built, with the GitHub CLI:

```bash
gh attestation verify bpf-seccomp-linux-amd64 --repo tehmaze/bpf
```

Releases before 0.1.2 have no attestation.
