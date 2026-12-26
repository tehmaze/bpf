# Releasing

The repository releases two modules, each with its own versions and changelog:

| Module | Tag | Commands | Changelog |
|---|---|---|---|
| `github.com/tehmaze/bpf` | `vX.Y.Z` | `bpf-seccomp`, `bpf-verify` | `CHANGELOG.md` |
| `github.com/tehmaze/bpf/tetragon` | `tetragon/vX.Y.Z` | `bpf-tracing` | `tetragon/CHANGELOG.md` |

A release is a tag on `main`. Pushing it starts the `release` workflow, which
builds the binaries and publishes the GitHub release. A `vX.Y.Z` tag also starts
`pages`, which deploys the documentation site. Both work from the tagged commit,
so prepare everything on `main` first.

When a `tetragon` release needs library code that is not released yet, release
the library first.

## Prepare a library release

For version 1.2.3:

1. Rename `## [Unreleased]` in `CHANGELOG.md` to `## [1.2.3] - YYYY-MM-DD`
   and add an empty `## [Unreleased]` above it. The entries of that section
   are the release notes, so read them as a reader of the release would: one
   or two lines per user-visible change, plain sentences, no design notes.
2. Point the docs at the release: `` `@v1.2.3` `` in
   `docs/pages/docs/seccomp/getting-started.mdx` and `BPF_REF: v1.2.3` in
   `docs/pages/examples/testing/seccomp-workflow.yml`.
3. Freeze the documentation as version 1.2.3:

   ```bash
   make docs-version VERSION=1.2.3
   ```

4. Check the tree:

   ```bash
   make release-check VERSION=1.2.3
   ```

   It prints the release notes when everything is in place, and otherwise
   lists what is missing. It also builds and tests the `tetragon` module
   against this tree, so that a library release does not break it.
5. Commit, push `main` and wait for CI to pass.

## Prepare a tetragon release

For version 1.2.3:

1. If the module needs a newer library, change the version of
   `github.com/tehmaze/bpf` in `tetragon/go.mod` to a published one. Then run
   `GOWORK=off go mod tidy` in `tetragon`, `tetragon/schematest` and
   `internal/harness`.
2. Open the section `## [1.2.3] - YYYY-MM-DD` in `tetragon/CHANGELOG.md`, in the
   same way as for the library.
3. Check the tree:

   ```bash
   make release-check MODULE=tetragon VERSION=1.2.3
   ```

   It prints the release notes when everything is in place. It builds and tests
   the module against the published library version in `tetragon/go.mod`, as
   `go install` does. CI uses the library in the checkout instead, so it does not
   notice when `tetragon/go.mod` requires a version that is too old.
4. Check that `bpf-tracing` builds for every platform:

   ```bash
   make dist MODULE=tetragon VERSION=1.2.3
   ```

5. Commit, push `main` and wait for CI to pass.

`tetragon/go.mod` must have no `replace` directive, because `go install` refuses
a command from a module that has one. In the checkout, `go.work` makes the module
use the library next to it.

## Tag it

```bash
git tag -s v1.2.3 -m v1.2.3
git push origin v1.2.3
```

For the `tetragon` module, the tag is `tetragon/v1.2.3`:

```bash
git tag -s tetragon/v1.2.3 -m tetragon/v1.2.3
git push origin tetragon/v1.2.3
```

`-s` signs the tag with the SSH key that signs the commits (`gpg.format ssh`
and `user.signingkey` in the git config).

The `release` workflow runs the release check again on the tag and stops
there if it fails, before anything is published. It then tests the commit,
builds the binaries and publishes the release with:

- `COMMAND-OS-ARCH` for Linux (amd64, arm64, 386, arm, riscv64), macOS
  (amd64, arm64) and FreeBSD (amd64, arm64), and `COMMAND-windows-ARCH.exe`
  for Windows (amd64, arm64). `COMMAND` is `bpf-seccomp` or `bpf-verify` for
  the library, and `bpf-tracing` for the `tetragon` module.
- `SHA256SUMS` and `SHA3-256SUMS`, the SHA-256 and SHA3-256 of every
  binary. SHA-3 has a different construction from SHA-2, so a break of one
  family leaves the other.
- A build provenance attestation for every binary, which ties it to the
  `release` workflow and the tagged commit.

The binaries carry the release version, which `go version -m` shows.
`make dist VERSION=1.2.3` builds the same files locally into `dist/`; add
`MODULE=tetragon` for `bpf-tracing`.

Only a library release can get the "Latest" mark on GitHub.

## Sign the checksums

The workflow cannot reach the signing key, so the checksum files are signed
after it has published the release, on the machine with the key in its SSH
agent:

```bash
scripts/sign-release.sh v1.2.3            # or tetragon/v1.2.3
```

The script downloads the release, checks every binary against both checksum
files and its attestation, signs `SHA256SUMS` and `SHA3-256SUMS` with the key
in `user.signingkey`, and uploads `SHA256SUMS.sig` and `SHA3-256SUMS.sig`.
`.github/allowed_signers` holds the public key, under the name `bpf.maze.io`.

## Check a download

The steps are the same for `bpf-verify` and `bpf-tracing`. The SHA-256 sums:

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
damaged download, not a replaced one. The signatures show that the checksum
files come from the key of the project:

```bash
curl -sSfO https://raw.githubusercontent.com/tehmaze/bpf/main/.github/allowed_signers
ssh-keygen -Y verify -f allowed_signers -I bpf.maze.io -n file -s SHA256SUMS.sig < SHA256SUMS
```

The attestation shows where a binary was built, with the GitHub CLI:

```bash
gh attestation verify bpf-seccomp-linux-amd64 --repo tehmaze/bpf
```

Library releases before 0.2.0 have no attestation, and `tetragon/v0.1.0` has no
binaries.
