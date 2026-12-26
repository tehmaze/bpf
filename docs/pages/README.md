# Documentation site

The documentation site of `github.com/tehmaze/bpf`, built with Docusaurus.
The pages are in `docs/` and the examples they show are in `examples/`.

## Building and previewing

You need Node.js 24 (`.nvmrc`) and Go. From the repository root:

```bash
make docs        # check the examples, then build the site into docs/pages/build
make docs-serve  # serve the site at http://localhost:3000/bpf/ with live reload
```

`make docs` fails on a broken link or anchor and on an example that no longer
matches the code.

## Examples

Pages never paste a policy, a command's output or a Go program. They import
the file as text (`import Policy from '@site/examples/x/policy.yaml?raw'`)
and show it with `<CodeBlock>`. Tests keep those files true:

- Every `examples/**/*.yaml` must validate and compile to classic BPF. A
  file named `bad-*.yaml` must have errors instead.
- Every `examples/**/*.txt` that starts with `$ ` is a transcript. Each
  `$ COMMAND ...` or `$ cat FILE` line is run in the transcript's directory, and
  the output must match. COMMAND is `bpf-seccomp`, `bpf-verify` or
  `bpf-tracing`, one per transcript. A line may end in `| head -n N` or
  `| grep -E PATTERN`. A non-zero exit status shows as `[exit N]`.
- The Go programs are Example functions in `internal/docexamples`, checked by
  `go test`.

`examples/verifier/with-btf.console` is the output of commands that read the BTF of a
kernel, which is not in the repository, so no test runs them. The objects next to
it come from `examples/verifier/build.sh`.

After a change that alters output on purpose, rewrite the transcripts and
review the diff:

```bash
go test ./cmd/bpf-seccomp -run TestWebsite -update
go test ./cmd/bpf-verify -run TestWebsite -update
go -C tetragon test ./cmd/bpf-tracing -run TestWebsite -update
```

Manifests that are not seccomp policies (Compose, Kubernetes, Tetragon) use the `.yml`
extension so that the policy test skips them.

## Versions

The root of the site shows the latest release, the first entry of
`versions.json`. `docs/pages/docs` is the documentation of `main`, which the site
shows under `/next` with a banner that it is unreleased. The version menu in
the navigation bar switches between them.

A version is a frozen copy of the pages, the sidebar and the examples the
pages show, under `versioned_docs`, `versioned_sidebars` and
`versioned_examples`. The tests check only the current examples: a version
keeps the output of its release. Edit a frozen page only to fix it for readers
of that release.

[docs/releasing.md](../releasing.md) has the steps of a release,
including `make docs-version VERSION=1.2.3`.

`make docs-version VERSION=1.2.3 REF=v1.2.3` snapshots an existing tag
instead, for a release that was tagged without one.

## Publishing

`.github/workflows/pages.yml` deploys GitHub Pages on every `v*` tag and on
demand. It publishes the site only when the repository variable `PAGES_DOCS`
is `true`, and the JSON Schema under `schema/` in either case. To publish the
site:

1. In the repository settings, under Pages, set the source to GitHub Actions.
2. Under Secrets and variables, Actions, Variables, add `PAGES_DOCS` with the
   value `true`.
3. Under Pages, set the custom domain to `bpf.maze.io`, with a DNS CNAME record
   from `bpf.maze.io` to `tehmaze.github.io`.
4. Run the `pages` workflow by hand, or push a tag.

The site is then at <https://bpf.maze.io/>.
