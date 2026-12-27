# BPF objects of public tools

`build.sh` compiles the BPF programs of public libbpf-based tools, so that
`bpf-census -source tools` can judge them with `bpf-verify`.

```sh
sh internal/harness/toolsobj/build.sh OUTDIR
go run -C internal/harness ./cmd/bpf-census -source tools -tools OUTDIR -out OUTDIR/census.tsv
```

It needs Docker. The toolchain is pinned by the Dockerfile and every source by
commit in `build.sh`. Each project is compiled with the flags of its own build,
against the libbpf headers it pins, and for x86.

| Project | Source | Objects |
|---|---|---|
| bcc | iovisor/bcc, `libbpf-tools` | one per tool |
| libbpf-bootstrap | libbpf/libbpf-bootstrap, `examples/c` | one per example |
| ebpf_exporter | cloudflare/ebpf_exporter, `examples` | one per example |
| xdp-tools | xdp-project/xdp-tools | the tools' objects and libxdp's |
| tracee | aquasecurity/tracee, `pkg/ebpf/c` | `tracee.bpf.o` and the LSM checks |
| falco | falcosecurity/libs, `driver/modern_bpf` | one linked object |
| scx | sched-ext/scx-c-examples, `scheds/c` | one per scheduler |
| retsnoop | anakryiko/retsnoop, `src` | the tool as its skeleton links it, and two probes |
| bpftool | libbpf/bpftool, `src/skeleton` | the two skeletons |

Nothing upstream is committed: most of these programs are GPL and this
repository is MIT. The sources and the objects stay in OUTDIR.
`objects.sha256` lists the hash of every object, and `build.sh` fails when a
build differs from it. After changing a pin, copy `OUTDIR/objects.sha256` over
it.

`OUTDIR/MANIFEST.tsv` has the project, tag, commit, object and hash of every
object, and `OUTDIR/BUILD.txt` the sources that did not compile.
`TOOLS_PROJECTS="bcc scx"` builds only those projects.
