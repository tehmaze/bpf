# Sources

The `*.data` files in this directory are copied unmodified from the `tests/`
directory of https://github.com/Alan-Jowett/bpf_conformance at commit

    698e379525f44cf422bc1dbd43efe8495a76ab87

313 files. The upstream repository is MIT licensed (see `LICENSE`); individual
files carry their own SPDX headers (Apache-2.0 for those inherited from uBPF,
MIT for Microsoft additions).

Run `./gen.sh` to re-fetch the pinned commit (or `./gen.sh <sha>` to move the pin;
update the SHA above when you do).

## File format

Sections start with a `-- name` line; `#` starts a comment anywhere on a line.

- `-- asm`: uBPF-style assembly, one instruction per line, with labels.
- `-- raw`: instruction slots as 64-bit little-endian words (`0x5566778800000018`),
  whitespace separated; used instead of `asm` when present.
- `-- mem`: input memory as whitespace separated hex bytes. r1 = pointer to
  it, r2 = its length. Absent means no memory (length 0).
- `-- result`: expected r0 (hex with `0x`, or decimal), compared as 64 bits.
- `-- error`: expected error string (only used by upstream's `negative/` tests,
  not vendored here).
- `-- c`, `-- no register offset`: informational; ignored by the upstream parser.
