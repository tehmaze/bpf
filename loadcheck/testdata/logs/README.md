# Verifier log samples for ParseLog

Each `X.log` is a verifier log and `X.want` the errors `loadcheck.ParseLog`
must find in it, one per line as `<pc><TAB><message>` (`-1` is "no PC"; an
empty file means none, as for a program that loaded). The `.want` files were
checked by hand against the logs.

All logs are recordings, made by the tests of this package:

- `linux-<release>/` for 4.19.322, 5.4.296, 5.10.270, 5.15.221, 6.1.194,
  6.6.164, 6.12.121 and 6.18.67 (cilium/ci-kernels, x86-64, run by
  `make loadcheck-matrix` with `-dump-logs`). The file name is the test that
  produced the log, plus `-1`, `-2` (log level) or `-control`.
  Only the logs worth parsing were kept: the rejections of the basic tests,
  the log level 1 and 2 logs, the long level 2 log of `TestLoadEBPFLogGrows`,
  helper ID 99999, and the instruction set features a kernel rejected.
- `linux-7.0/`, from the kernel of Docker Desktop for Mac (7.0.14-linuxkit,
  aarch64).

To refresh them: `make loadcheck-matrix` with the `-dump-logs <dir>` flag of
`bpf-loadcheck run`, copy the logs, and write the `.want` files by hand.
