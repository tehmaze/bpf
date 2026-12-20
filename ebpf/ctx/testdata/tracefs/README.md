# Recorded tracefs format files

Each directory named after a kernel series holds the `format` files that the
pinned ci-kernels image of that series reports under
`/sys/kernel/tracing/events/<category>/<name>/format`. They were copied out
of qemu guests by `TestRecordTracefsFormats` in package loadcheck:

```sh
bpf-loadcheck run -all -dump-logs <dir> ... -- -test.run TestRecordTracefsFormats
```

`handmade` holds two small files written by hand for the unit tests, one of
them with a `__data_loc` field.
