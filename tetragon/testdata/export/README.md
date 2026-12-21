# Export samples

JSON-lines samples of Tetragon's event export, used by the tests of
`ReadExport`. Tetragon is Apache-2.0 licensed; the samples are its output.
Each event was put on one line (whitespace removed) and not changed
otherwise, except where a file is listed as synthesised.

From the Tetragon v1.8.0 documentation (`docs/content/en/docs/`):

| File | Source |
| --- | --- |
| `kprobe_file_return.jsonl` | `use-cases/filename-access.md` (`security_file_permission` with a `file_arg`, an `int_arg` and a return) |
| `kernel_modules.jsonl` | `use-cases/host-system-changes/linux-kernel-modules.md` (module kprobes, a `process_exec` from `<kernel>`) |
| `setns_syscall.jsonl` | `use-cases/process-lifecycle/namespace-access.md` (`__x64_sys_setns`) |
| `cap_capable.jsonl` | `use-cases/security-profiles/record-linux-capabilities.md` (`user_ns_arg`, `capability_arg`, namespaces, return -1) |
| `commit_creds.jsonl` | `use-cases/linux-process-credentials/monitor-changes-at-kernel.md` (`process_credentials_arg`, the `DAC_OVERRIDE` spelling) |
| `process_lifecycle.jsonl` | `use-cases/process-lifecycle/process-execution.md` (`process_exec`, `process_exit`) |

From the Tetragon v1.8.0 repository,
`docs/security-observability-with-ebpf/03_chapter/`:

| File | Source |
| --- | --- |
| `read_truncated_bytes.jsonl` | `00_process_lifecycle/cat_process_kprobe.json` (`truncated_bytes_arg`, `size_arg`) |
| `write_bytes.jsonl` | `00_four_golden_signals/process_kprobe.json` (`bytes_arg`) |

Synthesised: Tetragon's documentation has no export sample for these, so
they are written by hand against the message definitions in
`api/v1/tetragon/tetragon.proto` (v1.8.0), with protojson spelling (proto
field names, 64-bit integers as strings, enums by name).

| File | Content |
| --- | --- |
| `ancestry_sock.jsonl` | a `process_exec` chain (sshd, bash, and curl from `concepts/events.md` in the documentation) followed by a `tcp_connect` kprobe with a `sock_arg`, once with and once without the `parent` object |
| `tracepoint.jsonl` | a `process_tracepoint` with capabilities and namespaces |
| `uprobe_malloc.jsonl` | a `process_uprobe` with `path`, `symbol` and a `size_arg` |
| `enforcement.jsonl` | a kprobe with `KPROBE_ACTION_SIGKILL` and a return action, and one with `KPROBE_ACTION_OVERRIDE` |
