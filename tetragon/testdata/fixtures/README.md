# Event fixtures

Hand-written event files for `tetragon.ReadFixtures`. A file holds one
or more YAML documents. Fields that are not listed below are rejected, with
the line and the YAML path of the field.

```yaml
apiVersion: tracing.maze.io/v1alpha1
kind: TracingEvents
processes:                       # optional: named processes to reuse
  shell: {binary: /bin/bash, pid: 10}
events:
- name: cat reads shadow         # optional
  kprobe: security_file_permission   # or: tracepoint: syscalls/sys_enter_openat, lsm: file_open, uprobe: /bin/bash with symbol: readline, or usdt: /usr/bin/app with probe: provider:name
  process: {binary: /usr/bin/cat, pid: 42, uid: 0,
            caps: {effective: [CAP_SYS_ADMIN]},
            ns: {mnt: host, pid: 4026531836}}
  parent: shell                  # a name from processes, or a mapping
  ancestors: [/bin/bash, /usr/sbin/sshd]
  args:
  - file: /etc/shadow
  - int: 4
  return: {int: -1}
  time: 2024-01-02T03:04:05Z
  expect: {selector: 1, actions: [Sigkill], posted: true}
```

## Process

`process`, `parent` and the entries of `processes` take these fields, all
optional: `binary`, `arguments`, `cwd`, `pid`, `tid`, `nspid` (the PID in the
process's own PID namespace), `uid`, `exec_id`, `parent_exec_id`, `pod`,
`pod_namespace`, `caps`, `ns`, `exec_caps` and `exec_ns`.

In `process` and `parent`, a string names an entry of `processes`. A mapping
can start from one with `use: name` and override fields.

`caps` is a mapping of `permitted`, `effective` and `inheritable` lists, or a
plain list for the effective set. Names are written `CAP_SYS_ADMIN` or
`SYS_ADMIN`, in any case. Without `caps` the capabilities are unknown, not
empty.

`ns` maps a namespace type (`mnt`, `pid`, `net`, `uts`, `ipc`, `cgroup`,
`user`, `time`, `pid_for_children`, `time_for_children`) to `host`, to an
inode number, or to `{inum: n, host: bool}`.

`caps` and `ns` are the values when the hook fires. `exec_caps` and `exec_ns`
take the same forms and are the values Tetragon recorded at the process's
first exec; `matchCapabilityChanges` and `matchNamespaceChanges` compare the
two. Without them the baseline is unknown and those filters do not match. A
namespace written as `host` has no inode number, so it is only taken as
unchanged against another `host`. A fixture event is evaluated on its own, so
its baseline is always the one it states; the update that Tetragon makes after
a posted match applies only to exported events evaluated in order.

`ancestors` lists the binaries of the parent, grandparent and so on, nearest
first. If it is left out and there is a `parent`, it is the parent's binary.

## Arguments and return

Each entry of `args`, and `return`, has one value field and an optional
`label`.

| Field | Meaning |
| --- | --- |
| `int: n`, `long: n` | signed integer |
| `uint: n`, `size: n` | unsigned integer |
| `string: s` | string |
| `bytes: s` | the text `s` as bytes |
| `base64: s` | bytes given as base64 |
| `file: p`, `path: p` | path; or a mapping of `path`, `flags`, `permission` |
| `sock: {...}`, `skb: {...}` | socket: `family`, `type`, `protocol`, `state`, `saddr`, `daddr`, `sport`, `dport` |
| `sockaddr: {...}` | socket address: `family`, `addr`, `port` |
| `caps: [...]` or `{...}` | capabilities, as for a process |
| `capability: name` or `n` | one capability |
| `other: any` | any YAML value |

Integers take decimal, `0x` and `0o` forms.

## Expectation

`expect` says what the event should produce. All fields are optional.

| Field | Meaning |
| --- | --- |
| `selector` | index of the selector that decides, or `none` |
| `actions` | action names such as `Sigkill` or `Override`, matched without regard to case |
| `posted` | whether the event is exported; defaults to true unless `selector: none` or the actions include `NoPost` |
| `killed`, `errno` | enforcement outcome |
| `policy`, `message`, `tags` | as exported |
