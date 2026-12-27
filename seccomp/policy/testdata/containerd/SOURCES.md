# containerd's default profile

`amd64.json`, `arm64.json` and `riscv64.json` are the profile that containerd
gives a Kubernetes pod with the seccomp profile `RuntimeDefault`, written by
`gen.sh`: the output of `DefaultProfile` of
`github.com/containerd/containerd/v2/contrib/seccomp` for a spec with
containerd's default capabilities. `INFO` names the version and the
capabilities. containerd is Apache-2.0 (Copyright The containerd Authors);
`contrib/seccomp/seccomp_default.go` is the source.

`TestRuntimeDefault` compares these files with the builtin `runtime-default`
(`../../builtin/runtime-default.yaml`).

## The builtin and Docker's profile

The builtin starts from `../docker-default.yaml`, moby's default in the policy
language, and differs where containerd does:

| Calls | containerd v2.4.4 | moby's default |
|---|---|---|
| `lsm_get_self_attr`, `lsm_list_modules`, `lsm_set_self_attr` | allowed | denied |
| `socketpair` | allowed | `AF_UNIX` and `AF_TIPC` |
| `socket` | every family below `AF_ALG`, and `AF_NFC`, `AF_KCM`, `AF_QIPCRTR`, `AF_SMC`, `AF_XDP`, `AF_MCTP` | `AF_UNSPEC` to `AF_INET`, and a list without `AF_AX25`, `AF_IPX` and other old families |

`personality` compares 64 bits in the builtin, as containerd does.

## The builtin and containerd

- i386: containerd's conditions on `socket` cover the direct call. The
  language cannot condition a call that i386 also reaches through
  `socketcall`, and the builtin allows the direct call. `TestRuntimeDefault`
  checks this difference.
- `setxattrat`, `getxattrat`, `listxattrat` and `removexattrat` are not in the
  syscall tables of this module, so the builtin denies them. The comparison
  cannot see them: it reads both profiles with those tables.
- `sync_file_range2` has no entry in the tables. On ARM it is the number of
  `arm_sync_file_range`, which the builtin allows.
