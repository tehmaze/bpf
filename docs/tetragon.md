# Tetragon results that depend on the kernel or the agent

The same policy can give different results on two machines. The kernel decides
which programs Tetragon can load, and the agent's flags change what those
programs do. The evaluator in `tetragon` sees only a policy and an event, so it
assumes one setup: a recent kernel on x86_64 that has every feature the policy
needs, and an agent with its default flags. The tables list the results that
change on another setup, for Tetragon v1.7.1 and v1.8.0.

`tetragon/lint` compares a policy with a recorded kernel, and `bpf-tracing lint`
is its command. Run it before you rely on a verdict for a particular
kernel, because the evaluator does not notice that Tetragon would refuse the
policy there.

The query column is the question to ask a `kernel.Set`, from
[`kernel.Profile` or `kernel.Mainline`](profiles.md). A dash means that the
`kernel` package has no feature for it. The Linux releases are those of
mainline. Distribution kernels often have a feature earlier, so prefer the
query to the version number where there is one. A mainline set describes
x86_64: it says that Linux 6.12 has kprobe-multi, and an arm64 kernel of that
release has none. For arm64, ask a profile of an arm64 kernel, such as
`mainline-6.12-arm64`. When `lint` gets the features of another architecture than
the kernel's, it says so in a warning.

## Verdicts that change

Tetragon accepts the policy in both cases, and gives another result.

| Depends on | What Tetragon does | What the evaluator does | Query |
|---|---|---|---|
| kprobe-multi (Linux 5.18 on x86_64, later on arm64) | With it, all kprobes of a policy share one program. The last kprobe with a `matchBinaries` at a selector index sets it for the others, and the values of socket filters, `InMap` and `NotInMap` of a later kprobe can replace those of an earlier one. Without it, each kprobe keeps its own filters. | Assumes kprobe-multi, and adds a note to the verdict when a filter was replaced. `EvalOptions.NoKprobeMulti` or `-no-kprobe-multi` turns it off. | `AttachType(progs.TypeKprobe, progs.AttachTraceKprobeMulti)` |
| uprobe-multi (Linux 6.6 on x86_64) | The same for uprobes, and for USDT probes. On arm64 Tetragon attaches them one by one, although the kernel has uprobe-multi. Before v1.8.0 the values of string filters can be replaced too. | Assumes uprobe-multi, and adds a note to the verdict when a filter was replaced. On v1.7 a string filter that a later hook may have replaced makes the verdict unknown. `EvalOptions.NoUprobeMulti` or `-no-uprobe-multi` turns it off. | `Arch()`, `AttachType(progs.TypeKprobe, progs.AttachTraceUprobeMulti)` |
| arm64 | Kprobes are attached one by one when a kprobe of the policy has an `Override`, or the policy has `enforcers`, also on a kernel with kprobe-multi. | Does not know the architecture. Set `NoKprobeMulti` for such a policy, and for every policy on an arm64 kernel without kprobe-multi. | `Arch()` |
| `SubString` (Linux 6.17), `SubStringIgnCase` (Linux 6.19) | The filter calls the kernel functions `bpf_strnstr` and `bpf_strncasestr`. On a kernel without them it never matches, and the policy still loads. | Compares the strings, and adds a note to a match. `lint` reports the operator on a kernel that lacks the function. | - |
| Binary path (Linux 5.3) | `matchBinaries` compares the path of the executable. Older kernels compare the file name given to `execve`, which can be relative or a symbolic link. | Compares `process.binary` of the event. | see [large programs](#large-programs) |
| Path arguments (Linux 5.3, 6.1) | A path is read from its end, in at most 2048 steps, one for each component or mount point. Before 6.1 the limit is 128, and before 5.3 it is 11. A longer path loses its start. | Compares the path in the event. A recorded event has the shortened path; a fixture has what you wrote. | - |
| `rateLimit` (Linux 5.3) | Drops an event that repeats within the interval. Older kernels ignore the option. | Never drops an event, and says so in a note. | see [large programs](#large-programs) |
| Tracepoint fields | `args[].index` counts the fields in the tracepoint's format file. Some distribution kernels have one common field more, so an index points at another field there. | Takes the arguments of the event as they are. `lint` checks the index. | `Feature(kernel.FeatureMainlineTracepointFields)` |

## System calls on arm64

arm64 has no `open`, `unlink`, `link`, `symlink` or `dup2` system call. Its
64-bit programs call `openat`, `unlinkat`, `linkat`, `symlinkat` and `dup3`. The
kernel still has functions such as `__arm64_sys_open`, some of them for 32-bit
programs, so Tetragon loads a policy with a kprobe on `sys_open` and the kprobe
never sees a 64-bit program. The arguments differ too: the path is argument 0 of
`open` and argument 1 of `openat`.

`lint` warns about such a kprobe when the kernel profile is of an arm64 kernel,
and names the function that arm64 programs use. It does not warn when the policy
has a kprobe on that function as well.

With the system calls renamed, the agent gives the same results on arm64 as on
x86_64. The recordings in `tetragon/testdata/oracle-arm64` repeat policies and
workloads of the x86_64 set on Linux 6.12, and the steps of a workload have the
same events and actions, and end the same way. They differ in four places:

- That arm64 kernel has no kprobe-multi, so each kprobe keeps its own
  `matchBinaries`, as in [Verdicts that change](#verdicts-that-change).
- A kprobe on `sys_openat` also sees the files that a program opens when it
  starts. The x86_64 policy names `sys_open`, which those programs do not call.
- One file that the workload program opens at its start exists only on the
  arm64 kernel.
- The arm64 workload makes no 32-bit system calls.

## Policies that are refused

Tetragon does not load the policy when the kernel or the setup lacks what it
needs. The evaluator still gives a verdict, as if the policy had loaded. `lint`
asks the queries of this table.

| Policy uses | Needs | Query |
|---|---|---|
| `Override` on a system call | the helper `bpf_override_return`, in a kernel built with `CONFIG_BPF_KPROBE_OVERRIDE`, and the function on the kernel's error-injection list | `Helper(ebpf.HelperOverrideReturn)`, `Config("BPF_KPROBE_OVERRIDE")` |
| `Override` on a `security_` function | `fmod_ret` programs (Linux 5.7 on x86_64, later on arm64), and kprobes attached one by one | `AttachType(progs.TypeTracing, progs.AttachModifyReturn)` |
| `Override` on a uprobe, and in v1.8.0 also `Set` | a kernel that lets a uprobe program write registers (Linux 6.18), and register names of its architecture | `Feature(kernel.FeatureUprobeRegsWrite)` |
| `Set` on a USDT probe | the helper `bpf_probe_write_user` | `Helper(ebpf.HelperProbeWriteUser)` |
| a `string` argument of a USDT probe | the function `bpf_copy_from_user_str` (Linux 6.12) | - |
| `lsmhooks` | an active BPF LSM: `bpf` in the kernel's list of security modules, which the `lsm=` boot parameter can change | `ProgramType(progs.TypeLSM)`, `Feature(kernel.FeatureBPFLSM)` |
| `Sigkill` on a kprobe | the helper `bpf_send_signal` (Linux 5.3) | `Helper(ebpf.HelperSendSignal)` |
| two kprobes on one function | kprobes attached one by one | `AttachType(progs.TypeKprobe, progs.AttachTraceKprobeMulti)` |
| an `Equal` value of more than 510 bytes | Linux 5.11, where the limit is 4094 bytes. Before 5.4 the limit is 143. The parser warns about a value of more than 510 bytes. | - |

An `Override` on an LSM hook has no needs of its own: the hook returns the
error itself.

### Registers of a uprobe

`argRegs` of an `Override` names registers, so such a policy works on one
architecture. `lint` reports a name that Tetragon does not know there.

| Architecture | Names | Arguments that `Set` can write |
|---|---|---|
| x86_64 | `rax` to `r15` and `rip`, and their 32, 16 and 8-bit names, such as `eax`, `ax` and `al`; of `rip` only `eip` | 0 to 5 |
| arm64 | `x0` to `x31`, `w0` to `w30`, `sp` and `pc`; `x31` is `sp`, and the link register is `x30`, not `lr` | 0 to 7 |

Linux 6.18.67 and 7.3.8 stopped uprobe programs from writing registers that a
debugger cannot set, such as `cs` and the flags ([CVE-2026-143619](https://security-tracker.debian.org/tracker/CVE-2026-143619)).
Tetragon has no names for those, so the change refuses no policy. A recorded
policy writes all 17 of the 64-bit x86_64 registers in the table on 6.18.67.

An `Override` without `argRegs` works on both: the function returns `argError`
at once, if the uprobe is at its start. With `argRegs` the evaluator does not
know what the function returns, and says so in a note.

Tetragon v1.7 accepts a `Set` on a uprobe, reports it in the event, and does not
change the argument. The parser warns about it. `resolve` with the source
`pt_regs` names registers too, in a `data` entry, which the parser does not
support yet.

### Arguments of a USDT probe

A USDT probe is described in the binary, not in the policy. Tetragon refuses the
policy when the binary does not have the probe, or when `index` is past the last
argument that Tetragon can read. The evaluator does not see the binary, so it
cannot tell. Give it to `lint` with `-binary PATH=FILE`, where `PATH` is the path
in the policy.

- An argument in a form that Tetragon does not know, such as a variable at a
  fixed address, is read as 0. The hook runs and its filters see 0.
- An argument in a register that Tetragon does not know, such as a vector
  register, is not counted, and neither are the arguments after it.
- `Set` writes 4 bytes in memory. It needs an argument of 4 bytes whose address
  is a register plus an offset. The event shows the value from before the write.
- `Override` on a USDT probe is reported in the event and does nothing. The
  parser warns about it.
- A probe that the compiler put in several places runs the hook at each of
  them, and each place can keep its arguments elsewhere.

### Large programs

Tetragon has a smaller set of programs for kernels before 5.3. It uses the
larger set when the kernel loads programs of more than 4096 instructions
(`Limit(kernel.LimitMaxInsns)`) and has `bpf_send_signal`
(`Helper(ebpf.HelperSendSignal)`). With the smaller set it refuses:

- `lsmhooks` and `matchNamespaceChanges`
- `Prefix`, `NotPrefix`, `Postfix` and `NotPostfix` in `matchBinaries`
- `GreaterThan`, `LessThan` and `CapabilitiesGained`
- numeric filters on 8-bit and 16-bit arguments
- more than one argument filter in a selector, where the larger set takes five
- more than four `matchNamespaces` entries, where the larger set takes ten
- in v1.8.0, a `Postfix` value of more than 87 bytes, where the larger set
  takes 127

The parser applies the limits of the larger set.

## Agent setup

These do not depend on the kernel, so no profile can answer them.

| Setting | What Tetragon does | What the evaluator does |
|---|---|---|
| `--disable-kprobe-multi`, or the policy option `disable-kprobe-multi` | Attaches kprobes one by one. | Reads the policy option. Give the flag as `EvalOptions.NoKprobeMulti` or `-no-kprobe-multi`. |
| `--disable-uprobe-multi`, or the policy option `disable-uprobe-multi` | Attaches uprobes and USDT probes one by one. | Reads the policy option. Give the flag as `EvalOptions.NoUprobeMulti` or `-no-uprobe-multi`. |
| Policy mode | In monitor mode an enforcing action is reported and not carried out. The policy option `policy-mode` sets the mode, and `tetra tracingpolicy set-mode` changes it while the agent runs. | Reads the policy option. It cannot see a later change. |
| `--parents-map-enabled`, off by default | Refuses a policy with `matchParentBinaries` when it is off. | Evaluates the filter with the parent in the event. |
| `--enable-process-ns`, off by default | Leaves namespaces out of the events. The filters in the kernel still see them. | Without them the verdict is unknown when it depends on `matchNamespaces`, `matchNamespaceChanges` or `isNamespaceCapability`. |
| `--enable-process-cred`, off by default | Leaves capabilities out of the events. The filters in the kernel still see them. | Without them the verdict is unknown when it depends on `matchCapabilities` or `matchCapabilityChanges`. |

Export with both `--enable-process-ns` and `--enable-process-cred` if a policy
filters on namespaces or capabilities. A selector that fails on another filter
needs neither: it does not match, whatever the missing data would say.

The two flags are not enough for `matchNamespaceChanges` and
`matchCapabilityChanges`. An export shows a process as it was at its last exec,
so the filter cannot see a later change. Unless that exec already shows one,
the verdict is unknown. A fixture can give the state at the exec and at the call.
