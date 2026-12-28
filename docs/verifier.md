# How far to trust a verdict of `ebpf/verifier`

`ebpf/verifier` judges an eBPF program as the verifier of a given Linux
release would. It walks every path of the program and tracks what each
register and stack slot holds.

The kernel refused none of the programs it accepted in the comparison with real
kernels below. Of 300,000 [random loop programs](#loops-inside-loops) that it
accepts, Linux 6.18 refuses one. A program it refuses or leaves unverified may
still load in the kernel. Its answers hold for the kernel and the load settings you give
it, so [give it what you know](#what-you-have-to-supply).

The comparison cannot show a mistake in a kind of program that it does not
contain. Treat verified as strong evidence, and still load the program on the
kernel you ship to.

## The three answers

| Answer | `verifier.Verify` returns | `ebpf.New` with `ebpf.WithVerifier` | What it tells you |
|---|---|---|---|
| Verified | a `*verifier.Result` | creates the VM, and `VM.Unverified` returns nil | The walk found every load, store, helper call and exit safe on every path, under the kernel and load settings you gave. |
| Refused | a `*verifier.Error` | fails with that error | The walk found an instruction the kernel refuses. `Error.Insn` is the instruction, `Error.Msg` is worded as the kernel's log words it, and `Error.Kind` sorts it into a class such as `mem-access` or `complexity`. |
| Unverified | an error wrapping `verifier.ErrNotImplemented` | creates the VM, and `VM.Unverified` returns the reason, wrapping `ebpf.ErrNotVerified` | The program uses something the package has no rules for. This is neither a yes nor a no. The message names what was missing and, when there is one, the instruction where the walk stopped. |

An unverified program still runs in the interpreter. Its memory safety then
rests on the interpreter's run-time checks, as it does without a verifier.

```go
vm, err := coll.NewVM("xdp_prog",
	ebpf.WithKernel(bpf.KernelVersion{Major: 6, Minor: 1}),
	ebpf.WithVerifier(verifier.New()))
var refused *verifier.Error
switch {
case errors.As(err, &refused):
	fmt.Println("refused:", refused) // for example: insn 0: R2 !read_ok
case err != nil:
	log.Fatal(err) // not a verdict: the maps or externs could not be made
case vm.Unverified() != nil:
	fmt.Println("unverified:", vm.Unverified())
default:
	fmt.Println("verified")
}
```

A verdict does not depend on how fast the machine is. The walk stops at the
kernel's complexity limit, which counts processed instructions, so a slow
machine reaches the same verdict later.

## What you have to supply

The kernel's verifier sees more than the instructions: the program type, the
attach type, the flags and BTF of `BPF_PROG_LOAD`, and the kernel itself. Give
the package what you know. Where you give nothing, it assumes what the table
says.

| Input | How to give it | Without it |
|---|---|---|
| Program type | `Program.Type`, or `ebpf.WithProgramType` | Not judged. `ebpf/object` takes it from the section name. |
| Kernel | `verifier.WithKernel` or `WithFeatures`, or the same options of `ebpf.New` | The newest release this module knows, with every feature present. A target counts as x86_64 with the JIT on unless its feature set names another architecture. From Linux 7.4 that gives a program 2048 bytes of stack on x86_64 and arm64, and 512 if it calls `bpf_clone_redirect`. |
| Attach type | `Program.AttachType`, or `ebpf.LoadInfo.AttachType` | `Verify` takes 0, as the kernel does when a loader sends 0. A `Checker` without `LoadInfo` leaves `cgroup_sock_addr` programs unverified, and requires a `cgroup_sock` program to pass both the `sock_create` and the `post_bind` hooks. |
| BTF and func_info | `Program.BTF` and `Program.FuncInfo`, or `ebpf.LoadInfo` | Every subprogram is checked as a static function, in the state of each call. The kernel checks a global function on its own, for any argument its type allows, from Linux 5.6, so it may refuse an object whose instructions are accepted here. |
| License | `Program.GPL`, or `Checker.GPL` together with `LoadInfo.License` | `Program.GPL` is false, and `verifier.New` sets `Checker.GPL`. With `LoadInfo`, an empty license is not GPL-compatible, as for the kernel, and the GPL-only helpers are refused. |
| Load flags | `Program.Flags`, or `LoadInfo.Flags` | No flags: the program does not sleep, and only stack and atomic accesses must be aligned. Set `FlagStrictAlignment` for an architecture without efficient unaligned access. |
| Kernel BTF | `verifier.WithKernelBTF`, for example from `btf.LoadKernel` | fentry, fexit, `tp_btf`, LSM and iterator programs are not judged, nor are loads through BTF pointers and uses of per-CPU kernel variables. A call that the program skips when the kernel lacks the kfunc counts as reached. |
| Privilege | `verifier.WithUnprivileged` | A load with `CAP_BPF` and `CAP_PERFMON`. |
| Map contents | `MapSpec.Frozen` and `MapSpec.Value`, or a frozen `maps.Array` | The values of a map are unknown. `ebpf/object` freezes `.rodata`, so its values count as known, as they do for the kernel. |

`ebpf/object` fills in the program type and `LoadInfo` for every program of an
object: attach type and target, the sleepable flag, the license, BTF and
func_info. With `object.Collection.NewVM`, the kernel and the kernel BTF are
what is left for you.

`kernel.Mainline` describes a mainline release. A distribution kernel often has
features of a later release, so describe it with a
[profile](profiles.md) where one exists.

## Checked against real kernels

<!-- verifier-numbers:begin -->

These numbers change with the verifier. Each part names the file they come
from.

### Kernel selftests

The kernel's own verifier selftests, built from Linux 7.3, were loaded into 14
mainline kernels in disposable qemu guests: 4.19.322, 5.4.296, 5.10.270,
5.15.221, 6.1.196, 6.6.166, 6.12.123, 6.18.70, 6.19.12, 7.0.13, 7.1.12, 7.2.7,
7.3.10 and 7.4. The package then judged every program that a kernel accepted or
refused, as that release.
[`matrix.md`](../ebpf/verifier/testdata/oracle/matrix.md) has the counts per
kernel and [`known_gaps.tsv`](../ebpf/verifier/testdata/oracle/known_gaps.tsv)
the programs.

| | cells |
|---|---:|
| judged by a kernel | 27,557 |
| same verdict | 24,849 (90.2%) |
| refused here, accepted by the kernel | 231 |
| accepted here, refused by the kernel | 0 |
| unverified | 2,477 |

Per kernel, the same verdict ranges from 86.7% (6.1.196) to 99.6% (4.19.322).
Most of the gap on newer kernels is unverified programs: 3 on 4.19.322 and 202
on 7.4. The 47 clang fixtures of `ebpf/testdata/clang` agree on all
14 kernels.

### Cilium

Cilium v1.20.6 builds its datapath objects for several kernels and loads them
in its CI. The 100 objects, set up as the first of its CI configurations sets
them up, were loaded into 5.10.270, 6.1.196 and 7.4, each into the kernel it
was built for, and judged here as that release.
[`kernel-agreement.md`](../internal/harness/cmd/bpf-census/testdata/kernel-agreement.md)
has the reasons and
[`kernel-verdicts.tsv`](../internal/harness/cmd/bpf-census/testdata/kernel-verdicts.tsv)
the programs.

| Kernel | Programs | Verified here and loaded | Refused or unverified here, loaded | Verified here, refused by the kernel | Refused by both |
|---|---:|---:|---:|---:|---:|
| 5.10 | 696 | 686 | 0 | 0 | 10 |
| 6.1 | 647 | 647 | 0 | 0 | 0 |
| 7.4 | 699 | 699 | 0 | 0 | 0 |

The 10 programs that both refuse call a global function with a pointer to
memory as an argument, which Linux 5.10 does not support.

### Tetragon

The pinned Tetragon objects of v1.8.0 were loaded into 5.4.296, 6.1.196, 7.3.10
and 7.4, each judged here as that release.
[`tetragon-agreement.md`](../internal/harness/cmd/bpf-census/testdata/tetragon-agreement.md)
counts them and
[`tetragon-verdicts.tsv`](../internal/harness/cmd/bpf-census/testdata/tetragon-verdicts.tsv)
has the programs.

| Kernel | Verifies here | Loaded (confirmed) | Refused by the kernel (unsound) | Loads, not verified here | Both refuse | No kernel verdict |
|---|---:|---:|---:|---:|---:|---:|
| 5.4 | 55 | 55 | 0 | 10 | 8 | 1 |
| 6.1 | 103 | 103 | 0 | 0 | 4 | 0 |
| 7.3 | 134 | 134 | 0 | 0 | 4 | 0 |
| 7.4 | 134 | 134 | 0 | 0 | 4 | 0 |

The load check resolves the kfunc and ksym externs against the running
kernel's vmlinux BTF and `/proc/kallsyms`, the way libbpf does at load time. A
weak kfunc the kernel lacks is poisoned, as libbpf poisons it: the call becomes
one of a helper that does not exist, so a program that guards the call loads
and the kernel prunes the dead branch, while one that reaches it is refused.
7.3 and 7.4 confirm every program they verify, and so does 6.1: its 43 programs that
use the open-coded `bpf_iter_num` iterator, which arrived in 6.4, guard the
call, so on 6.1 it is dead and the kernel loads them.

On 5.4 the programs that call the weak `bpf_strncasestr` load where the kernel
prunes the guarded call. `ebpf.New` gates that kfunc to a later kernel and
refuses them here, so they count as loaded but not verified. Two of them 5.4
refuses outright, because it does not allow tail calls in a program with
bpf-to-bpf calls. The one program with no kernel verdict is the program
iterator, whose attach target `bpf_iter_bpf_prog` is not in 5.4's BTF; the
objects-in-VM oracle judges it. The programs both refuse set a kprobe return
value with `bpf_override_return`, which the test kernels do not allow, and on
5.4 the fmod_ret programs, which need a newer kernel.

### Public tools

The 1,093 programs of nine public projects (bcc, libbpf-bootstrap,
ebpf_exporter, xdp-tools, tracee, Falco, the sched_ext examples, retsnoop and
bpftool) were loaded into 6.1.196, 6.12.123 and 7.4, and judged here as that
release.
[`tools-agreement.md`](../internal/harness/cmd/bpf-census/testdata/tools-agreement.md)
counts them and
[`tools-verdicts.tsv`](../internal/harness/cmd/bpf-census/testdata/tools-verdicts.tsv)
has the programs. For the kernel, an array that the object leaves without a
size got one entry. The package leaves a program that uses such an array
unverified unless `bpf-verify -map` sizes it.

| Kernel | Verified here and loaded | Refused here, loaded | Unverified here, loaded | Verified here, refused by the kernel |
|---|---:|---:|---:|---:|
| 6.1 | 604 | 14 | 303 | 0 |
| 6.12 | 621 | 3 | 309 | 0 |
| 7.4 | 618 | 2 | 304 | 0 |

On 7.4, 468 programs are unverified: 304 that the kernel loads, 5 that it
refuses and 159 that the harness loader could not prepare. The reasons are:

| Reason | Programs |
|---|---:|
| An array without a size | 273 |
| An attach target, kconfig value or kernel symbol that the loader supplies, or a kfunc that the kernel lacks | 101 |
| `struct_ops` programs (all of them sched_ext schedulers) | 28 |
| The XDP redirect maps `devmap`, `devmap_hash` and `xskmap` | 11 |
| `cgrp_storage` maps | 11 |
| An ambiguous CO-RE relocation | 10 |
| The counter ranges of [Linux 7.4 loops](#loop-counters-on-linux-74) | 5 |
| Other helpers, kfuncs and BTF pointer uses, none in more than 9 programs | 29 |

None of the test kernels has sched_ext, so no kernel could check rules for
these programs, and `struct_ops` is not judged. The 6.1 refusals are mostly the
[histogram slots](#histogram-slots-on-linux-61).

<!-- verifier-numbers:end -->

## What is not judged

These programs come back unverified. The message names what was missing.

- Program types: `lwt_seg6local`, `lirc_mode2`, `struct_ops`, `ext`
  (freplace) and `netfilter`. Also `syscall` programs before Linux 5.14 or with
  an arena map, and `cgroup_sock_addr` programs whose attach type is not known.
- Iterator programs (`iter/`) for anything but `bpf_prog`, `bpf_map`,
  `bpf_link` and `task`. The tracing programs that are judged need the kernel
  BTF, an attach target, a GPL-compatible license and Linux 5.10 or later. An
  iterator program is judged when it calls no kfunc and only common helpers and
  `bpf_seq_write`. An `fmod_ret` program is judged on the functions whose names
  start with `security_` and on `bpf_modify_return_test`: the kernel BTF does
  not show which other functions a kernel lets one modify. Sleepable fentry,
  fexit, `fmod_ret`, `tp_btf` and iterator programs are not judged, nor are
  sleepable LSM programs on hooks the package has no record for.
- In `tp_btf` programs, a tracepoint that passes a struct of more than 8 bytes
  by value, and the helpers `bpf_get_func_arg`, `bpf_get_func_arg_cnt` and
  `bpf_get_func_ret`. From Linux 6.12 the kernel refuses a load through some
  pointer arguments before their null check, and hands out others as numbers.
  The package takes these from measurements of the tracepoints of the pinned
  kernels; for a tracepoint that none of them has, a load through a pointer
  argument before its null check is not judged. The same holds for an argument
  on which the measured releases around the target release disagree.
- Programs that use a map type the package does not implement, among them
  the XDP redirect maps (`devmap`, `devmap_hash`, `cpumap` and `xskmap`) and
  `cgrp_storage`.
- `bpf_task_storage_get` and `bpf_task_storage_delete` with a task other than
  the one from `bpf_get_current_task_btf`, and all three helpers before Linux
  5.15.
- `bpf_task_pt_regs` with a task other than the one from
  `bpf_get_current_task_btf`, an argument of the hook or a member that the
  kernel trusts, and outside kprobe, tracepoint, raw tracepoint, perf event,
  tracing, LSM and syscall programs.
- A pointer to a kernel object that the program moves by a number that is not
  constant, moves before its null check, or moves while it holds a reference.
- `bpf_ima_file_hash` and `bpf_ima_inode_hash` with a pointer other than an
  argument of the hook, the `file` of a `struct linux_binprm` or the `f_inode`
  of a `struct file`. `bpf_ima_inode_hash` is judged from Linux 5.15 and
  `bpf_ima_file_hash` from 6.1.
- A helper without a prototype in the package, and a helper in a program type
  whose rules for it the package does not have. Of the two helpers that take a
  cgroup array, `bpf_skb_under_cgroup` is not judged in tracing and LSM
  programs, and `bpf_current_task_under_cgroup` is not judged in `sock_ops`,
  `sk_skb`, `sk_msg`, `sk_reuseport` and `sk_lookup` programs, which have it
  from Linux 6.18.
- On Linux 7.4, a pointer to a kernel object as the memory argument of a
  helper, such as a map key.
- On Linux 7.4, a call through a register (`callx`), an exit that unwinds
  (source register 1) and the `may_goto` that follows a call to catch such an
  exit.
- `bpf_iter_task_vma_new` before Linux 6.12, with a task other than the one from
  `bpf_get_current_task_btf`, or outside kprobe, tracepoint, raw tracepoint and
  perf event programs.
- A kfunc that the package does not implement, and the task, cgroup and
  cpumask kfuncs in some program types and releases.
- Some uses of kptrs. The package judges programs on Linux 6.1, for
  unreferenced fields, and on 6.6 and later, in the values of array, hash, LRU
  hash and per-CPU maps. A load from a field and `bpf_kptr_xchg` need the
  kernel BTF. Not judged are per-CPU kptrs, objects that the program allocates,
  fields in inner maps and in tracing programs that attach to a function, and
  acquiring a task that was reached through a member of a loaded one.
- Some uses of per-CPU kernel variables (`__ksym` with `bpf_this_cpu_ptr` or
  `bpf_per_cpu_ptr`), which need the kernel BTF: a variable that is an array or
  an enum, a pointer member of a variable that is a struct, and before Linux
  6.6 a variable declared through a typedef of a struct.
- Some uses of timers: one in the values of an inner map, one in a fentry,
  fexit or LSM program, a timer callback that makes a tail call, one that takes
  a spin lock before Linux 6.6, and in a sleepable program one that calls a
  global function or a kfunc.
- A call chain that fits the stack limit only with the smaller stack frames of
  the kernel's JIT, and one that needs them to keep the callers of a
  function that makes a tail call below 256 bytes.
- Some loops and callbacks: a `bpf_loop` call before Linux 6.1, and iterator
  loops and callback iterations whose states do not converge. Linux 6.1 checks a
  callback as if it ran exactly once. A program that would fail there with no
  iteration or with a second one is not judged.
- Some arguments of global functions: a pointer to a type of zero bytes, to a
  type whose name the kernel gives a meaning (such as `bpf_dynptr`), or to
  memory on Linux 5.11 to 5.14. Also the tags `arg:trusted`, `arg:untrusted` and
  `arg:arena`.
- Some uses of BTF pointers, dynptrs, iterators, jump tables and spin locks.
  The message says which.

## Known differences

Most differences are programs that the package refuses or leaves unverified and
the kernel loads. One random loop program on Linux 6.18 goes the other way.

### Too large

The walk does not skip the same paths as the kernel, so it processes a different
number of instructions. On some programs the kernel skips more. A program that
the kernel loads can then pass the limit of 1,000,000 processed instructions
here, and is refused with the kernel's message `BPF program is too large`.

No Cilium program reaches the limit. Of the 2,032 that load and verify, the
walk processes more instructions than the kernel for 597, at most 3.7 times as
many, and fewer for 1,434. The highest count is 239,344.

### Selftests refused here

231 selftest cells are refused here and accepted by the kernel.
[`known_gaps.tsv`](../ebpf/verifier/testdata/oracle/known_gaps.tsv) marks them
with `x`.

### Stricter helper arguments

These uses of tracing helpers and contexts are refused here on some releases
that load them:

- `bpf_get_stack` that writes to a map with `BPF_F_RDONLY_PROG`, up to Linux 6.1
  in fentry, fexit, LSM and raw tracepoint programs.
- `bpf_perf_event_output` in an LSM program that sends the memory of a kernel
  object straight from its pointer, on Linux 6.6 and 6.12.
- The result of `bpf_get_stack` used as an offset after a check of its low 32
  bits alone, from Linux 6.12. A check of the whole register is accepted.
- An LSM program that returns the hook's own return value unchecked, from Linux
  6.12.
- An LSM program that writes to its context, on Linux 7.0 to 7.2. This is the
  kernel bug CVE-2026-139661.

### Histogram slots on Linux 6.1

The package refuses 12 bcc programs on 6.1 that the kernel loads, each with
`invalid access to map value` at a histogram update. In `runqlat` the refused
path follows a jump that no run takes: the slot is 32 or 33, and the program
jumps when 25 is above it.

### Pointers moved below their start

From Linux 7.1 the kernel holds one offset for a pointer, constant moves
included, and refuses an access while that offset may be negative, although the
offset of the instruction brings the access back into the object. 7.0 and older
load `r0 += -1` followed by a read at `r0 + 8` of a map value; 7.1 and later
refuse it with `unbounded memory access`, and so does the package for each
release.

7.1 also loads a program that subtracts a bounded unknown from a pointer that a
constant moved far enough up, such as `r0 += 8; r0 -= r6` with R6 at most 3.
The package refuses it on every release.

### Packet bounds on Linux 7.1 and 7.2

A kernel bug, fixed in Linux 7.3 by upstream commit b88822d2584f, makes Linux
7.1 and 7.2 refuse some loads from the packet that are in bounds, when the
pointer is at a variable offset. The package refuses them too, with the message
those kernels print. The same bug lets those kernels accept some loads that are
out of bounds, which the package refuses on every release.

### Loops inside loops

At the return from a `bpf_loop` callback, and when a `may_goto` loop goes round
again, the kernel forgets a value that changed, unless it already knows that the
program relies on it. When it learns that depends on the order in which it walks
the paths and on where it ends them early.

Loops can lie in one another when a `bpf_loop` callback calls `bpf_loop`, or a
program has both `may_goto` and `bpf_loop`. In such a program the package
forgets every value that changed. If a check fails after that, the program is
unverified, since the kernel may have kept the value.

Random programs with `bpf_loop` and `may_goto` loops were generated until the
package had accepted 300,000, and these were loaded into Linux 6.12.123,
6.18.70, 7.3.10 and 7.4. Linux 6.18.70 refuses one of them and the other three
releases refuse none. It has a single `may_goto` loop, and the kernel follows a
path in it further than the package does.

Of the random programs that a kernel accepts, about 5% are unverified here,
and about 18% of those in which a callback calls `bpf_loop`.

### Loop counters on Linux 7.4

From Linux 7.4 the kernel takes one exit test of a loop as the bound on its
iterations and gives each counter that changes by a constant the range of all of
them, when a path enters the loop and again at each jump back. It then checks
values that no run has, without regard to the other ways out, and refuses
programs that 7.3 loads. In one such loop R6 counts up from 0, the loop ends
when R6 reaches 17, and it jumps back only while R6 is above 6. It runs once.
Linux 7.4 checks a read at offset R6 of a 16-byte map value for every R6 up
to 16.

For releases from 7.4, a program with such a loop that passes the walk is walked
a second time with those ranges. If the second walk fails, the program is
unverified, and the reason begins with `a counted loop whose counter Linux 7.4
gives the range of one exit test`. The second walk assumes ranges no narrower
than the kernel's, so some programs that the kernel loads are unverified:

- Of 1,500 random loop programs, 11 are unverified on 7.4 for this reason. The
  kernel refuses three of them.
- Of the public tools that were compared with the kernels (bcc, tracee, Falco
  and others), five programs of tracee are unverified on 7.4 for this reason,
  and 7.4 refuses all five.

The kernel computes these ranges only for a privileged loader, and the package
walks a program a second time only then.

## Related pages

- [Kernel profiles](profiles.md) describe distribution kernels.
- [Testing](testing.md) explains how the selftest corpus is built and loaded.
- [The oracle README](../ebpf/verifier/testdata/oracle/README.md) describes the
  recorded kernel verdicts and how to regenerate them.
