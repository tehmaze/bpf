// Package tetragondiff compares the pure-Go machine that runs Tetragon's
// generic kprobe, LSM and uprobe programs with a real kernel running the same
// programs.
//
// The Tetragon objects are GPL-licensed and are not part of this repository.
// A test loads the same release object twice. [github.com/tehmaze/bpf/internal/harness/tetragonvm/bpfpolicy.Machine]
// runs it in the interpreter, and the kernel gets it with bpf(2). Both are
// built against the BTF of the running kernel, so the layouts the programs
// read through CO-RE agree. The maps of a hook are written once through the
// [github.com/tehmaze/bpf/internal/harness/tetragonvm/bpfpolicy.MapWriter]
// interface, to the machine and to the kernel maps, and the feature mask and
// the other read-only data of the machine are copied into the kernel object
// before it loads. The tail calls are linked as the machine links them: every
// program a program array names goes into its slot.
//
// A step of a corpus case is then run twice. The machine enters the hooked
// function with the call the step makes. A child process, pinned to CPU 0 and
// held on a pipe, makes the real system call with the workload helper of the
// VM harness, after the execve map of the kernel got the entry for the child
// from the same code that fills the machine's ([bpfpolicy.Machine.WriteProcessTo]),
// before any program ran. The programs are attached as kprobes (and kretprobes)
// through the kprobe PMU, and they send their events to the ring buffer of the
// object, or, for the objects of kernels before 5.11 that have none, to a perf
// event on CPU 0 in the slot 0 of its perf event array. LSM programs attach to their bpf_lsm_
// hook and need a kernel booted with bpf in its lsm= list; uprobe programs
// attach through the uprobe PMU to a function of the test binary.
// [Compare] reports every difference in what the programs did: whether they
// posted, the action of the event, the bytes of its arguments, whether the
// process was killed, and the value a system call returned when an action
// overrides it. The header of an event is
// compared only to explain a difference, with the fields that differ by nature
// masked out (see [HeaderMask]).
//
// The test, TestKernelDiff, is opt-in. It skips unless TETRAGON_DIFF is 1, and
// it loads programs, so it belongs in a disposable kernel (the loadcheck VM
// runner). TETRAGON_DIFF_DIR names the directory with the extracted bpf_*.o
// files, which defaults to the cache of internal/tetragonobj, and
// TETRAGON_DIFF_CORPUS the corpus of recorded cases, which defaults to the
// one in the repository. The corpus cases are those of tetragon/testdata/oracle;
// the policy of a case is what the machine and the kernel are loaded with, and
// the step names are the ones of its scenario. The recorded outcomes of the
// real agent are only a sanity check on the machine.
//
// TestKernelDiffMulti does the same for the kprobe-multi objects, which the
// agent uses by default. All hooks of a policy share one program set: the
// machine is filled hook by hook with the index of the hook (LoadAt), and
// the kernel maps get the same bytes (WriteHookTo). One kprobe_multi link
// attaches the entry program to the symbols of all hooks, each with the index
// of its hook as cookie, and a second link with the return flag attaches the
// return program. The agent uses kprobe multi where a program with the expected
// attach type kprobe_multi loads and can be linked to vprintk; the test makes
// that probe, and skips with the value of CONFIG_FPROBE when it fails, which is
// the case below Linux 5.18 ([MultiMinKernel]). [Plan.MultiUse] says whether the
// agent loads a policy this way. It does not when the recorded run has
// --disable-kprobe-multi, when a hook is not a kprobe, or when two hooks name
// the same function, which the agent refuses with kprobe multi; the test
// skips those. The hooks of one set send to one ring and an event does not
// name its hook, so a step must reach one hook only. The recorded
// run says which hooks post for each step.
//
// The kernel side is Linux only. On other systems the test skips.
//
// # Known gaps
//
// Linux 4.19 is not compared: the test skips there.
//
// Kernels before 6.1 take the v511 object (5.11 and later) or the v53 object
// (5.3 to 5.10). Both sides run the instructions that libbpf's rules leave for
// the kernel: before 5.5 the probe read helpers become bpf_probe_read and
// bpf_probe_read_str, and before 6.1 a call of a weak kfunc that the kernel
// lacks becomes a call of a helper that does not exist, which the verifier
// ignores in code it never reaches. Before 5.10 a program cannot have both
// bpf-to-bpf calls and tail calls, so the CEL functions are left out, as the
// agent does: see [DropCEL]. [LegacyRewrite] makes the function that
// the kernel loader and the machine (through its instruction option) apply.
// On 5.11 and later only the weak kfunc rewrite applies, and only below 6.1; on
// 6.1 and later nothing changes.
//
// The LSM sensor takes the v61 object from 6.1 and the v511 object from 5.11,
// and below that the plain objects, which have no ring buffer (the events go
// to the perf event array) and no IMA hash map. The agent loads the sensor
// where a BPF LSM program loads and attaches, which is from Linux 5.7, so the
// plain objects run on 5.7 to 5.10 and the LSM case skips on 5.4. The kernel
// also needs bpf in its lsm= list. The uprobe sensor takes v61, v511 and,
// below 5.11, the v53 object.
//
// The uprobe case attaches to the test binary, which go test strips. The offset
// of the target comes from the symbol table if there is one and else from the
// function table of the Go program, which a stripped binary keeps.
//
// Linux 6.19 refuses generic_kprobe_process_event of the v61 object, and the
// event programs of the LSM and uprobe objects the same way. With the
// same object and loader the verifier processes the program in 24,780
// instructions (1,614 states, peak 741) on 6.18.67 and in 20,122 (1,361
// states, peak 1,051) on 7.0.13. On 6.19.12 it reaches its limit of 1,000,000
// instructions (39,543 states, peak 75,092, at most 42 per instruction). The
// cause is a difference in state pruning in that release. No upstream report
// or fix that names it was found, and the 6.19.y series is end of life; its
// last release, 6.19.14, was not measured. The test skips a refusal at the
// verifier's limit on 6.19 and fails on any other refusal, or on this one on
// another release.
//
// The policy followchildren is a multi case. Its steps that exec run in a
// helper that execs the test binary again ([RunChild], operation exec): the
// process keeps its pid, the entry describes it as it is when it makes the
// call (the binary it ended in, and the ones it ran before in Step.Execs), and
// no program the differential loads writes to the execve map, so the kernel's
// entry stays as it was written. The recording is silent for those steps,
// because the second hook has no followChildren and the hooks share the
// options of selector 0; it shows that sharing, not a section that follows.
// followchildren-own-in and followchildren-own-notin ([OwnMultiCases]) have
// one hook that follows and steps of our own, with no recorded run: the kernel
// and the machine are compared with each other, given the same entry, and the
// machine is checked against what the policy says. They test the filter of the
// programs and the contents of the maps that the model writes. Three steps
// give the process an entry with a parent binary and no exec of its own (the
// parent listed, the same backfilled, another parent): they test what the
// filter does with the entry it is given, whatever the real parent of the helper
// is, and after each the sets and generation in the kernel's entry are read
// and compared with the machine's. They do not test
// what the exec sensor of the agent writes into the entry when a process
// execs, which no recording shows yet. The two filename_monitoring cases have two
// hooks that both return, with the ranks 0 and 1 as cookies of the return
// link. The steps of their scenarios (a write or a read of a file) reach only
// the first hook, security_file_permission, so the plan adds steps of its own
// ([ownSteps]) that map a file, which call security_mmap_file, the second
// hook. The helper operation for them, mmap, is in [RunChild]. The recorded run
// has no such step, so the posts come from the policy. The return events of a
// set carry the func_id of their hook, which is how two swapped ranks show up:
// the return event of the mmap hook arrives with the id of the other hook, and
// the step fails.
// return-matchreturnargs is compared with one program set per hook, as the
// agent ran it; its recorded events include those of the helper's startup, so
// the posts of each step come from the policy. The sock cases of the corpus
// name tcp_connect more than once, which kprobe multi refuses.
//
// sock-multi-shared-maps hooks tcp_connect and tcp_close, so a connect step
// makes two calls: the connect, then the close of the socket, which the
// machine enters on the second hook with the socket as the recorded run shows
// it at close (state TCP_CLOSE, the remote address, no remote port, no local
// address or port: [closedSock]). Nothing of that socket is read from the
// kernel's event, so the whole record of it is compared. The events of the two
// hooks share a ring and are told apart by func_id: the kernel's configs get the
// index of the hook plus one there, which the machine's events are not read
// for. A step may reach several hooks of a set when they are on different
// functions.
//
// The guest kernels are built without CONFIG_BPF_KPROBE_OVERRIDE, so the
// kernel refuses the override program. The test notes the refusal and
// carries on without an override.
package tetragondiff
