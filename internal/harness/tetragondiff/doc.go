// Package tetragondiff compares the pure-Go machine that runs Tetragon's
// generic kprobe programs with a real kernel running the same programs.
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
// VM harness, after the execve map of the kernel got the entry that the machine
// built for the child. The programs are attached as kprobes (and kretprobes)
// through the kprobe PMU, and they send their events to the ring buffer of the
// object, as they do in the machine. [Compare] reports every difference in
// what the programs did: whether they posted, the action of the event, the
// bytes of its arguments, whether the process was killed, and the value a
// system call returned when an action overrides it. The header of an event is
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
// The kernel side is Linux only. On other systems the test skips.
package tetragondiff
