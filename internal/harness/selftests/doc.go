// Package selftests checks this module against the kernel's verifier selftests.
//
// It loads the Linux BPF verifier selftests and compares them with this
// module's verifier and interpreter. The corpus is the verifier_*.c programs
// and the dynptr tests (dynptr_success.c, dynptr_fail.c) of the kernel's
// tools/testing/selftests/bpf, compiled by build.sh into BPF objects that are
// kept outside the repository (they are GPL-2.0). [Load] reads such a
// directory with internal/testelf and returns one [Case] per runnable
// program, with the expectations that the kernel's test_loader derives from
// the BTF decl tags ([Expect]), and one [Skip] per function that the
// kernel would not run or that cannot be loaded.
//
// testelf has no CO-RE, kfunc or ksym support. With [WithObject], Load
// hands the functions that testelf rejects to ebpf/object, which handles all
// three; [WithTargetBTF] gives it the kernel BTF that CO-RE needs. The case
// keeps testelf's map definitions, so its maps are built the same way either
// way.
//
// # Tags
//
// [ParseExpect] re-implements the tag semantics of test_loader.c's
// parse_test_spec: __success and __failure, the __msg family (with {{regex}}
// parts), __retval and its special constants, __flag, __arch_*, __log_level,
// __caps_unpriv, __load_if_JITed, __btf_path, __auxiliary and the presence of
// __xlated, __jited, __stderr and __stdout. [MatchLog] is the matcher for
// message lists. The expectations of the unprivileged mode are parsed and
// inherited from the privileged mode as the kernel does, but nothing here
// runs in unprivileged mode.
//
// # Agreement
//
// [Evaluate] compares one case with this module, without a kernel. It runs
// ebpf.Validate and compares the verdict with the expected success or failure
// (the kernel's verifier is far stricter than ours, so false accepts are
// expected; a false reject is a bug or a missing feature), and it runs
// programs that expect a return value in the interpreter the way
// test_loader's do_prog_test_run does: a 64-byte zeroed packet, one
// repetition. The interpreter has no context model per program type, so a
// program that reads through r1 is reported as needing a context instead of
// as a mismatch. Every disagreement carries a short machine-readable
// category and a detail string. A [Result] is the JSON line that
// TestCorpus writes per case.
package selftests
