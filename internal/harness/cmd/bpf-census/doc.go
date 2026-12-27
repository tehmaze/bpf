// Command bpf-census judges the programs of the Cilium CI objects and of the
// pinned Tetragon release with the tracking verifier, through
// [object.Collection.NewVM], on the kernels their loaders would load them on,
// and counts why each comes out verified, refused, unverified or out of time.
// The programs load in practice, so a refusal is a suspected verifier bug.
//
//	go run -C internal/harness ./cmd/bpf-census -source all -out build/census.tsv
//	go run -C internal/harness ./cmd/bpf-census -summary build/census.tsv
//
// -source picks cilium, tetragon or all. The Cilium CI objects come from
// -cilium. The build suffix of each names its kernel: _510 is 5.10, _61 is
// 6.1, and the net-next builds go on the newest pinned series. The build
// number matches one of the option files in Cilium's bpf/complexity-tests.
// The Tetragon objects come from -tetragon, the cache of
// internal/tetragonobj. A Tetragon object runs on the kernels where the
// agent picks it: _v61 from 6.1, _v511 from 5.11 to 6.0, _v53 from 5.3 to
// 5.10, and the plain object below the first variant its family has.
// Families that need a newer program or attach type start later. The _v310
// objects, for 3.10 kernels, never run.
//
// -source tools judges the objects of public tools that toolsobj/build.sh
// wrote to -tools, on the kernels of -kernels, by running cmd/bpf-verify, one
// process per object and kernel, built from the root module unless -bpf-verify
// names it. The source of their rows is tools/ and the project, and the kernel
// BTF of every series must be cached. When a run over a whole object times out
// or crashes, each program is run by itself. A crash and an object that
// bpf-verify cannot read are "not built" rows. -summary counts the tools
// together and then per project.
//
// -cilium-config sets the load-time constants of the Cilium objects, the
// __config_ variables of .rodata.config. With "defaults" an object keeps the
// values it holds. With "ci" an object is judged once per load of Cilium's
// verifier complexity test (pkg/datapath/loader in v1.20.6), with the
// constants that load sets. That test sets a few constants on every load,
// switches others on one at a time and tries enable_lrp both ways. Its rows
// have the source cilium-ci, and the object name carries the load's number,
// as in bpf_lxc_510_1.o#3.
//
// With either setting, the census marks the tail calls that Cilium's loader
// drops, and judges them all the same. A program declared for a slot of
// cilium_calls is dropped when no static tail call in live code reaches it,
// starting from the programs that are not tail calls. A branch that
// compares a value loaded from a read-only section with a constant goes only
// the way that value decides; every other branch goes both ways. The
// cilium_loader column says "loads" or "drops", and -summary counts the
// programs that the loader drops apart from the others.
//
// Each program goes through NewVM with the verifier, the mainline feature
// set of its kernel, the default kfuncs and the kernel's ksyms. CO-RE
// relocations and the verifier use the cached BTF of that kernel; 4.19 has
// none. Tetragon's generic LSM, fentry and fexit programs name a placeholder
// hook that the agent replaces from a policy, so they are judged at file_open
// and security_file_open instead.
//
// One worker process judges one object on one kernel. A program that gets
// no verdict within -timeout counts as a timeout, and a new process goes on
// from the next program. The table has one row per program and kernel:
// source, object, program, type, kernel, result, message, notes and
// cilium_loader. The message is the full error, with the instruction number
// of a rejection. The notes say what of the loader the census leaves out,
// such as load-time constants, pinned maps and the programs a loader skips.
//
// The rows of each object and kernel go to the -out file with ".partial"
// added as soon as they are judged. Run the same command again after an
// interruption and it skips what that file already holds; the sorted table
// replaces it at the end.
//
// -summary prints, per source and kernel, the count of each result, and for
// each result other than verified the reasons ranked by number of programs,
// with one program that shows each.
//
// testdata/kernel-verdicts.tsv holds, for every program of the Cilium CI
// objects at CI load 0, the census result and what the kernel the build
// targets made of it; testdata/kernel-agreement.md counts them per kernel
// and reason. The "#" lines of the first name the commit the census ran on,
// the Cilium release, the SHA-256 of the objects and the kernel images.
//
// A count of zero for programs that only the census accepts says nothing about
// nested bpf_loop calls. The verifier accepts a few such programs that the
// kernel refuses; docs/verifier.md describes them.
//
// TestKernelAgreement judges the first build of every program family again,
// leaving out the programs refused as too large. It fails when a program
// that verified no longer does, when the census accepts one the kernel
// refuses, or when the objects are not the ones named; it skips only when
// the object cache is missing or under -race. It never changes the files: a program that
// does better than recorded is logged, and both files are written afresh
// from one full run. For that, run the census with -cilium-config ci
// -cilium-load 0, get the kernel's verdicts with TestCiliumKernelStats in a
// disposable kernel, and then:
//
//	BPF_CENSUS_TABLE=<census table> BPF_CENSUS_KERNEL_STATS=<kernel verdicts> \
//	BPF_CENSUS_COMMIT=<commit> go test -run TestKernelVerdictsFromTables ./cmd/bpf-census
//
// testdata/tetragon-verdicts.tsv and testdata/tetragon-agreement.md are the
// same comparison for the Tetragon objects, which no other committed test
// loads on a real kernel. The loader resolves the kfunc and ksym externs
// against the running kernel, the way libbpf does, so a program whose externs
// the kernel has is loaded and compared. A weak kfunc the kernel lacks, such
// as the open-coded bpf_iter_num iterator before 6.4, is poisoned as libbpf
// poisons it, so a program that guards the call loads and is compared. A
// strong extern the kernel lacks has no kernel verdict and is recorded as
// blocked, not refused; the objects-in-VM oracle backstops it. TestTetragonKernelSoundness fails when the kernel refuses a
// program the census verified. To refresh, run the census with -source tetragon, get each
// kernel's verdicts with TestTetragonKernelStats in a disposable kernel (one
// run per kernel, the pinned objects mounted at TETRAGON_DIR), concatenate the
// rows, and then:
//
//	BPF_CENSUS_TABLE=<census table> BPF_TETRAGON_KERNEL_STATS=<kernel verdicts> \
//	BPF_CENSUS_COMMIT=<commit> go test -run TestTetragonKernelVerdictsFromTables ./cmd/bpf-census
//
// testdata/tools-verdicts.tsv and testdata/tools-agreement.md compare the
// tools census with the kernel in the same way. TestToolsKernelStats loads
// each program of the objects in TOOLS_DIR with the maps it uses, sized as
// bpf-verify sizes them; the hidden functions of the object are static, as
// ebpf/object and libbpf make them. It cannot prepare struct_ops programs, programs with
// .kconfig externs, programs whose attach target the object or the kernel
// does not give, or those with a CO-RE relocation or a strong extern that the
// kernel cannot answer; they are recorded as blocked.
// TestToolsKernelSoundness fails when the kernel refuses a program the census
// verified. To refresh, run the census with -source tools, get each kernel's
// verdicts with TestToolsKernelStats in a disposable kernel, concatenate the
// TOOLS_STAT rows, and then:
//
//	BPF_CENSUS_TABLE=<census table> BPF_TOOLS_KERNEL_STATS=<kernel verdicts> \
//	BPF_CENSUS_COMMIT=<commit> go test -run TestToolsKernelVerdictsFromTables ./cmd/bpf-census
package main
