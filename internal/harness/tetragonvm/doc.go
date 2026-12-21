// Package tetragonvm runs the real Tetragon agent in a disposable qemu guest
// and records what it does, so that a pure-Go TracingPolicy evaluator can be
// checked against it.
//
// [Run] takes a TracingPolicy and a [scenario.Scenario]. It boots a pinned
// kernel through internal/vmrun with an initramfs that holds the pinned
// Tetragon release (the tetragon binary and its BPF objects), a driver
// ([guest]) and the workload helper (tvw). In the guest the driver starts the
// agent with the policy, waits until the agent reports that it is listening,
// runs the scenario steps and stops the agent with SIGTERM. The [Result] has
// the agent's JSON export ([Event]), the per-step outcomes (argv, pid, exit
// status or killing signal, and the helper's return value and errno), the
// agent log and the console. An enforcement shows in the outcomes as a
// SIGKILL or an overridden errno, and in the export as a process_kprobe event
// with the policy name and action.
//
// The agent is started as a plain process:
//
//	tetragon --bpf-lib /usr/local/lib/tetragon/bpf/ \
//	    --export-filename /tmp/tvm-out/export.json \
//	    --tracing-policy /tetragonvm/policy.yaml \
//	    --server-address unix:///var/run/tetragon/tetragon.sock \
//	    --metrics-server "" --gops-address "" \
//	    --enable-k8s-api=false --enable-cri=false \
//	    --log-level info --log-format text
//
// plus the scenario's agent_args.
//
// # Releases
//
// The Tetragon releases are pinned by tarball digest, one per architecture
// (amd64 and arm64), in releases.txt. A
// [Fetcher] downloads one into the user cache directory (CacheDir), verifies
// the digest and unpacks only the tetragon binary and the BPF objects. Nothing
// from a tarball is committed, because the BPF objects are GPL-2.0. Normal
// tests do not touch the network; the VM test runs only with TETRAGONVM=1.
//
// # Recording
//
// The tetragonvm-record command runs one policy and scenario and writes
// export.json, agent.log, outcomes.json, console.log and meta.json to a
// directory. internal/tetragon/testdata/smoke in the root module holds a small policy with a Sigkill and an
// Override action, its scenario, and a recorded run that the unit tests
// parse. To record it again:
//
//	go run -C internal/harness ./tetragonvm/cmd/tetragonvm-record \
//	    -policy ../tetragon/testdata/smoke/policy.yaml \
//	    -scenario ../tetragon/testdata/smoke/scenario.yaml \
//	    -out ../tetragon/testdata/smoke/recorded
//
// The guest is x86_64 by default and needs qemu-system-x86_64; KVM is used
// when /dev/kvm is usable, else TCG emulation, which is slower but works.
// With -arch arm64 ([Config.Arch]) the guest is an arm64 virt machine under
// qemu-system-aarch64, with the ci-kernels arm64 image and the arm64 Tetragon
// tarball; it runs natively under HVF on an arm64 Mac and under KVM on an
// arm64 Linux host. amd64 stays the reference. The arm64 recordings add to
// it: the smoke run is in internal/tetragon/testdata/smoke/recorded-arm64, and the oracle cases
// in support/tetragon/testdata/oracle-arm64. TETRAGONVM_ARCH=arm64 selects the
// arm64 guest for the VM test.
package tetragonvm
