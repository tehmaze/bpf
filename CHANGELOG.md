# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project intends to follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Package `bpf`: classic BPF decoder and encoder (`Decode`, `Encode`), a
  `tcpdump -dd` parser (`ParseDD`), kernel-compatible validation (`Validate`)
  and a virtual machine (`New`, `NewRaw`, `VM.Run`, `VM.RunPacket`,
  `VM.RunMeta`) that is immutable and safe for concurrent use.
- Instruction types shared with `golang.org/x/net/bpf` as type aliases.
- Kernel-faithful classic BPF semantics: out-of-bounds loads and division by a
  zero X end the program with verdict 0, shifts by X use the low five bits,
  wire length is kept apart from captured length (`RunPacket`).
- All Linux ancillary loads (`SKF_AD_*`) through `Metadata`, including VLAN
  tag, packet type, interface index, payload offset and netlink attributes, and
  negative `SKF_LL_OFF` / `SKF_NET_OFF` offsets.
- Seccomp mode: `ValidateSeccomp`, `WithSeccomp`, `SeccompData`,
  `VM.RunSeccomp` and the `SeccompRet*` constants.
- Package `ebpf`: instruction codec (`Decode`, `Encode`) that round-trips
  unknown opcodes, LLVM-syntax disassembly (`Instruction.String`), a
  structural verifier (`Verify`) and an interpreter (`New`, `VM.Run`,
  `VM.RunContext`) with a bounds-checked memory model, an instruction limit,
  atomics, bpf-to-bpf calls and the v4 instruction set additions.
- eBPF helpers: map lookup, update and delete, `ktime_get_ns`, `trace_printk`,
  `get_prandom_u32`, `get_smp_processor_id`, `tail_call` and
  `get_current_pid_tgid`; custom helpers through `HelperSet` and `WithHelpers`.
- Package `ebpf/maps`: `Array`, `Hash` and `ProgArray` maps with kernel update
  flags and errors, and `Errno`.
- Testable examples for all three packages, package documentation and a README.
- Test fixtures checked against independent oracles: libpcap/tcpdump, Linux
  libpcap extension bytecode, the kernel's `lib/test_bpf.c`, libseccomp's
  simulator, `llvm-objdump`, the `bpf_conformance` suite (MIT), clang-compiled
  programs against native execution, and tshark-derived map contents. See the
  README for counts and for how to regenerate them.

### Known limitations

- No ELF loader, assembler or pcap-expression compiler in the public API.
- No BTF; kfunc calls are rejected.
- The eBPF verifier is structural only and accepts loops.
- The eBPF guest is little endian.
- No license file yet.
