package seccomp

// This file contains code derived from runc,
// libcontainer/seccomp/patchbpf/enosys_linux.go at v1.2.5
// (https://github.com/opencontainers/runc/blob/v1.2.5/libcontainer/seccomp/patchbpf/enosys_linux.go).
//
// Copyright The runc Authors.
// Licensed under the Apache License, Version 2.0; a copy of the license is in
// third_party/LICENSE.runc and runc's NOTICE in third_party/NOTICE.runc.
//
// Modifications for this package: libseccomp's ScmpArch and ScmpSyscall
// became Arch and uint32, the cgo constants became their values, and the
// s390 special case was dropped (s390 is not an architecture here).
// generateEnosysStub and findLastSyscalls are otherwise runc's code. The port
// is the test oracle for CompileOptions.UnknownSyscalls.

import (
	"fmt"
	"testing"

	xbpf "golang.org/x/net/bpf"

	"github.com/tehmaze/bpf/cbpf"
)

const runcRetErrnoEnosys = uint32(ActErrnoBase) | 38

// Assume sizeof(int) == 4 in the BPF program.
const runcSizeofInt = 4

// runcFindLastSyscalls is findLastSyscalls for a Policy: the largest syscall
// number named by any rule, per audit architecture and Arch. runc also adds
// the host's native architecture; that has no counterpart here.
func runcFindLastSyscalls(p *Policy, arches []Arch) map[uint32]map[Arch]uint32 {
	lastSyscalls := make(map[uint32]map[Arch]uint32)
	for _, arch := range arches {
		auditArch := arch.AuditArch()
		if _, ok := lastSyscalls[auditArch]; !ok {
			lastSyscalls[auditArch] = map[Arch]uint32{}
		}
		var largestSyscall uint32
		for _, rule := range p.Rules {
			nr, ok := arch.Syscall(rule.Syscall)
			if !ok {
				continue // ignore unknown syscalls
			}
			if sysno := uint32(nr); int32(sysno) > int32(largestSyscall) {
				largestSyscall = sysno
			}
		}
		if largestSyscall != 0 {
			lastSyscalls[auditArch][arch] = largestSyscall
		} else {
			delete(lastSyscalls[auditArch], arch)
		}
	}
	return lastSyscalls
}

// FIXME FIXME FIXME
//
// This solution is less than ideal. In the future it would be great to have
// per-arch information about which syscalls were added in which kernel
// versions so we can create far more accurate filter rules (handling holes in
// the syscall table and determining -ENOSYS requirements based on kernel
// minimum version alone.
//
// This implementation can in principle cause issues with syscalls like
// close_range(2) which were added out-of-order in the syscall table between
// kernel releases.
func runcGenerateEnosysStub(lastSyscalls map[uint32]map[Arch]uint32) ([]xbpf.Instruction, error) {
	// A jump-table for each uint32 used to generate the initial
	// conditional jumps -- measured from the *END* of the program so they
	// remain valid after prepending to the tail.
	archJumpTable := map[uint32]uint32{}

	// Generate our own -ENOSYS rules for each architecture. They have to be
	// generated in reverse (prepended to the tail of the program) because the
	// JumpIf jumps need to be computed from the end of the program.
	programTail := []xbpf.Instruction{
		// Fall-through rules jump into the filter.
		xbpf.Jump{Skip: 1},
		// Rules which jump to here get -ENOSYS.
		xbpf.RetConstant{Val: runcRetErrnoEnosys},
	}

	// Generate the syscall -ENOSYS rules.
	for auditArch, maxSyscalls := range lastSyscalls {
		// The number of instructions from the tail of this section which need
		// to be jumped in order to reach the -ENOSYS return. If the section
		// does not jump, it will fall through to the actual filter.
		baseJumpEnosys := uint32(len(programTail) - 1)
		baseJumpFilter := baseJumpEnosys + 1

		// Add the load instruction for the syscall number -- we jump here
		// directly from the arch code so we need to do it here. Sadly we can't
		// share this code between architecture branches.
		section := []xbpf.Instruction{
			// load [0] (syscall number)
			xbpf.LoadAbsolute{Off: 0, Size: runcSizeofInt},
		}

		switch len(maxSyscalls) {
		case 0:
			// No syscalls found for this arch -- skip it and move on.
			continue
		case 1:
			// Get the only syscall and scmpArch in the map.
			var (
				scmpArch Arch
				sysno    uint32
			)
			for arch, no := range maxSyscalls {
				sysno = no
				scmpArch = arch
			}

			// The simplest case just boils down to a single jgt instruction,
			// with special handling if baseJumpEnosys is larger than 255 (and
			// thus a long jump is required).
			var sectionTail []xbpf.Instruction
			if baseJumpEnosys+1 <= 255 {
				sectionTail = []xbpf.Instruction{
					// jgt [syscall],[baseJumpEnosys+1]
					xbpf.JumpIf{
						Cond:     xbpf.JumpGreaterThan,
						Val:      uint32(sysno),
						SkipTrue: uint8(baseJumpEnosys + 1),
					},
					// ja [baseJumpFilter]
					xbpf.Jump{Skip: baseJumpFilter},
				}
			} else {
				sectionTail = []xbpf.Instruction{
					// jle [syscall],1
					xbpf.JumpIf{Cond: xbpf.JumpLessOrEqual, Val: uint32(sysno), SkipTrue: 1},
					// ret [ENOSYS]
					xbpf.RetConstant{Val: runcRetErrnoEnosys},
					// ja [baseJumpFilter]
					xbpf.Jump{Skip: baseJumpFilter},
				}
			}

			// If we're on x86 we need to add a check for x32 and if we're in
			// the wrong mode we jump over the section.
			if uint32(auditArch) == uint32(ArchX86_64) {
				// Generate a prefix to check the mode.
				switch scmpArch {
				case ArchX86_64:
					sectionTail = append([]xbpf.Instruction{
						// jset (1<<30),[len(tail)-1]
						xbpf.JumpIf{
							Cond:     xbpf.JumpBitsSet,
							Val:      1 << 30,
							SkipTrue: uint8(len(sectionTail) - 1),
						},
					}, sectionTail...)
				case ArchX32:
					sectionTail = append([]xbpf.Instruction{
						// jset (1<<30),0,[len(tail)-1]
						xbpf.JumpIf{
							Cond:     xbpf.JumpBitsNotSet,
							Val:      1 << 30,
							SkipTrue: uint8(len(sectionTail) - 1),
						},
					}, sectionTail...)
				default:
					return nil, fmt.Errorf("unknown amd64 native architecture %#x", scmpArch)
				}
			}

			section = append(section, sectionTail...)
		case 2:
			// x32 and x86_64 are a unique case, we can't handle any others.
			if uint32(auditArch) != uint32(ArchX86_64) {
				return nil, fmt.Errorf("unknown architecture overlap on native arch %#x", auditArch)
			}

			x32sysno, ok := maxSyscalls[ArchX32]
			if !ok {
				return nil, fmt.Errorf("missing %v in overlapping x86_64 arch: %v", ArchX32, maxSyscalls)
			}
			x86sysno, ok := maxSyscalls[ArchX86_64]
			if !ok {
				return nil, fmt.Errorf("missing %v in overlapping x86_64 arch: %v", ArchX86_64, maxSyscalls)
			}

			// The x32 ABI indicates that a syscall is being made by an x32
			// process by setting the 30th bit of the syscall number, but we
			// need to do some special-casing depending on whether we need to
			// do long jumps.
			if baseJumpEnosys+2 <= 255 {
				// For the simple case we want to have something like:
				//   jset (1<<30),1
				//   jgt [x86 syscall],[baseJumpEnosys+2],1
				//   jgt [x32 syscall],[baseJumpEnosys+1]
				//   ja [baseJumpFilter]
				section = append(section, []xbpf.Instruction{
					// jset (1<<30),1
					xbpf.JumpIf{Cond: xbpf.JumpBitsSet, Val: 1 << 30, SkipTrue: 1},
					// jgt [x86 syscall],[baseJumpEnosys+1],1
					xbpf.JumpIf{
						Cond:     xbpf.JumpGreaterThan,
						Val:      uint32(x86sysno),
						SkipTrue: uint8(baseJumpEnosys + 2), SkipFalse: 1,
					},
					// jgt [x32 syscall],[baseJumpEnosys]
					xbpf.JumpIf{
						Cond:     xbpf.JumpGreaterThan,
						Val:      uint32(x32sysno),
						SkipTrue: uint8(baseJumpEnosys + 1),
					},
					// ja [baseJumpFilter]
					xbpf.Jump{Skip: baseJumpFilter},
				}...)
			} else {
				// But if the [baseJumpEnosys+2] jump is larger than 255 we
				// need to do a long jump like so:
				//   jset (1<<30),1
				//   jgt [x86 syscall],1,2
				//   jle [x32 syscall],1
				//   ret [ENOSYS]
				//   ja [baseJumpFilter]
				section = append(section, []xbpf.Instruction{
					// jset (1<<30),1
					xbpf.JumpIf{Cond: xbpf.JumpBitsSet, Val: 1 << 30, SkipTrue: 1},
					// jgt [x86 syscall],1,2
					xbpf.JumpIf{
						Cond:     xbpf.JumpGreaterThan,
						Val:      uint32(x86sysno),
						SkipTrue: 1, SkipFalse: 2,
					},
					// jle [x32 syscall],1
					xbpf.JumpIf{
						Cond:     xbpf.JumpLessOrEqual,
						Val:      uint32(x32sysno),
						SkipTrue: 1,
					},
					// ret [ENOSYS]
					xbpf.RetConstant{Val: runcRetErrnoEnosys},
					// ja [baseJumpFilter]
					xbpf.Jump{Skip: baseJumpFilter},
				}...)
			}
		default:
			return nil, fmt.Errorf("invalid number of architecture overlaps: %v", len(maxSyscalls))
		}

		// Prepend this section to the tail.
		programTail = append(section, programTail...)

		// Update jump table.
		archJumpTable[auditArch] = uint32(len(programTail))
	}

	// Add a dummy "jump to filter" for any architecture we might miss below.
	// Such architectures will probably get the BadArch action of the filter
	// regardless.
	programTail = append([]xbpf.Instruction{
		// ja [end of stub and start of filter]
		xbpf.Jump{Skip: uint32(len(programTail))},
	}, programTail...)

	// Generate the jump rules for each architecture. This has to be done in
	// reverse as well for the same reason as above. We add to programTail
	// directly because the jumps are impacted by each architecture rule we add
	// as well.
	//
	// TODO: Maybe we want to optimise to avoid long jumps here? So sort the
	//       architectures based on how large the jumps are going to be, or
	//       re-sort the candidate architectures each time to make sure that we
	//       pick the largest jump which is going to be smaller than 255.
	for auditArch := range lastSyscalls {
		// We jump forwards but the jump table is calculated from the *END*.
		jump := uint32(len(programTail)) - archJumpTable[auditArch]

		// Same routine as above -- this is a basic jeq check, complicated
		// slightly if it turns out that we need to do a long jump.
		if jump <= 255 {
			programTail = append([]xbpf.Instruction{
				// jeq [arch],[jump]
				xbpf.JumpIf{
					Cond:     xbpf.JumpEqual,
					Val:      uint32(auditArch),
					SkipTrue: uint8(jump),
				},
			}, programTail...)
		} else {
			programTail = append([]xbpf.Instruction{
				// jne [arch],1
				xbpf.JumpIf{
					Cond:     xbpf.JumpNotEqual,
					Val:      uint32(auditArch),
					SkipTrue: 1,
				},
				// ja [jump]
				xbpf.Jump{Skip: jump},
			}, programTail...)
		}
	}

	// Prepend the load instruction for the architecture.
	programTail = append([]xbpf.Instruction{
		// load [4] (architecture)
		xbpf.LoadAbsolute{Off: runcSizeofInt, Size: runcSizeofInt},
	}, programTail...)

	// And that's all folks!
	return programTail, nil
}

// runcFilter builds what runc loads for p: its -ENOSYS stub (see
// generatePatch: not for allow, log or trace defaults), then the filter
// libseccomp makes of the profile, here our Compile without the stub.
func runcFilter(t testing.TB, p *Policy, opts CompileOptions) []cbpf.RawInstruction {
	t.Helper()
	opts.UnknownSyscalls = UnknownSyscallsDefault
	opts.Multiplexed = MultiplexLibseccomp
	filter, err := p.CompileWith(opts)
	if err != nil {
		t.Fatal(err)
	}
	switch p.DefaultAction.Kind() {
	case ActAllow, ActLog, ActTraceBase:
		return filter
	}
	stub, err := runcGenerateEnosysStub(runcFindLastSyscalls(p, p.Arches))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := xbpf.Assemble(stub)
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, filter...)
}
