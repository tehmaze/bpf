package verifier

import (
	"errors"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestCheckerLicense checks that a given LoadInfo decides whether a program
// may call a GPL-only helper, and that without one the Checker's GPL does.
func TestCheckerLicense(t *testing.T) {
	insns := build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.CallImm(ebpf.HelperGetCurrentTask), ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	})
	for _, tc := range []struct {
		name   string
		gpl    bool
		load   *ebpf.LoadInfo
		accept bool
	}{
		{"no load info", true, nil, true},
		{"no load info, not GPL", false, nil, false},
		{"GPL", true, &ebpf.LoadInfo{License: "GPL"}, true},
		{"Dual BSD/GPL", true, &ebpf.LoadInfo{License: "Dual BSD/GPL"}, true},
		{"GPL v2", true, &ebpf.LoadInfo{License: "GPL v2"}, true},
		{"GPL, Checker not", false, &ebpf.LoadInfo{License: "GPL"}, false},
		{"MIT", true, &ebpf.LoadInfo{License: "MIT"}, false},
		{"lower case", true, &ebpf.LoadInfo{License: "gpl"}, false},
		{"empty", true, &ebpf.LoadInfo{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := []ebpf.Option{ebpf.WithProgramType(progs.TypeKprobe), ebpf.WithVerifier(&Checker{GPL: tc.gpl})}
			if tc.load != nil {
				opts = append(opts, ebpf.WithLoadInfo(*tc.load))
			}
			vm, err := ebpf.New(insns, opts...)
			switch {
			case tc.accept && (err != nil || vm.Unverified() != nil):
				t.Errorf("err %v, unverified %v; want accepted", err, vm.Unverified())
			case !tc.accept && (err == nil || errors.Is(err, ebpf.ErrNotVerified)):
				t.Errorf("err %v; want rejected", err)
			}
		})
	}
}

// TestCheckerAttachType checks that the attach type of a given LoadInfo
// reaches the rules: a recvmsg4 sock_addr program must return 1, a connect4
// one may return 0.
func TestCheckerAttachType(t *testing.T) {
	insns := build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.Mov64Imm(r0, 0), ebpf.Exit())
	})
	newVM := func(attach progs.AttachType) (*ebpf.VM, error) {
		return ebpf.New(insns, ebpf.WithProgramType(progs.TypeCgroupSockAddr), ebpf.WithVerifier(New()),
			ebpf.WithLoadInfo(ebpf.LoadInfo{AttachType: attach, License: "GPL"}))
	}
	if vm, err := newVM(progs.AttachCgroupInet4Connect); err != nil || vm.Unverified() != nil {
		t.Errorf("connect4: err %v; want accepted", err)
	}
	if _, err := newVM(progs.AttachCgroupUDP4Recvmsg); err == nil || errors.Is(err, ebpf.ErrNotVerified) {
		t.Errorf("recvmsg4: err %v; want rejected", err)
	}
}

// TestCheckerCgroupSockAttachZero checks that a cgroup_sock program that
// reads mark is verified with a given attach type 0, which the kernel takes
// as sock_create, and left unverified without load information, when the
// hook could be a post_bind one that has no mark.
func TestCheckerCgroupSockAttachZero(t *testing.T) {
	insns := build(t, func(a *ebpf.Assembler) {
		a.Emit(ebpf.LdxW(r0, r1, 16), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
	})
	newVM := func(opts ...ebpf.Option) (*ebpf.VM, error) {
		return ebpf.New(insns, append(opts, ebpf.WithProgramType(progs.TypeCgroupSock), ebpf.WithVerifier(New()))...)
	}
	if vm, err := newVM(ebpf.WithLoadInfo(ebpf.LoadInfo{License: "GPL"})); err != nil || vm.Unverified() != nil {
		t.Errorf("attach type 0: err %v, unverified %v; want verified", err, vm.Unverified())
	}
	if vm, err := newVM(); err != nil || !errors.Is(vm.Unverified(), ebpf.ErrNotVerified) {
		t.Errorf("no load information: err %v; want unverified", err)
	}
}
