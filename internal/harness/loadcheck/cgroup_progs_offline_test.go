package loadcheck

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
)

// The offline tests check the recorder programs of the cgroup oracle tests on
// the developer's machine, where no kernel can load them: the interpreter
// runs each on a context and the verifier of package verifier judges it.
// A program that fails here would waste a sweep.

type cgOfflineCase struct {
	name string
	p    *cgProg
	typ  progs.Type
	at   progs.AttachType
	c    func(t *testing.T) ctx.Context
}

func cgSockoptCtx(at progs.AttachType, val []byte) func(*testing.T) ctx.Context {
	return func(t *testing.T) ctx.Context {
		c, err := ctx.NewSockopt(at, nil, 1, 36, val)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
}

func cgOfflineCases() []cgOfflineCase {
	dev, _ := ctx.Lookup(progs.TypeCgroupDevice, progs.AttachCgroupDevice)
	sysctl := func(*testing.T) ctx.Context {
		return &ctx.Sysctl{Write: true, Name: "kernel/domainname", Current: []byte("(none)\n"), New: []byte("loadcheck\n")}
	}
	cases := []cgOfflineCase{
		{"device", cgDeviceProgram(dev, bpf.KernelVersion{}, 1, 5), progs.TypeCgroupDevice, progs.AttachCgroupDevice,
			func(*testing.T) ctx.Context {
				return &ctx.CgroupDevice{AccessType: devAccRead<<16 | devChar, Major: 1, Minor: 3}
			}},
		{"sysctl helpers", cgSysctlHelpers(), progs.TypeCgroupSysctl, progs.AttachCgroupSysctl, sysctl},
		{"sysctl override", cgSysctlOverride("viaBPF\n", 0), progs.TypeCgroupSysctl, progs.AttachCgroupSysctl, sysctl},
		{"sysctl deny", cgSysctlDeny(), progs.TypeCgroupSysctl, progs.AttachCgroupSysctl, sysctl},
		{"sysctl big set", cgSysctlBigSet(4096, 4095), progs.TypeCgroupSysctl, progs.AttachCgroupSysctl, sysctl},
		{"strtox probe", cgStrtoxProbe(), progs.TypeCgroupSysctl, progs.AttachCgroupSysctl, sysctl},
		{"strtox", cgStrtox(), progs.TypeCgroupSysctl, progs.AttachCgroupSysctl, sysctl},
	}
	for _, at := range []progs.AttachType{progs.AttachCgroupSetsockopt, progs.AttachCgroupGetsockopt} {
		get := at == progs.AttachCgroupGetsockopt
		acts := []sockoptAct{
			{name: "record", ret: 1},
			{name: "rewrite", rewrite: cgPtr(uint32(0x5678)), ret: 1},
			{name: "optlen", optlen: cgPtr(int32(-1)), ret: 1},
			{name: "deny", ret: 0},
		}
		if get {
			acts = append(acts, sockoptAct{name: "retval", retval: cgPtr(int32(-5)), ret: 1},
				sockoptAct{name: "helper retval", helperRetval: cgPtr(int32(-7)), ret: 1})
		} else {
			acts = append(acts, sockoptAct{name: "level", level: cgPtr(int32(0)), optname: cgPtr(int32(1)), ret: 1})
		}
		for _, a := range acts {
			cases = append(cases, cgOfflineCase{"sockopt " + at.String() + " " + a.name, cgSockopt(get, a),
				progs.TypeCgroupSockopt, at, cgSockoptCtx(at, []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})})
		}
	}
	return cases
}

func TestCgroupProgramsInterpret(t *testing.T) {
	for _, tc := range cgOfflineCases() {
		t.Run(tc.name, func(t *testing.T) {
			value, ret, err := tc.p.model(tc.c(t), &ctx.Env{})
			if err != nil {
				t.Fatalf("interpreter: %v", err)
			}
			if len(value) != max(tc.p.size, 8) {
				t.Errorf("value has %d bytes, want %d", len(value), tc.p.size)
			}
			if strings.Contains(tc.name, "deny") && ret != 0 {
				t.Errorf("a denying program returned %d", ret)
			}
		})
	}
}

// TestCgroupProgramsPerKernel builds the interpreter for each release the
// oracle models, as the sweeps do: a recorder that uses nothing the release
// lacks must still run.
func TestCgroupProgramsPerKernel(t *testing.T) {
	for _, k := range []bpf.KernelVersion{{Major: 5, Minor: 4}, {Major: 5, Minor: 15}, {Major: 6, Minor: 1}, {Major: 7, Minor: 3}} {
		for _, tc := range cgOfflineCases() {
			t.Run(k.String()+"/"+tc.name, func(t *testing.T) {
				tc.p.kernel = k
				_, _, err := tc.p.model(tc.c(t), &ctx.Env{})
				if errors.Is(err, ebpf.ErrUnsupportedByKernel) {
					t.Skipf("the release lacks something the recorder uses: %v", err)
				}
				if err != nil {
					t.Fatalf("interpreter on %v: %v", k, err)
				}
			})
		}
	}
}

func TestCgroupProgramsVerify(t *testing.T) {
	for _, tc := range cgOfflineCases() {
		t.Run(tc.name, func(t *testing.T) {
			var ms []verifier.MapSpec
			for _, m := range tc.p.mapSpecs() {
				ms = append(ms, verifier.MapSpec{Name: m.Name, Type: maps.TypeArray, KeySize: m.KeySize, ValueSize: m.ValueSize, MaxEntries: m.MaxEntries})
			}
			_, err := verifier.Verify(&verifier.Program{
				Instructions: tc.p.insns(), Type: tc.typ, AttachType: tc.at, Maps: ms, GPL: true,
			})
			if errors.Is(err, verifier.ErrNotImplemented) {
				t.Skipf("the verifier has no rules for the helper yet: %v", err)
			}
			if err != nil {
				t.Errorf("verifier: %v", err)
			}
		})
	}
}

// TestCgroupProgramRecord checks the helpers that the oracle tests compare
// with: the load spec, the recorded slots and the report of a difference.
func TestCgroupProgramRecord(t *testing.T) {
	p := cgSockopt(false, sockoptAct{rewrite: cgPtr(uint32(0x5678)), ret: 1})
	spec := p.spec("rec", progs.TypeCgroupSockopt, progs.AttachCgroupSetsockopt)
	if spec.Type != progs.TypeCgroupSockopt || spec.AttachType != uint32(progs.AttachCgroupSetsockopt) ||
		len(spec.Instructions) == 0 || len(spec.Maps) != 1 || spec.Maps[0].ValueSize != uint32(p.size) {
		t.Errorf("spec = %+v", spec)
	}
	c, err := ctx.NewSockopt(progs.AttachCgroupSetsockopt, nil, 1, 36, []byte{1, 0, 0, 0})
	if err != nil {
		t.Fatal(err)
	}
	value, ret, err := p.model(c, &ctx.Env{})
	if err != nil || ret != 1 {
		t.Fatalf("model: %d, %v", ret, err)
	}
	for name, want := range map[string]int64{
		"level": 1, "optname": 36, "optlen": 4, "sk family": 2, "sk protocol": 6,
		"value reaches 4": 1, "value reaches 16": 1, "value reaches 17": 0, "value[0:4]": 1, "value[4:8]": 0, "value[0:4] after": 0x5678,
	} {
		if got, ok := p.slotValue(value, name); !ok || got != want {
			t.Errorf("slot %q = %d, %v, want %d", name, got, ok, want)
		}
	}
	if _, ok := p.slotValue(value, "nonesuch"); ok {
		t.Error("slotValue found a slot that does not exist")
	}
	if d := p.diff(value, value); len(d) != 0 {
		t.Errorf("a value differs from itself: %v", d)
	}
	other := append([]byte(nil), value...)
	other[p.parts[1].off] = 99
	d := p.diff(value, other)
	if len(d) != 1 || !strings.Contains(d[0], "optname: kernel 36 (0x24), interpreter 99 (0x63)") {
		t.Errorf("diff = %q", d)
	}
	b := cgSysctlHelpers()
	if got := cgShow([]byte("ab\x00"), false); got != `"ab\x00"` {
		t.Errorf("cgShow of a buffer = %s", got)
	}
	if len(b.mapSpecs()) != 1 || len(cgSysctlBigSet(1).mapSpecs()) != 2 {
		t.Error("only the big set program has a source map")
	}
}
