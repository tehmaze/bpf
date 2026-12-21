package object

import (
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// recordingVerifier keeps the input of the last Verify and accepts.
type recordingVerifier struct{ in ebpf.VerifyInput }

func (r *recordingVerifier) Verify(_ []ebpf.Instruction, in ebpf.VerifyInput) (ebpf.VerifyOutput, error) {
	r.in = in
	return ebpf.VerifyOutput{}, nil
}

// TestNewVMLoadInfo checks that NewVM tells the verifier the type and the
// load information of the program, as libbpf tells BPF_PROG_LOAD.
func TestNewVMLoadInfo(t *testing.T) {
	eachObjectEndian(t, func(t *testing.T, endian string) {
		c := loadObject(t, "globals", endian)
		v := &recordingVerifier{}
		if _, err := c.NewVM("globals_xdp", ebpf.WithVerifier(v)); err != nil {
			t.Fatal(err)
		}
		p := c.Program("globals_xdp")
		li := v.in.Load
		switch {
		case li == nil:
			t.Fatal("no load information")
		case li.License != c.License:
			t.Errorf("license %q, object %q", li.License, c.License)
		case v.in.ProgramType != progs.TypeXDP || li.AttachType != p.AttachType || li.Flags != 0:
			t.Errorf("type %v, attach %v, flags %#x", v.in.ProgramType, li.AttachType, li.Flags)
		case li.BTF != c.BTF || len(li.FuncInfo) != len(p.FuncInfo) || len(li.FuncInfo) < 2:
			t.Errorf("BTF %p (collection %p), func_info %v (program %v)", li.BTF, c.BTF, li.FuncInfo, p.FuncInfo)
		}
		var global bool
		for _, fi := range li.FuncInfo {
			global = global || c.BTF.Type(fi.TypeID).Name == "global_add"
		}
		if !global {
			t.Errorf("func_info %v has no record of global_add", li.FuncInfo)
		}

		// The fixtures have no license section; the field passes on
		// whatever the collection read.
		c = loadObject(t, "progtypes", endian)
		c.License = "Dual BSD/GPL"
		for _, tc := range []struct {
			name   string
			typ    progs.Type
			attach progs.AttachType
			to     string
			flags  uint32
		}{
			{"fentry_prog", progs.TypeTracing, progs.AttachTraceFentry, "do_unlinkat", 0},
			{"lsm_prog", progs.TypeLSM, progs.AttachLSMMAC, "file_open", 0},
			{"lsm_sleepable_prog", progs.TypeLSM, progs.AttachLSMMAC, "bprm_check_security", bpfFSleepable},
			{"cgroup_sock_addr_prog", progs.TypeCgroupSockAddr, progs.AttachCgroupInet4Connect, "", 0},
		} {
			if _, err := c.NewVM(tc.name, ebpf.WithVerifier(v)); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			li := v.in.Load
			if li != nil && li.License != c.License {
				t.Errorf("%s: license %q, object %q", tc.name, li.License, c.License)
			}
			if li == nil || v.in.ProgramType != tc.typ || li.AttachType != tc.attach || li.AttachTo != tc.to || li.Flags != tc.flags {
				t.Errorf("%s: type %v, load %+v; want %v %v %q %#x", tc.name, v.in.ProgramType, li, tc.typ, tc.attach, tc.to, tc.flags)
			}
		}

		// A section that names no known type gives neither a type nor
		// load information: the attach type is not known.
		unknown := *c.Program("lsm_prog")
		unknown.Type = progs.TypeUnspec
		if _, err := ebpf.New(unknown.Instructions, append(c.options(&unknown, nil), ebpf.WithVerifier(v))...); err != nil {
			t.Fatal(err)
		}
		if v.in.Load != nil || v.in.ProgramType != progs.TypeUnspec {
			t.Errorf("unknown section: type %v, load %+v", v.in.ProgramType, v.in.Load)
		}

		// A type the caller gives wins over the section's.
		if _, err := c.NewVM("lsm_prog", ebpf.WithVerifier(v), ebpf.WithProgramType(progs.TypeKprobe)); err != nil {
			t.Fatal(err)
		}
		if v.in.ProgramType != progs.TypeKprobe {
			t.Errorf("type %v, want the caller's kprobe", v.in.ProgramType)
		}
	})
}
