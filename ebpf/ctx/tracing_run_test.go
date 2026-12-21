package ctx_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// fileOpenSpec is the BTF of "int bpf_lsm_file_open(struct file *file)".
func fileOpenSpec(t *testing.T) *btf.Spec {
	var strs, types bytes.Buffer
	strs.WriteByte(0)
	str := func(s string) uint32 {
		off := uint32(strs.Len())
		strs.WriteString(s)
		strs.WriteByte(0)
		return off
	}
	rec := func(vs ...uint32) {
		for _, v := range vs {
			_ = binary.Write(&types, binary.LittleEndian, v)
		}
	}
	rec(str("int"), uint32(btf.KindInt)<<24, 4, 32)              // 1: int
	rec(str("file"), uint32(btf.KindStruct)<<24, 8)              // 2: struct file {}
	rec(0, uint32(btf.KindPtr)<<24, 2)                           // 3: struct file *
	rec(0, uint32(btf.KindFuncProto)<<24|1, 1, str("file"), 3)   // 4: int (struct file *)
	rec(str("bpf_lsm_file_open"), uint32(btf.KindFunc)<<24|1, 4) // 5: the function
	var out bytes.Buffer
	out.Write([]byte{0x9f, 0xeb, 1, 0})
	for _, v := range []uint32{24, 0, uint32(types.Len()), uint32(types.Len()), uint32(strs.Len())} {
		_ = binary.Write(&out, binary.LittleEndian, v)
	}
	out.Write(types.Bytes())
	out.Write(strs.Bytes())
	spec, err := btf.Parse(out.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

// TestLSMFileOpenRun runs an lsm program that denies when the file pointer
// is set and otherwise passes on what the previous program returned.
func TestLSMFileOpenRun(t *testing.T) {
	spec := fileOpenSpec(t)
	insns := []ebpf.Instruction{
		ebpf.LdxDW(ebpf.R2, ebpf.R1, 0), // file
		ebpf.LdxDW(ebpf.R0, ebpf.R1, 8), // the previous program's return value
		ebpf.JeqImm(ebpf.R2, 0, 1),      // no file: keep r0
		ebpf.Mov64Imm(ebpf.R0, -1),      // EPERM-style denial
		ebpf.Exit(),
	}
	vm, err := ebpf.New(insns)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		file uint64
		prev uint64
		want uint64
	}{
		{"file set", 0xffff888000001000, 0, ^uint64(0)},
		{"no file, first program", 0, 0, 0},
		{"no file, earlier program denied", 0, ^uint64(12), ^uint64(12)},
	} {
		c, err := ctx.NewTracingFunc(spec, progs.AttachLSMMAC, "file_open", tc.file)
		if err != nil {
			t.Fatal(err)
		}
		c.SetRet(tc.prev)
		got, err := vm.RunContext(c, nil)
		if err != nil || got != tc.want {
			t.Errorf("%s: = %#x, %v; want %#x", tc.name, got, err, tc.want)
		}
	}

	c, _ := ctx.NewTracingFunc(spec, progs.AttachLSMMAC, "file_open", 1)
	past, err := ebpf.New([]ebpf.Instruction{ebpf.LdxDW(ebpf.R0, ebpf.R1, 16), ebpf.Exit()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := past.RunContext(c, nil); err == nil {
		t.Error("load of ctx[2] ran")
	}
}
