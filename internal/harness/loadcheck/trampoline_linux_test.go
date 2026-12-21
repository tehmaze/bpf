//go:build linux

package loadcheck

import (
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// The oracle of this file checks the trampoline contexts that
// ctx.NewTracingFunc builds from the running kernel's BTF: the verifier must
// accept a load of the last word of the context and refuse one past it, for
// fentry, fexit, fmod_ret and lsm programs. TestOracleLSMFileOpen also runs
// an lsm program on file_open in the kernel and in the interpreter; it needs
// the BPF LSM to be active (lsm=...,bpf on the kernel command line).

// attachModifyReturn and attachLSMMac are BPF_MODIFY_RETURN and BPF_LSM_MAC.
const (
	attachModifyReturn = 26
	attachLSMMac       = 27
)

// kernelBTF returns the running kernel's BTF, skipping without it.
func kernelBTF(t *testing.T) *btf.Spec {
	t.Helper()
	s, err := btf.LoadFile(btf.KernelPath)
	if errors.Is(err, os.ErrNotExist) {
		t.Skipf("the kernel has no vmlinux BTF: %v", err)
	}
	if err != nil {
		t.Fatalf("vmlinux BTF: %v", err)
	}
	return s
}

// contextWords returns the number of 8-byte words of the context that
// ctx.NewTracingFunc builds for fn.
func contextWords(t *testing.T, s *btf.Spec, at progs.AttachType, fn string) int {
	t.Helper()
	for n := 0; n <= 12; n++ {
		tc, err := ctx.NewTracingFunc(s, at, fn, make([]uint64, n)...)
		if errors.Is(err, ctx.ErrArgCount) {
			continue
		}
		if err != nil {
			t.Fatalf("NewTracingFunc(%q): %v", fn, err)
		}
		return int(tc.Layout().Size / 8)
	}
	t.Fatalf("NewTracingFunc(%q): no argument count fits", fn)
	return 0
}

// loadCtxWord loads a program of type typ that reads context word idx.
func loadCtxWord(typ ProgType, attach, btfID uint32, idx int) (*Program, Result, error) {
	return LoadProgram(ProgramSpec{
		Type: typ, AttachType: attach, AttachBTFID: btfID, Name: "tramp_oracle",
		Instructions: []ebpf.Instruction{
			ebpf.LdxDW(ebpf.R0, ebpf.R1, int16(idx*8)),
			ebpf.Mov64Imm(ebpf.R0, 0),
			ebpf.Exit(),
		},
	}, WithLogLevel(1))
}

// TestOracleTrampolineContextSize compares the size of the context of
// ctx.NewTracingFunc with the verifier's: the last word loads, the word after
// it is refused with EACCES.
func TestOracleTrampolineContextSize(t *testing.T) {
	cases := []struct {
		name   string
		typ    ProgType
		attach uint32
		at     progs.AttachType
		fn     string
		since  bpf.KernelVersion
	}{
		{"fentry bpf_fentry_test1", ProgTracing, attachTraceFentry, progs.AttachTraceFentry, "bpf_fentry_test1", bpf.KernelVersion{Major: 5, Minor: 5}},
		{"fentry bpf_fentry_test6", ProgTracing, attachTraceFentry, progs.AttachTraceFentry, "bpf_fentry_test6", bpf.KernelVersion{Major: 5, Minor: 5}},
		{"fexit bpf_fentry_test2", ProgTracing, attachTraceFexit, progs.AttachTraceFexit, "bpf_fentry_test2", bpf.KernelVersion{Major: 5, Minor: 5}},
		{"fmod_ret bpf_modify_return_test", ProgTracing, attachModifyReturn, progs.AttachModifyReturn, "bpf_modify_return_test", bpf.KernelVersion{Major: 5, Minor: 7}},
		{"lsm file_open", ProgLSM, attachLSMMac, progs.AttachLSMMAC, "file_open", bpf.KernelVersion{Major: 5, Minor: 7}},
		{"lsm bprm_check_security", ProgLSM, attachLSMMac, progs.AttachLSMMAC, "bprm_check_security", bpf.KernelVersion{Major: 5, Minor: 7}},
		{"lsm mmap_file", ProgLSM, attachLSMMac, progs.AttachLSMMAC, "mmap_file", bpf.KernelVersion{Major: 5, Minor: 7}},
		{"lsm task_free (void)", ProgLSM, attachLSMMac, progs.AttachLSMMAC, "task_free", bpf.KernelVersion{Major: 5, Minor: 7}},
	}
	needDisposableMaps(t)
	kv, _ := RunningKernel()
	s := kernelBTF(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !kv.AtLeast(c.since) {
				t.Skipf("needs Linux %v, this is %v", c.since, kv)
			}
			kfn := c.fn
			if c.at == progs.AttachLSMMAC {
				kfn = "bpf_lsm_" + c.fn
			}
			id, err := VmlinuxFuncID(kfn)
			if err != nil {
				t.Skipf("%v", err)
			}
			words := contextWords(t, s, c.at, c.fn)
			p, res, err := loadCtxWord(c.typ, c.attach, id, words-1)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if p == nil {
				if res.Errno == syscall.EINVAL && words > 0 && strings.Contains(res.Log, "not supported") {
					t.Skipf("the kernel refuses this program: %s", firstLine(res.Log))
				}
				t.Fatalf("the kernel refuses a load of word %d of %d: %v\n%s", words-1, words, res.Errno, res.Log)
			}
			_ = p.Close()
			p, res, err = loadCtxWord(c.typ, c.attach, id, words)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if p != nil {
				_ = p.Close()
				t.Fatalf("the kernel accepts a load of word %d, past the %d words of the context", words, words)
			}
			if res.Errno != syscall.EACCES {
				t.Errorf("load past the context: errno %v, want EACCES\n%s", res.Errno, res.Log)
			}
		})
	}
}

// firstLine returns the first line of s.
func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}

// lsmFileOpenProg denies file_open with EPERM for the thread group whose id
// is in the first word of the map value, and stores the ret slot (ctx[1])
// it saw in the second word; it allows every other caller.
func lsmFileOpenProg() []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.Mov64Reg(ebpf.R6, ebpf.R1),
		ebpf.CallImm(ebpf.HelperGetCurrentPidTgid),
		ebpf.Rsh64Imm(ebpf.R0, 32),
		ebpf.LdMapValue(ebpf.R7, 0, 0),
		ebpf.LdxW(ebpf.R1, ebpf.R7, 0),
		ebpf.JneReg(ebpf.R0, ebpf.R1, 4),
		ebpf.LdxDW(ebpf.R2, ebpf.R6, 8),
		ebpf.StxDW(ebpf.R7, ebpf.R2, 8),
		ebpf.Mov64Imm(ebpf.R0, -int32(unix.EPERM)),
		ebpf.Exit(),
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.Exit(),
	}
}

// bpfLSMActive mounts securityfs when needed and reports whether the BPF LSM
// is in the list of active LSMs.
func bpfLSMActive(t *testing.T) bool {
	t.Helper()
	const lsmFile = "/sys/kernel/security/lsm"
	if _, err := os.Stat(lsmFile); err != nil {
		_ = unix.Mount("securityfs", "/sys/kernel/security", "securityfs", 0, "")
	}
	b, err := os.ReadFile(lsmFile)
	if err != nil {
		t.Logf("read %s: %v", lsmFile, err)
		return false
	}
	t.Logf("active LSMs: %s", strings.TrimSpace(string(b)))
	for _, l := range strings.Split(strings.TrimSpace(string(b)), ",") {
		if l == "bpf" {
			return true
		}
	}
	return false
}

// TestOracleLSMFileOpen attaches an lsm program to file_open that denies the
// test process, opens a file, and compares the verdict and the ret slot the
// program saw with a run of the same program in the interpreter on the
// context of ctx.NewTracingFunc.
func TestOracleLSMFileOpen(t *testing.T) {
	needDisposableMaps(t)
	kv, _ := RunningKernel()
	if !kv.AtLeast(bpf.KernelVersion{Major: 5, Minor: 7}) {
		t.Skipf("lsm programs are in Linux 5.7, this is %v", kv)
	}
	s := kernelBTF(t)
	id, err := VmlinuxFuncID("bpf_lsm_file_open")
	if err != nil {
		t.Skipf("%v", err)
	}
	if !bpfLSMActive(t) {
		t.Skip("the BPF LSM is not active: boot with lsm=...,bpf")
	}
	p, res, err := LoadProgram(ProgramSpec{
		Type: ProgLSM, AttachType: attachLSMMac, AttachBTFID: id, Name: "lsm_oracle",
		Maps:         []MapSpec{{Name: "cfg", Type: maps.TypeArray, KeySize: 4, ValueSize: 16, MaxEntries: 1}},
		Instructions: lsmFileOpenProg(),
	})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if p == nil {
		t.Fatalf("load refused with %v:\n%s", res.Errno, res.Log)
	}
	defer func() { _ = p.Close() }()
	km := &kmap{fd: p.maps[0], keySize: 4, valueSize: 16}
	key := make([]byte, 4)
	cfg := make([]byte, 16)
	binary.NativeEndian.PutUint32(cfg, uint32(os.Getpid()))
	binary.NativeEndian.PutUint64(cfg[8:], 0xdead)
	if errno := km.update(key, cfg, 0); errno != 0 {
		t.Fatalf("update: %v", errno)
	}
	link, err := p.AttachTracing()
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	f, openErr := os.Open("/proc/self/stat")
	if f != nil {
		_ = f.Close()
	}
	_ = link.Close()
	if !errors.Is(openErr, syscall.EPERM) {
		t.Fatalf("open with the program attached: %v, want EPERM", openErr)
	}
	v, errno := km.lookup(key, 16)
	if errno != 0 {
		t.Fatalf("lookup: %v", errno)
	}
	kernelRet := binary.NativeEndian.Uint64(v[8:])
	if f, err := os.Open("/proc/self/stat"); err != nil {
		t.Fatalf("open after detach: %v", err)
	} else {
		_ = f.Close()
	}

	// The same program in the interpreter, with the test process as the
	// current task and a struct file of the kernel model as the argument.
	kernel := ctx.NewKernel(s)
	file, err := kernel.Alloc("file")
	if err != nil {
		t.Fatalf("alloc struct file: %v", err)
	}
	tc, err := ctx.NewTracingFunc(s, progs.AttachLSMMAC, "file_open", file.Addr())
	if err != nil {
		t.Fatalf("NewTracingFunc: %v", err)
	}
	m := maps.NewArray(16, 1)
	if err := m.Update(key, cfg, 0); err != nil {
		t.Fatalf("interpreter map update: %v", err)
	}
	vm, err := ebpf.New(lsmFileOpenProg(), ebpf.WithMaps(m), ebpf.WithProgramType(progs.TypeLSM))
	if err != nil {
		t.Fatalf("interpreter: %v", err)
	}
	env := &ctx.Env{Kernel: kernel.Memory(), Task: &ctx.Task{PID: uint32(os.Getpid()), TGID: uint32(os.Getpid())}}
	got, err := vm.RunContext(tc, env)
	if err != nil {
		t.Fatalf("interpreter run: %v", err)
	}
	if int32(got) != -int32(unix.EPERM) {
		t.Errorf("interpreter verdict %d, kernel denied with EPERM", int32(got))
	}
	vmRet := binary.NativeEndian.Uint64(m.Lookup(key)[8:])
	if vmRet != kernelRet {
		t.Errorf("ret slot: interpreter %#x, kernel %#x", vmRet, kernelRet)
	}
	t.Logf("ret slot seen by the first lsm program: %#x", kernelRet)
}

// lsmFuncRetProg calls bpf_get_func_ret in an lsm program on file_open for
// the thread group in the first word of the map value, and stores the
// helper's answer in the second word and the value it wrote in the third.
func lsmFuncRetProg() []ebpf.Instruction {
	return []ebpf.Instruction{
		ebpf.Mov64Reg(ebpf.R6, ebpf.R1),
		ebpf.CallImm(ebpf.HelperGetCurrentPidTgid),
		ebpf.Rsh64Imm(ebpf.R0, 32),
		ebpf.LdMapValue(ebpf.R7, 0, 0),
		ebpf.LdxW(ebpf.R1, ebpf.R7, 0),
		ebpf.JneReg(ebpf.R0, ebpf.R1, 8),
		ebpf.StDW(ebpf.R10, -8, 0x5a5a),
		ebpf.Mov64Reg(ebpf.R1, ebpf.R6),
		ebpf.Mov64Reg(ebpf.R2, ebpf.R10),
		ebpf.Add64Imm(ebpf.R2, -8),
		ebpf.CallImm(ebpf.HelperGetFuncRet),
		ebpf.StxDW(ebpf.R7, ebpf.R0, 8),
		ebpf.LdxDW(ebpf.R1, ebpf.R10, -8),
		ebpf.StxDW(ebpf.R7, ebpf.R1, 16),
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.Exit(),
	}
}

// TestOracleLSMGetFuncRet checks bpf_get_func_ret (Linux 5.17) in an lsm
// program attached with BPF_LSM_MAC: the kernel runs the out-of-line helper,
// which returns 0 and writes the hook's return value so far, 0 for the first
// program. The interpreter must give the same answers on the context of
// ctx.NewTracingFunc.
func TestOracleLSMGetFuncRet(t *testing.T) {
	needDisposableMaps(t)
	kv, _ := RunningKernel()
	if !kv.AtLeast(bpf.KernelVersion{Major: 5, Minor: 17}) {
		t.Skipf("bpf_get_func_ret is in Linux 5.17, this is %v", kv)
	}
	s := kernelBTF(t)
	id, err := VmlinuxFuncID("bpf_lsm_file_open")
	if err != nil {
		t.Skipf("%v", err)
	}
	if !bpfLSMActive(t) {
		t.Skip("the BPF LSM is not active: boot with lsm=...,bpf")
	}
	p, res, err := LoadProgram(ProgramSpec{
		Type: ProgLSM, AttachType: attachLSMMac, AttachBTFID: id, Name: "lsm_funcret",
		Maps:         []MapSpec{{Name: "cfg", Type: maps.TypeArray, KeySize: 4, ValueSize: 24, MaxEntries: 1}},
		Instructions: lsmFuncRetProg(),
	})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if p == nil {
		t.Fatalf("load refused with %v:\n%s", res.Errno, res.Log)
	}
	defer func() { _ = p.Close() }()
	km := &kmap{fd: p.maps[0], keySize: 4, valueSize: 24}
	key := make([]byte, 4)
	cfg := make([]byte, 24)
	binary.NativeEndian.PutUint32(cfg, uint32(os.Getpid()))
	binary.NativeEndian.PutUint64(cfg[8:], 0xdead)
	binary.NativeEndian.PutUint64(cfg[16:], 0xdead)
	if errno := km.update(key, cfg, 0); errno != 0 {
		t.Fatalf("update: %v", errno)
	}
	link, err := p.AttachTracing()
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	f, openErr := os.Open("/proc/self/stat")
	if f != nil {
		_ = f.Close()
	}
	_ = link.Close()
	if openErr != nil {
		t.Fatalf("open: %v", openErr)
	}
	v, errno := km.lookup(key, 24)
	if errno != 0 {
		t.Fatalf("lookup: %v", errno)
	}
	kRC, kVal := binary.NativeEndian.Uint64(v[8:]), binary.NativeEndian.Uint64(v[16:])
	t.Logf("kernel: bpf_get_func_ret returned %d, wrote %#x", int64(kRC), kVal)

	kernel := ctx.NewKernel(s)
	file, err := kernel.Alloc("file")
	if err != nil {
		t.Fatalf("alloc struct file: %v", err)
	}
	tc, err := ctx.NewTracingFunc(s, progs.AttachLSMMAC, "file_open", file.Addr())
	if err != nil {
		t.Fatalf("NewTracingFunc: %v", err)
	}
	m := maps.NewArray(24, 1)
	if err := m.Update(key, cfg, 0); err != nil {
		t.Fatalf("interpreter map update: %v", err)
	}
	vm, err := ebpf.New(lsmFuncRetProg(), ebpf.WithMaps(m), ebpf.WithProgramType(progs.TypeLSM))
	if err != nil {
		t.Fatalf("interpreter: %v", err)
	}
	env := &ctx.Env{Kernel: kernel.Memory(), Task: &ctx.Task{PID: uint32(os.Getpid()), TGID: uint32(os.Getpid())}}
	if _, err := vm.RunContext(tc, env); err != nil {
		t.Fatalf("interpreter run: %v", err)
	}
	got := m.Lookup(key)
	if rc, val := binary.NativeEndian.Uint64(got[8:]), binary.NativeEndian.Uint64(got[16:]); rc != kRC || val != kVal {
		t.Errorf("interpreter: returned %d, wrote %#x; kernel: returned %d, wrote %#x", int64(rc), val, int64(kRC), kVal)
	}
}

// lsmFrameReadProg reads five 8-byte slots of its context with
// bpf_probe_read_kernel, as Tetragon's generic programs do whatever the
// hook, for the thread group in the first word of the map value. It stores
// the five return codes at words 1-5 and the five slots at words 6-10.
func lsmFrameReadProg() []ebpf.Instruction {
	prog := []ebpf.Instruction{
		ebpf.Mov64Reg(ebpf.R6, ebpf.R1),
		ebpf.CallImm(ebpf.HelperGetCurrentPidTgid),
		ebpf.Rsh64Imm(ebpf.R0, 32),
		ebpf.LdMapValue(ebpf.R7, 0, 0),
		ebpf.LdxW(ebpf.R1, ebpf.R7, 0),
		ebpf.JneReg(ebpf.R0, ebpf.R1, 5*7+5*2),
	}
	for i := range 5 {
		prog = append(prog,
			ebpf.Mov64Reg(ebpf.R1, ebpf.R10),
			ebpf.Add64Imm(ebpf.R1, int32(-8*(i+1))),
			ebpf.Mov64Imm(ebpf.R2, 8),
			ebpf.Mov64Reg(ebpf.R3, ebpf.R6),
			ebpf.Add64Imm(ebpf.R3, int32(8*i)),
			ebpf.CallImm(ebpf.HelperProbeReadKernel),
			ebpf.StxDW(ebpf.R7, ebpf.R0, int16(8*(i+1))),
		)
	}
	for i := range 5 {
		prog = append(prog,
			ebpf.LdxDW(ebpf.R1, ebpf.R10, int16(-8*(i+1))),
			ebpf.StxDW(ebpf.R7, ebpf.R1, int16(48+8*i)),
		)
	}
	return append(prog,
		ebpf.Mov64Imm(ebpf.R0, 0),
		ebpf.Exit(),
	)
}

// TestOracleLSMFrameRead checks bpf_probe_read_kernel of the context of an
// lsm program past the arguments of its hook: file_open has one argument
// and a return value slot, and the kernel still reads the next three slots
// of the trampoline frame. The interpreter must succeed on the same reads,
// and give the same first argument (non-zero) and return value slot. The
// slots after those are undefined: the kernel returns the rest of its stack
// frame (kernel text and heap addresses, different on every boot), the
// interpreter zeros. The test logs them and does not compare them.
func TestOracleLSMFrameRead(t *testing.T) {
	needDisposableMaps(t)
	kv, _ := RunningKernel()
	if !kv.AtLeast(bpf.KernelVersion{Major: 5, Minor: 7}) {
		t.Skipf("lsm programs are in Linux 5.7, this is %v", kv)
	}
	s := kernelBTF(t)
	id, err := VmlinuxFuncID("bpf_lsm_file_open")
	if err != nil {
		t.Skipf("%v", err)
	}
	if !bpfLSMActive(t) {
		t.Skip("the BPF LSM is not active: boot with lsm=...,bpf")
	}
	const size = 88
	p, res, err := LoadProgram(ProgramSpec{
		Type: ProgLSM, AttachType: attachLSMMac, AttachBTFID: id, Name: "lsm_frame",
		Maps:         []MapSpec{{Name: "cfg", Type: maps.TypeArray, KeySize: 4, ValueSize: size, MaxEntries: 1}},
		Instructions: lsmFrameReadProg(),
	})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if p == nil {
		t.Fatalf("load refused with %v:\n%s", res.Errno, res.Log)
	}
	defer func() { _ = p.Close() }()
	km := &kmap{fd: p.maps[0], keySize: 4, valueSize: size}
	key := make([]byte, 4)
	cfg := make([]byte, size)
	binary.NativeEndian.PutUint32(cfg, uint32(os.Getpid()))
	for i := 1; i < size/8; i++ {
		binary.NativeEndian.PutUint64(cfg[8*i:], 0xdead)
	}
	if errno := km.update(key, cfg, 0); errno != 0 {
		t.Fatalf("update: %v", errno)
	}
	link, err := p.AttachTracing()
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	f, openErr := os.Open("/proc/self/stat")
	if f != nil {
		_ = f.Close()
	}
	_ = link.Close()
	if openErr != nil {
		t.Fatalf("open: %v", openErr)
	}
	kv2, errno := km.lookup(key, size)
	if errno != 0 {
		t.Fatalf("lookup: %v", errno)
	}

	kernel := ctx.NewKernel(s)
	file, err := kernel.Alloc("file")
	if err != nil {
		t.Fatalf("alloc struct file: %v", err)
	}
	tc, err := ctx.NewTracingFunc(s, progs.AttachLSMMAC, "file_open", file.Addr())
	if err != nil {
		t.Fatalf("NewTracingFunc: %v", err)
	}
	m := maps.NewArray(size, 1)
	if err := m.Update(key, cfg, 0); err != nil {
		t.Fatalf("interpreter map update: %v", err)
	}
	vm, err := ebpf.New(lsmFrameReadProg(), ebpf.WithMaps(m), ebpf.WithProgramType(progs.TypeLSM))
	if err != nil {
		t.Fatalf("interpreter: %v", err)
	}
	env := &ctx.Env{Kernel: kernel.Memory(), Task: &ctx.Task{PID: uint32(os.Getpid()), TGID: uint32(os.Getpid())}}
	if _, err := vm.RunContext(tc, env); err != nil {
		t.Fatalf("interpreter run: %v", err)
	}
	got := m.Lookup(key)
	word := func(b []byte, i int) uint64 { return binary.NativeEndian.Uint64(b[8*i:]) }
	for i := 1; i <= 5; i++ {
		if k, v := word(kv2, i), word(got, i); k != v {
			t.Errorf("probe read of slot %d: kernel %d, interpreter %d", i-1, int64(k), int64(v))
		}
	}
	if word(kv2, 6) == 0 || word(got, 6) == 0 {
		t.Errorf("slot 0 (the file): kernel %#x, interpreter %#x, want both non-zero", word(kv2, 6), word(got, 6))
	}
	if k, v := word(kv2, 7), word(got, 7); k != v {
		t.Errorf("slot 1 (the return value): kernel %#x, interpreter %#x", k, v)
	}
	for i := 2; i < 5; i++ {
		t.Logf("slot %d past the context: kernel %#x, interpreter %#x", i, word(kv2, 6+i), word(got, 6+i))
	}
}
