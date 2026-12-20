//go:build linux

package loadcheck

import (
	"fmt"
	"sort"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/ctx"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// ctxTracingTypes are the program types of the tracing contexts that the
// oracle checks. Programs of these types cannot be test-run, so the oracle
// compares the verdict of the load only.
var ctxTracingTypes = []ctxProgType{
	{name: "kprobe", typ: progs.TypeKprobe},
	{name: "tracepoint", typ: progs.TypeTracepoint},
	{name: "raw_tracepoint", typ: progs.TypeRawTracepoint},
	{name: "raw_tracepoint_writable", typ: progs.TypeRawTracepointWritable},
	{name: "perf_event", typ: progs.TypePerfEvent},
}

// ctxTracingOffsets returns the offsets that the oracle probes for a layout:
// every offset up to the end of the struct plus 8, and for the tracepoint
// context, whose limit is far away, the start, the places around 2048 and
// the places around the limit of 8192.
func ctxTracingOffsets(l *ctx.Layout) []uint32 {
	var offs []uint32
	span := func(from, to uint32) {
		for off := from; off < to; off++ {
			offs = append(offs, off)
		}
	}
	if l.Type != progs.TypeTracepoint {
		span(0, l.Size+8)
		return offs
	}
	span(0, 40)
	span(2040, 2064)
	span(4088, 4104)
	span(8160, 8216)
	span(16376, 16392)
	offs = append(offs, 32760)
	return offs
}

// TestOracleCtxTracing compares the verdict of the kernel's verifier for
// every access through r1 of the kprobe, tracepoint, raw tracepoint, writable
// raw tracepoint and perf_event program types (sizes 1, 2, 4 and 8, as a
// load, a store of a register and a store of an immediate) with
// ctx.Layout.Access and AccessImm at the running kernel's release. A type
// that the kernel does not know is skipped.
func TestOracleCtxTracing(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	for _, pt := range ctxTracingTypes {
		t.Run(pt.name, func(t *testing.T) {
			l, ok := ctx.Lookup(pt.typ, pt.attach)
			if !ok {
				t.Fatalf("no layout for %s", pt.name)
			}
			p, res, err := LoadProgram(ProgramSpec{Type: pt.typ,
				Instructions: []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}}, WithLogLevel(0))
			if err != nil {
				t.Fatalf("baseline load: %v", err)
			}
			if p == nil {
				t.Skipf("kernel %v cannot load a %s program at all: %v", k, pt.name, res.Errno)
			}
			_ = p.Close()
			ctxTracingCompare(t, k, pt, l)
		})
	}
}

// ctxTracingCompare sweeps the accesses of one layout and reports every
// disagreement between the kernel and the layout.
func ctxTracingCompare(t *testing.T, k bpf.KernelVersion, pt ctxProgType, l *ctx.Layout) {
	t.Helper()
	diffs := map[string][]uint32{}
	for _, off := range ctxTracingOffsets(l) {
		for _, size := range []uint32{1, 2, 4, 8} {
			for _, form := range []ctxForm{ctxLoad, ctxStoreReg, ctxStoreImm} {
				var err error
				if form == ctxStoreImm {
					_, err = l.AccessImm(off, size, k)
				} else {
					_, err = l.Access(off, size, form == ctxStoreReg, k)
				}
				want := err == nil
				if got := ctxKernelAccepts(t, pt, ctxAccessProgram(form, int16(off), size)); got != want {
					name := "(no field)"
					if f, ok := l.FieldAt(off); ok {
						name = f.Name
					}
					verdict := "kernel accepts, layout refuses"
					if want {
						verdict = "kernel refuses, layout accepts"
					}
					key := fmt.Sprintf("%s %s size %d, field %s: %s", pt.name, form, size, name, verdict)
					diffs[key] = append(diffs[key], off)
				}
			}
		}
	}
	keys := make([]string, 0, len(diffs))
	for key := range diffs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		t.Errorf("kernel %v: %s at offsets %v", k, key, diffs[key])
	}
}

// TestOracleCtxTracepointFormat checks that the layout of a tracepoint
// format takes the same accesses as the kernel's generic tracepoint
// context, which does not look at the format.
func TestOracleCtxTracepointFormat(t *testing.T) {
	needDisposableMaps(t)
	k, _ := RunningKernel()
	f, err := ctx.ParseFormat([]byte(`name: sys_enter_openat
ID: 627
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
	field:int common_pid;	offset:4;	size:4;	signed:1;

	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
	field:int dfd;	offset:16;	size:8;	signed:0;
	field:const char * filename;	offset:24;	size:8;	signed:0;
	field:int flags;	offset:32;	size:8;	signed:0;
	field:umode_t mode;	offset:40;	size:8;	signed:0;

print fmt: "dfd: 0x%08lx"
`))
	if err != nil {
		t.Fatal(err)
	}
	pt := ctxProgType{name: "tracepoint", typ: progs.TypeTracepoint}
	p, res, err := LoadProgram(ProgramSpec{Type: pt.typ,
		Instructions: []ebpf.Instruction{ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit()}}, WithLogLevel(0))
	if err != nil {
		t.Fatalf("baseline load: %v", err)
	}
	if p == nil {
		t.Skipf("kernel %v cannot load a tracepoint program: %v", k, res.Errno)
	}
	_ = p.Close()
	ctxTracingCompare(t, k, pt, f.Layout())
}
