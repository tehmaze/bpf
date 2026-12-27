package main

// Kernel ground truth for the tools census: load every program of the objects
// that toolsobj/build.sh builds, one at a time with the maps it uses, on the
// running kernel, and record what that kernel makes of it. The preparation is
// what bpf-verify assumes of a loader: CO-RE against the running kernel's BTF,
// the kfunc and ksym externs and the attach target resolved against it, hidden
// functions made static, and the sizes of cmd/bpf-verify for the maps that the object leaves without one.
// A program that the loader of this harness cannot prepare is told apart from
// one that the kernel refuses.
//
// It loads real BPF and fills maps, so it runs only in a disposable kernel:
//
//	TOOLS_KSTATS=1 LOADCHECK_DISPOSABLE_KERNEL=1 TOOLS_DIR=<objects> \
//	  go test -run TestToolsKernelStats ./internal/harness/cmd/bpf-census

import (
	"bytes"
	"debug/elf"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/maps"
	"github.com/tehmaze/bpf/ebpf/object"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/internal/harness/loadcheck"
)

// toolsSizeMap gives m the sizes that bpf-verify judges it with when the
// object leaves them out (cmd/bpf-verify/sizes.go). An array without a size
// gets one entry: bpf-verify leaves such a program unverified, so the two are
// not compared. A perf event array gets one entry per CPU from the loader.
func toolsSizeMap(m *object.MapSpec) {
	switch m.Type {
	case maps.TypePerfEventArray, maps.TypeTaskStorage, maps.TypeInodeStorage, maps.TypeSkStorage,
		maps.TypeCgrpStorage, maps.TypeCgroupStorage, maps.TypePerCPUCgroupStorage,
		maps.TypeArena, maps.TypeInsnArray, maps.TypeStructOps:
		return
	case maps.TypeStackTrace:
		if m.ValueSize == 0 {
			entry := uint32(8)
			if m.Flags&maps.StackBuildID != 0 {
				entry = maps.StackBuildIDSize
			}
			m.ValueSize = maps.StackMaxDepth * entry
		}
	}
	if m.MaxEntries == 0 {
		m.MaxEntries = 1
		if m.Type == maps.TypeRingBuf || m.Type == maps.TypeUserRingBuf {
			m.MaxEntries = 4096
		}
	}
}

// toolsView returns c as it is loaded for p alone: the maps that p uses, sized,
// and a small array in the place of every other, so that a map p has nothing to
// do with cannot keep it from loading.
func toolsView(c *object.Collection, p *object.Program) *object.Collection {
	used := map[int]bool{}
	todo := slices.Clone(p.Maps)
	for len(todo) > 0 {
		i := todo[0]
		todo = todo[1:]
		if used[i] {
			continue
		}
		used[i] = true
		for _, s := range c.Maps[i].Slots {
			if s.Program == "" && s.Map >= 0 {
				todo = append(todo, s.Map)
			}
		}
	}

	view := *c
	view.Maps = slices.Clone(c.Maps)
	for i, m := range view.Maps {
		if !used[i] {
			view.Maps[i] = &object.MapSpec{Name: m.Name, Type: maps.TypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 1}
			continue
		}
		sized := *m
		toolsSizeMap(&sized)
		if m.Inner != nil {
			inner := *m.Inner
			toolsSizeMap(&inner)
			sized.Inner = &inner
		}
		view.Maps[i] = &sized
	}
	return &view
}

// toolsHiddenStatic makes static, in the BTF that c loads, the functions that
// are global symbols of hidden or internal visibility in the object at path, as
// libbpf does before it loads the BTF: the kernel then verifies them as part of
// their callers. It changes the bytes of c.BTF in place, so c is not to be used
// for anything but loading.
func toolsHiddenStatic(path string, c *object.Collection) error {
	f, err := elf.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	syms, err := f.Symbols()
	if err != nil {
		return err
	}
	hidden := map[string]bool{}
	for _, s := range syms {
		v := elf.ST_VISIBILITY(s.Other)
		if elf.ST_TYPE(s.Info) == elf.STT_FUNC && elf.ST_BIND(s.Info) != elf.STB_LOCAL && (v == elf.STV_HIDDEN || v == elf.STV_INTERNAL) {
			hidden[s.Name] = true
		}
	}
	if len(hidden) == 0 || c.BTF == nil {
		return nil
	}

	// The header: hdr_len at 4, then the offsets and lengths of the types
	// and the strings behind it.
	raw, order := c.BTF.Raw(), c.ByteOrder
	hdr := order.Uint32(raw[4:])
	types := raw[hdr+order.Uint32(raw[8:]):][:order.Uint32(raw[12:])]
	strs := raw[hdr+order.Uint32(raw[16:]):][:order.Uint32(raw[20:])]
	for off := 0; off < len(types); {
		info := order.Uint32(types[off+4:])
		kind, vlen := btf.Kind(info>>24&0x1f), int(info&0xffff)
		if kind == btf.KindFunc && vlen == int(btf.LinkageGlobal) {
			name, _, _ := bytes.Cut(strs[order.Uint32(types[off:]):], []byte{0})
			if hidden[string(name)] {
				order.PutUint32(types[off+4:], info&^0xffff|uint32(btf.LinkageStatic))
			}
		}
		off += 12
		switch kind {
		case btf.KindInt, btf.KindVar, btf.KindDeclTag:
			off += 4
		case btf.KindArray:
			off += 12
		case btf.KindStruct, btf.KindUnion, btf.KindDatasec, btf.KindEnum64:
			off += 12 * vlen
		case btf.KindEnum, btf.KindFuncProto:
			off += 8 * vlen
		}
	}
	return nil
}

// kernelError is the first line of a verifier log that says why the program
// was refused.
func kernelError(res loadcheck.Result) string {
	for _, e := range res.Errors {
		if !strings.HasPrefix(e.Message, "Validating ") && !strings.HasPrefix(e.Message, "processed ") {
			return e.Message
		}
	}
	return lastLines(res.Log, 2)
}

func TestToolsKernelStats(t *testing.T) {
	if os.Getenv("TOOLS_KSTATS") != "1" {
		t.Skip("set TOOLS_KSTATS=1 to load the objects of the public tools and record the kernel's verdicts")
	}
	if os.Getenv("LOADCHECK_DISPOSABLE_KERNEL") != "1" {
		t.Skip("loads real BPF and fills maps: run it in a disposable kernel (LOADCHECK_DISPOSABLE_KERNEL=1)")
	}
	if err := loadcheck.AvailableEBPF(); err != nil {
		t.Skipf("eBPF is not available here: %v", err)
	}
	dir := os.Getenv("TOOLS_DIR")
	if dir == "" {
		t.Skip("set TOOLS_DIR to the directory that toolsobj/build.sh wrote")
	}
	target, err := btf.LoadFile(btf.KernelPath)
	if err != nil {
		t.Skipf("no kernel BTF at %s: %v", btf.KernelPath, err)
	}
	kv, release := loadcheck.RunningKernel()
	series := fmt.Sprintf("%d.%d", kv.Major, kv.Minor)
	t.Logf("kernel %s (series %s), objects from %s", release, series, dir)

	manifest, err := os.ReadFile(filepath.Join(dir, "MANIFEST.tsv"))
	if err != nil {
		t.Fatal(err)
	}

	fmt.Println("TOOLS_STAT_HEADER\tseries\tobject\tprogram\ttype\tresult\tinsns\terrno\tnote")

	var rows, loaded, refused, blocked int
	for line := range strings.Lines(string(manifest)) {
		f := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
		if len(f) != 5 {
			t.Fatalf("MANIFEST.tsv: %q has %d columns, want 5", line, len(f))
		}
		name := f[0] + "/" + f[3]
		emit := func(prog, typ, result, insns, errno, note string) {
			clean := strings.NewReplacer("\t", " ", "\n", " | ").Replace
			fmt.Printf("TOOLS_STAT\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				series, name, prog, typ, result, insns, errno, clean(note))
			rows++
			switch result {
			case "loaded":
				loaded++
			case "refused":
				refused++
			default:
				blocked++
			}
		}

		c, err := object.LoadFile(filepath.Join(dir, f[0], f[3]), object.WithSectionPrefixes(), object.WithTargetBTF(target))
		if err != nil {
			emit("*", "", "blocked", "", "", "object: "+err.Error())
			continue
		}

		if err := toolsHiddenStatic(filepath.Join(dir, f[0], f[3]), c); err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		for _, p := range c.Programs {
			typ := p.Type.String()
			if p.Instructions == nil || p.Err != nil {
				emit(p.Name, typ, "blocked", "", "", "program: "+fmt.Sprint(p.Err))
				continue
			}
			view := toolsView(c, p)
			var names []string
			// The loader of the harness sets no struct_ops member and no
			// target program: only the maps of these are created.
			unsupported := p.Type == progs.TypeStructOps || p.Type == progs.TypeExt
			if !unsupported {
				names = []string{p.Name}
			}
			lc, err := loadcheck.LoadCollection(view, names, loadcheck.WithLogLevel(4), loadcheck.WithLogBuffer(4096, 1<<20))
			if err != nil {
				emit(p.Name, typ, "blocked", "", "", "loader: "+err.Error())
				continue
			}
			if unsupported {
				_ = lc.Close()
				emit(p.Name, typ, "blocked", "", "", "loader: the harness does not load programs of type "+typ)
				continue
			}
			res := lc.Results[p.Name]
			insns, _, _, _ := parseKStats(res.Log)
			_ = lc.Close()
			if res.Loaded {
				emit(p.Name, typ, "loaded", insns, "", "")
				continue
			}
			note := ""
			if why, err := loadcheck.LoadCollection(view, []string{p.Name}, loadcheck.WithLogLevel(1), loadcheck.WithLogBuffer(1<<20, 1<<27)); err == nil {
				note = kernelError(why.Results[p.Name])
				_ = why.Close()
			}
			emit(p.Name, typ, "refused", insns, res.Errno.Error(), note)
		}
	}
	t.Logf("series %s: %d rows (%d loaded, %d refused, %d blocked our side)", series, rows, loaded, refused, blocked)
	if rows == 0 {
		t.Fatal("no programs")
	}
}
