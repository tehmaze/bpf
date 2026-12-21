package btfreads

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/btf"
	"github.com/tehmaze/bpf/ebpf/progs"
	"github.com/tehmaze/bpf/ebpf/verifier"
	"github.com/tehmaze/bpf/internal/harness/kernelbtf"
)

const probeLoads = "../../../ebpf/verifier/testdata/oracle/probe_loads.tsv"

// probeEnd is the end of the offsets the oracle runs tried.
const probeEnd = 96

// load is one candidate of the oracle runs.
type load struct {
	size   int
	signed bool
	off    int
}

// readProbeLoads reads the loads that each release accepted.
func readProbeLoads(t *testing.T) (order []string, accepted map[string]map[load]bool) {
	t.Helper()
	f, err := os.Open(filepath.FromSlash(probeLoads))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	accepted = map[string]map[load]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "release\t") {
			continue
		}
		fs := strings.Split(line, "\t")
		if len(fs) != 4 {
			t.Fatalf("bad line %q", line)
		}
		size, _ := strconv.Atoi(fs[1])
		off, _ := strconv.Atoi(fs[3])
		if accepted[fs[0]] == nil {
			accepted[fs[0]] = map[load]bool{}
			order = append(order, fs[0])
		}
		accepted[fs[0]][load{size, fs[2] == "1", off}] = true
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return order, accepted
}

func parseVersion(t *testing.T, s string) bpf.KernelVersion {
	t.Helper()
	maj, min, ok := strings.Cut(s, ".")
	a, err1 := strconv.Atoi(maj)
	b, err2 := strconv.Atoi(min)
	if !ok || err1 != nil || err2 != nil {
		t.Fatalf("bad release %q", s)
	}
	return bpf.KernelVersion{Major: uint16(a), Minor: uint16(b)}
}

// memberOffset returns the offset of member name of struct s.
func memberOffset(spec *btf.Spec, s, name string) (int16, bool) {
	for _, st := range spec.TypesByName(s, btf.KindStruct) {
		for _, m := range st.Members {
			if m.Name == name {
				return int16(m.Offset / 8), true
			}
		}
	}
	return 0, false
}

// program is an LSM program on mmap_file that loads file->f_inode, checks it
// for NULL and makes one load through it.
func program(t *testing.T, fInode int16, l load) *verifier.Program {
	t.Helper()
	var a ebpf.Assembler
	a.Emit(ebpf.LdxDW(ebpf.R2, ebpf.R1, 0))
	a.Jump(ebpf.JeqImm(ebpf.R2, 0, 0), "out")
	a.Emit(ebpf.LdxDW(ebpf.R3, ebpf.R2, fInode))
	a.Jump(ebpf.JeqImm(ebpf.R3, 0, 0), "out")
	off := int16(l.off)
	var in ebpf.Instruction
	switch {
	case l.size == 1 && l.signed:
		in = ebpf.LdxsB(ebpf.R4, ebpf.R3, off)
	case l.size == 2 && l.signed:
		in = ebpf.LdxsH(ebpf.R4, ebpf.R3, off)
	case l.size == 4 && l.signed:
		in = ebpf.LdxsW(ebpf.R4, ebpf.R3, off)
	case l.size == 1:
		in = ebpf.LdxB(ebpf.R4, ebpf.R3, off)
	case l.size == 2:
		in = ebpf.LdxH(ebpf.R4, ebpf.R3, off)
	case l.size == 4:
		in = ebpf.LdxW(ebpf.R4, ebpf.R3, off)
	default:
		in = ebpf.LdxDW(ebpf.R4, ebpf.R3, off)
	}
	a.Emit(in)
	a.Label("out")
	a.Emit(ebpf.Mov64Imm(ebpf.R0, 0), ebpf.Exit())
	insns, err := a.Assemble()
	if err != nil {
		t.Fatal(err)
	}
	return &verifier.Program{
		Instructions: insns, Type: progs.TypeLSM, AttachType: progs.AttachLSMMAC, AttachTo: "mmap_file", GPL: true,
	}
}

// TestProbeLoads checks that the verifier judges a load through a walked
// struct inode as the kernels did: on every release whose BTF is cached, it
// may not accept what the kernel refused or refuse what the kernel took.
// Loads that it leaves unjudged are logged.
func TestProbeLoads(t *testing.T) {
	order, accepted := readProbeLoads(t)
	for _, rel := range order {
		t.Run(rel, func(t *testing.T) {
			spec, err := kernelbtf.Cached(rel)
			if errors.Is(err, kernelbtf.ErrNotCached) {
				t.Skipf("kernel BTF of %s is not cached", rel)
			}
			if err != nil {
				t.Fatal(err)
			}
			fInode, ok := memberOffset(spec, "file", "f_inode")
			if !ok {
				t.Fatal("struct file has no f_inode")
			}
			v := parseVersion(t, rel)
			var accept, refuse, unjudged, missed, falseAccept, falseReject int
			var notes []string
			for _, size := range []int{1, 2, 4, 8} {
				for _, signed := range []bool{false, true} {
					if signed && (size == 8 || !v.AtLeast(bpf.KernelVersion{Major: 6, Minor: 6})) {
						continue
					}
					for off := 0; off+size <= probeEnd; off++ {
						l := load{size, signed, off}
						kernelTook := accepted[rel][l]
						_, err := verifier.Verify(program(t, fInode, l),
							verifier.WithKernel(v), verifier.WithKernelBTF(spec))
						switch {
						case err == nil:
							accept++
							if !kernelTook {
								falseAccept++
								notes = append(notes, fmt.Sprintf("accepted %+v, the kernel refused it", l))
							}
						case errors.Is(err, verifier.ErrNotImplemented):
							unjudged++
							if kernelTook {
								missed++
								notes = append(notes, fmt.Sprintf("unjudged %+v, the kernel took it: %v", l, err))
							}
						default:
							refuse++
							if kernelTook {
								falseReject++
								notes = append(notes, fmt.Sprintf("refused %+v, the kernel took it: %v", l, err))
							}
						}
					}
				}
			}
			t.Logf("%s: accepted %d, refused %d, unjudged %d (kernel took %d)", rel, accept, refuse, unjudged, len(accepted[rel]))
			for _, n := range notes {
				t.Log(n)
			}
			if falseAccept != 0 || falseReject != 0 || missed != 0 {
				t.Errorf("%d loads accepted that the kernel refused, %d refused that it took, %d left unjudged that it took",
					falseAccept, falseReject, missed)
			}
		})
	}
}
