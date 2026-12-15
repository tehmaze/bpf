// Command loader applies OCI seccomp JSON with libseccomp and exports the
// result as classic BPF. It is the judge of oracle 2: the Go tests run the
// exported programs and compare them with the verdicts of the policy.
//
// Usage: loader OUTDIR FILE.oci.json...
//
// It does what a runtime does with libseccomp: one context with every
// architecture of the profile, a name resolved with seccomp_syscall_resolve_name
// (which gives libseccomp's pseudo number for a name the native architecture
// lacks, and libseccomp translates it for each architecture) and a rule added
// with seccomp_rule_add. A name libseccomp does not know, or cannot add, is
// skipped, as runc skips it. For FILE.oci.json it writes OUTDIR/FILE.bin,
// libseccomp's program, and OUTDIR/FILE.unknown, the names it skipped.
package main

/*
#cgo LDFLAGS: -lseccomp
#include <errno.h>
#include <seccomp.h>
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"unsafe"
)

type profile struct {
	DefaultAction   string   `json:"defaultAction"`
	DefaultErrnoRet *uint    `json:"defaultErrnoRet"`
	Architectures   []string `json:"architectures"`
	Syscalls        []struct {
		Names    []string `json:"names"`
		Action   string   `json:"action"`
		ErrnoRet *uint    `json:"errnoRet"`
		Args     []struct {
			Index    uint   `json:"index"`
			Value    uint64 `json:"value"`
			ValueTwo uint64 `json:"valueTwo"`
			Op       string `json:"op"`
		} `json:"args"`
	} `json:"syscalls"`
}

var arches = map[string]C.uint32_t{
	"SCMP_ARCH_X86_64":  C.SCMP_ARCH_X86_64,
	"SCMP_ARCH_X86":     C.SCMP_ARCH_X86,
	"SCMP_ARCH_X32":     C.SCMP_ARCH_X32,
	"SCMP_ARCH_AARCH64": C.SCMP_ARCH_AARCH64,
	"SCMP_ARCH_ARM":     C.SCMP_ARCH_ARM,
	"SCMP_ARCH_RISCV64": C.SCMP_ARCH_RISCV64,
}

var ops = map[string]C.enum_scmp_compare{
	"SCMP_CMP_NE":        C.SCMP_CMP_NE,
	"SCMP_CMP_LT":        C.SCMP_CMP_LT,
	"SCMP_CMP_LE":        C.SCMP_CMP_LE,
	"SCMP_CMP_EQ":        C.SCMP_CMP_EQ,
	"SCMP_CMP_GE":        C.SCMP_CMP_GE,
	"SCMP_CMP_GT":        C.SCMP_CMP_GT,
	"SCMP_CMP_MASKED_EQ": C.SCMP_CMP_MASKED_EQ,
}

func action(name string, errno *uint) (uint32, error) {
	data := uint32(0)
	if errno != nil {
		data = uint32(*errno) & 0xffff
	}

	switch name {
	case "SCMP_ACT_ALLOW":
		return 0x7fff0000, nil
	case "SCMP_ACT_KILL":
		return 0x00000000, nil
	case "SCMP_ACT_KILL_PROCESS":
		return 0x80000000, nil
	case "SCMP_ACT_TRAP":
		return 0x00030000, nil
	case "SCMP_ACT_LOG":
		return 0x7ffc0000, nil
	case "SCMP_ACT_ERRNO":
		if errno == nil {
			data = uint32(C.EPERM)
		}

		return 0x00050000 | data, nil
	case "SCMP_ACT_TRACE":
		return 0x7ff00000 | data, nil
	}

	return 0, fmt.Errorf("unsupported action %s", name)
}

func main() {
	if len(os.Args) < 3 {
		log.Fatal("usage: loader OUTDIR FILE.oci.json...")
	}

	out := os.Args[1]

	for _, file := range os.Args[2:] {
		raw, err := os.ReadFile(file)
		if err != nil {
			log.Fatal(err)
		}

		var p profile
		if err := json.Unmarshal(raw, &p); err != nil {
			log.Fatalf("%s: %v", file, err)
		}

		prefix := filepath.Join(out, strings.TrimSuffix(filepath.Base(file), ".oci.json"))
		if err := build(&p, prefix); err != nil {
			log.Fatalf("%s: %v", file, err)
		}
	}
}

func build(p *profile, prefix string) error {
	def, err := action(p.DefaultAction, p.DefaultErrnoRet)
	if err != nil {
		return err
	}

	ctx := C.seccomp_init(C.uint32_t(def))
	if ctx == nil {
		return fmt.Errorf("seccomp_init failed")
	}
	defer C.seccomp_release(ctx)

	// Skip calls an architecture lacks instead of failing the rule.
	C.seccomp_attr_set(ctx, C.SCMP_FLTATR_API_TSKIP, 1)

	// Exactly the architectures of the profile.
	native := C.seccomp_arch_native()
	nativeListed := false

	for _, a := range p.Architectures {
		tok, ok := arches[a]
		if !ok {
			return fmt.Errorf("unknown architecture %s", a)
		}

		nativeListed = nativeListed || tok == native

		if rc := C.seccomp_arch_add(ctx, tok); rc != 0 && rc != -C.EEXIST {
			return fmt.Errorf("seccomp_arch_add %s: %d", a, rc)
		}
	}

	if !nativeListed {
		if rc := C.seccomp_arch_remove(ctx, native); rc != 0 {
			return fmt.Errorf("seccomp_arch_remove: %d", rc)
		}
	}

	var unknown []string

	for _, sc := range p.Syscalls {
		act, err := action(sc.Action, sc.ErrnoRet)
		if err != nil {
			return err
		}

		for _, name := range sc.Names {
			cname := C.CString(name)
			nr := C.seccomp_syscall_resolve_name(cname)
			C.free(unsafe.Pointer(cname))

			if nr == C.__NR_SCMP_ERROR {
				unknown = append(unknown, name)

				continue
			}

			// The conditions of the entry, as runtime does: one rule per entry.
			var cmps []C.struct_scmp_arg_cmp

			for _, a := range sc.Args {
				op, ok := ops[a.Op]
				if !ok {
					return fmt.Errorf("%s: unknown operator %s", name, a.Op)
				}

				cmps = append(cmps, C.struct_scmp_arg_cmp{
					arg:     C.uint(a.Index),
					op:      op,
					datum_a: C.scmp_datum_t(a.Value),
					datum_b: C.scmp_datum_t(a.ValueTwo),
				})
			}

			var argp *C.struct_scmp_arg_cmp
			if len(cmps) > 0 {
				argp = &cmps[0]
			}

			if rc := C.seccomp_rule_add_array(ctx, C.uint32_t(act), nr, C.uint(len(cmps)), argp); rc != 0 {
				log.Printf("%s: %s (nr %d): seccomp_rule_add_array: %d, skipped", prefix, name, nr, rc)

				unknown = append(unknown, name)
			}
		}
	}

	f, err := os.Create(prefix + ".bin")
	if err != nil {
		return err
	}
	defer f.Close()

	if rc := C.seccomp_export_bpf(ctx, C.int(f.Fd())); rc != 0 {
		return fmt.Errorf("seccomp_export_bpf: %d", rc)
	}

	return os.WriteFile(prefix+".unknown", []byte(strings.Join(unknown, "\n")+"\n"), 0o644)
}
