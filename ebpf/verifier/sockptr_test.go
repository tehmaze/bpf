package verifier

import (
	"errors"
	"strings"
	"testing"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf"
	"github.com/tehmaze/bpf/ebpf/progs"
)

// TestSocketPointerFields checks what a program may do with the socket
// pointers of the socket program types on every release, as the kernels
// answered TestOracleSocketPointers of the loadcheck harness.
func TestSocketPointerFields(t *testing.T) {
	const noField = "invalid bpf_context access"
	for _, f := range []struct {
		name   string
		typ    progs.Type
		attach progs.AttachType
		off    int16

		// since is the first release with the field.
		since bpf.KernelVersion

		// full is set for a pointer to a full socket, which may be read
		// from end to end, and null for one that may be NULL.
		full, null bool
	}{
		{"sk_msg sk", progs.TypeSKMsg, 0, 72, bpf.KernelVersion{Major: 5, Minor: 10}, true, false},
		{"sk_reuseport sk", progs.TypeSKReuseport, 0, 40, bpf.KernelVersion{Major: 5, Minor: 15}, true, false},
		{"sk_reuseport migrating_sk", progs.TypeSKReuseport, 0, 48, bpf.KernelVersion{Major: 5, Minor: 15}, false, true},
		{"sk_lookup sk", progs.TypeSKLookup, progs.AttachSKLookup, 0, bpf.KernelVersion{Major: 5, Minor: 10}, true, true},
		{"sock_ops sk", progs.TypeSockOps, 0, 184, bpf.KernelVersion{Major: 5, Minor: 4}, true, true},
	} {
		for _, kernel := range oracleKernels {
			k := kernelOf(t, kernel)
			if f.typ == progs.TypeSKLookup && !k.AtLeast(f.since) {
				continue // The program type is not there yet.
			}
			check := func(what string, nullCheck bool, want string, body ...ebpf.Instruction) {
				t.Helper()
				insns := []ebpf.Instruction{ebpf.LdxDW(r2, r1, f.off)}
				if nullCheck {
					insns = append(insns, ebpf.JeqImm(r2, 0, int16(len(body))))
				}
				insns = append(append(insns, body...), ebpf.Mov64Imm(r0, 1), ebpf.Exit())
				_, err := Verify(&Program{Instructions: insns, Type: f.typ, AttachType: f.attach, GPL: true}, WithKernel(k))
				if !k.AtLeast(f.since) {
					want = noField
				}
				if want == "" && err != nil || want != "" && (err == nil || errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), want)) {
					t.Errorf("%s on Linux %s, %s: got %v, want %q", f.name, kernel, what, err, want)
				}
			}
			desc, unchecked := "sock_common", ""
			if f.full {
				desc = "sock"
			}
			if f.null {
				unchecked = "invalid mem access '" + desc + "_or_null'"
			}
			check("load", false, "")
			check("read without a null check", false, unchecked, ebpf.LdxW(r3, r2, 4))
			for off := int16(0); off <= 80; off += 4 {
				want := ""
				switch {
				case off == 80, !f.full && off >= 8 && off <= 20, off == 76 && !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}):
					want = "invalid " + desc + " access"
				}
				check("read of a word", true, want, ebpf.LdxW(r3, r2, off))
			}
			check("store", true, "cannot write into "+desc, ebpf.Mov64Imm(r3, 0), ebpf.StxW(r2, r3, 16))
			check("arithmetic", true, "pointer arithmetic on "+desc+" prohibited", ebpf.Add64Imm(r2, 8))
		}
	}
}

// TestSockOpsPacket checks the packet of a sock_ops header option callback:
// the program may read it within the bounds it proved, and not write it.
func TestSockOpsPacket(t *testing.T) {
	for _, tc := range []struct {
		name   string
		access ebpf.Instruction
		want   string
	}{
		{"inside", ebpf.LdxB(r5, r2, 0), ""},
		{"past the end", ebpf.LdxB(r5, r2, 1), "invalid access to packet"},
		{"store", ebpf.StxB(r2, r1, 0), "cannot write into packet"},
	} {
		for _, kernel := range oracleKernels {
			insns := []ebpf.Instruction{
				ebpf.LdxDW(r2, r1, 192), ebpf.LdxDW(r3, r1, 200), ebpf.Mov64Imm(r1, 0),
				ebpf.Mov64Reg(r4, r2), ebpf.Add64Imm(r4, 1), ebpf.JgtReg(r4, r3, 1), tc.access,
				ebpf.Mov64Imm(r0, 1), ebpf.Exit(),
			}
			want := tc.want
			if k := kernelOf(t, kernel); !k.AtLeast(bpf.KernelVersion{Major: 5, Minor: 10}) {
				want = "invalid bpf_context access"
			}
			_, err := Verify(&Program{Instructions: insns, Type: progs.TypeSockOps, GPL: true}, WithKernel(kernelOf(t, kernel)))
			if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
				t.Errorf("%s on Linux %s: got %v, want %q", tc.name, kernel, err, want)
			}
		}
	}
}
