package bpf_test

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/tehmaze/bpf"
)

// tcpPacket builds an Ethernet/IPv4/TCP frame with the given destination
// port. Only the fields the filters below look at are filled in.
func tcpPacket(dstPort uint16) []byte {
	pkt := make([]byte, 14+20+20)
	binary.BigEndian.PutUint16(pkt[12:], 0x0800) // EtherType: IPv4
	pkt[14] = 0x45                               // IPv4, header length 5 words
	pkt[23] = 6                                  // protocol: TCP
	binary.BigEndian.PutUint16(pkt[34:], 49152)  // source port
	binary.BigEndian.PutUint16(pkt[36:], dstPort)
	return pkt
}

// Load a program printed by "tcpdump -dd 'tcp port 80'" and run it over
// packets. The verdict is the number of bytes to accept; zero rejects.
func Example() {
	const dd = `
{ 0x28, 0, 0, 0x0000000c },
{ 0x15, 0, 6, 0x000086dd },
{ 0x30, 0, 0, 0x00000014 },
{ 0x15, 0, 15, 0x00000006 },
{ 0x28, 0, 0, 0x00000036 },
{ 0x15, 12, 0, 0x00000050 },
{ 0x28, 0, 0, 0x00000038 },
{ 0x15, 10, 11, 0x00000050 },
{ 0x15, 0, 10, 0x00000800 },
{ 0x30, 0, 0, 0x00000017 },
{ 0x15, 0, 8, 0x00000006 },
{ 0x28, 0, 0, 0x00000014 },
{ 0x45, 6, 0, 0x00001fff },
{ 0xb1, 0, 0, 0x0000000e },
{ 0x48, 0, 0, 0x0000000e },
{ 0x15, 2, 0, 0x00000050 },
{ 0x48, 0, 0, 0x00000010 },
{ 0x15, 0, 1, 0x00000050 },
{ 0x6, 0, 0, 0x00040000 },
{ 0x6, 0, 0, 0x00000000 },
`
	prog, err := bpf.ParseDD(strings.NewReader(dd))
	if err != nil {
		fmt.Println(err)
		return
	}
	vm, err := bpf.NewRaw(prog) // validates like the kernel, then compiles
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, port := range []uint16{80, 8080} {
		n, err := vm.Run(tcpPacket(port))
		if err != nil {
			fmt.Println(err)
			return
		}
		fmt.Printf("dst port %d: accept %d bytes\n", port, n)
	}
	// Output:
	// dst port 80: accept 262144 bytes
	// dst port 8080: accept 0 bytes
}

// Build a program from Instruction values. This one accepts ARP frames.
func ExampleNew() {
	vm, err := bpf.New([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2}, // A = EtherType
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x0806, SkipFalse: 1},
		bpf.RetConstant{Val: 262144}, // ARP: accept
		bpf.RetConstant{Val: 0},      // anything else: reject
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	arp := make([]byte, 42)
	binary.BigEndian.PutUint16(arp[12:], 0x0806)
	for _, pkt := range [][]byte{arp, tcpPacket(80)} {
		n, _ := vm.Run(pkt)
		fmt.Println(n)
	}
	// Output:
	// 262144
	// 0
}

// Write a program with labels instead of counting instructions: accept TCP
// to port 80 or 443 over IPv4. Jumps name their targets, and "" falls
// through to the next instruction.
func ExampleAssembler() {
	var a bpf.Assembler
	a.Emit(bpf.LoadAbsolute{Off: 12, Size: 2}) // EtherType
	a.JumpIf(bpf.JumpNotEqual, 0x0800, "reject", "")
	a.Emit(bpf.LoadAbsolute{Off: 23, Size: 1}) // IP protocol
	a.JumpIf(bpf.JumpNotEqual, 6, "reject", "")
	a.Emit(bpf.LoadAbsolute{Off: 36, Size: 2}) // TCP destination port
	a.JumpIf(bpf.JumpEqual, 80, "accept", "")
	a.JumpIf(bpf.JumpEqual, 443, "accept", "reject")
	a.Label("accept")
	a.Emit(bpf.RetConstant{Val: 262144})
	a.Label("reject")
	a.Emit(bpf.RetConstant{Val: 0})

	prog, err := a.Assemble()
	if err != nil {
		fmt.Println(err)
		return
	}
	vm, err := bpf.NewRaw(prog)
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, port := range []uint16{80, 443, 8080} {
		n, _ := vm.Run(tcpPacket(port))
		fmt.Printf("dst port %d: %d\n", port, n)
	}

	// A label that is never bound is an error that names it.
	var bad bpf.Assembler
	bad.Jump("nowhere")
	bad.Emit(bpf.RetConstant{})
	_, err = bad.Assemble()
	fmt.Println(errors.Is(err, bpf.ErrUndefinedLabel), err)
	// Output:
	// dst port 80: 262144
	// dst port 443: 262144
	// dst port 8080: 0
	// true bpf: asm: instruction 0, label "nowhere": bpf: undefined label
}

// Ancillary loads such as the VLAN tag read per-packet Metadata, because on
// Linux the tag may live in the sk_buff and not in the packet bytes.
func ExampleVM_RunMeta() {
	vm, err := bpf.New([]bpf.Instruction{
		bpf.LoadExtension{Num: bpf.ExtVLANTag},
		bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0x0fff}, // VLAN ID
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 100, SkipFalse: 1},
		bpf.RetConstant{Val: 0xffff},
		bpf.RetConstant{Val: 0},
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	pkt := make([]byte, 60)
	for _, vid := range []uint16{100, 200} {
		md := &bpf.Metadata{VLANPresent: true, VLANTag: vid, VLANProto: 0x8100}
		n, _ := vm.RunMeta(pkt, uint32(len(pkt)), md)
		fmt.Printf("vlan %d: %d\n", vid, n)
	}
	// Without metadata the tag reads as 0.
	n, _ := vm.Run(pkt)
	fmt.Println("no tag:", n)
	// Output:
	// vlan 100: 65535
	// vlan 200: 0
	// no tag: 0
}

// seccompAllowlist allows read(2) (nr 0 on x86-64) and fails every other
// system call with EPERM.
func seccompAllowlist() []bpf.RawInstruction {
	raw, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 0, Size: 4}, // seccomp_data.nr
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0, SkipFalse: 1},
		bpf.RetConstant{Val: bpf.SeccompRetAllow},
		bpf.RetConstant{Val: bpf.SeccompRetErrno | 1},
	})
	if err != nil {
		panic(err)
	}
	return raw
}

// ValidateSeccomp applies the kernel's extra rules for seccomp filters: only
// aligned 32-bit loads from the 64-byte seccomp_data are allowed.
func ExampleValidateSeccomp() {
	fmt.Println(bpf.ValidateSeccomp(seccompAllowlist()))

	bad, _ := bpf.Assemble([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 0, Size: 2}, // 16-bit load: not allowed
		bpf.RetConstant{Val: bpf.SeccompRetAllow},
	})
	err := bpf.ValidateSeccomp(bad)
	fmt.Println(errors.Is(err, bpf.ErrInvalidInstruction))
	// Output:
	// <nil>
	// true
}

func ExampleVM_RunSeccomp() {
	vm, err := bpf.NewRaw(seccompAllowlist(), bpf.WithSeccomp(binary.LittleEndian))
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, nr := range []int32{0, 59} {
		v, _ := vm.RunSeccomp(&bpf.SeccompData{NR: nr})
		switch v & bpf.SeccompRetActionFull {
		case bpf.SeccompRetAllow:
			fmt.Printf("nr %d: allow\n", nr)
		case bpf.SeccompRetErrno:
			fmt.Printf("nr %d: errno %d\n", nr, v&bpf.SeccompRetData)
		}
	}
	// Output:
	// nr 0: allow
	// nr 59: errno 1
}

// Encode serialises sock_filter records and Decode reads them back. Decode
// does not validate; use [bpf.Validate] or [bpf.NewRaw] for that.
func ExampleDecode() {
	raw, _ := bpf.Assemble([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},
		bpf.RetA{},
	})
	b := bpf.Encode(raw, binary.BigEndian)
	fmt.Println(hex.EncodeToString(b))

	back, err := bpf.Decode(b, binary.BigEndian)
	if err != nil {
		fmt.Println(err)
		return
	}
	insns, _ := bpf.Disassemble(back)
	for _, ins := range insns {
		fmt.Println(ins)
	}

	_, err = bpf.Decode(b[:5], binary.BigEndian)
	fmt.Println(errors.Is(err, bpf.ErrShortBuffer))
	// Output:
	// 002800000000000c0016000000000000
	// ldh [12]
	// ret a
	// true
}
