package cbpf_test

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/cbpf"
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
	prog, err := cbpf.ParseDD(strings.NewReader(dd))
	if err != nil {
		fmt.Println(err)
		return
	}
	vm, err := cbpf.NewRaw(prog) // validates like the kernel, then compiles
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
	vm, err := cbpf.New([]cbpf.Instruction{
		cbpf.LoadAbsolute{Off: 12, Size: 2}, // A = EtherType
		cbpf.JumpIf{Cond: cbpf.JumpEqual, Val: 0x0806, SkipFalse: 1},
		cbpf.RetConstant{Val: 262144}, // ARP: accept
		cbpf.RetConstant{Val: 0},      // anything else: reject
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
	var a cbpf.Assembler
	a.Emit(cbpf.LoadAbsolute{Off: 12, Size: 2}) // EtherType
	a.JumpIf(cbpf.JumpNotEqual, 0x0800, "reject", "")
	a.Emit(cbpf.LoadAbsolute{Off: 23, Size: 1}) // IP protocol
	a.JumpIf(cbpf.JumpNotEqual, 6, "reject", "")
	a.Emit(cbpf.LoadAbsolute{Off: 36, Size: 2}) // TCP destination port
	a.JumpIf(cbpf.JumpEqual, 80, "accept", "")
	a.JumpIf(cbpf.JumpEqual, 443, "accept", "reject")
	a.Label("accept")
	a.Emit(cbpf.RetConstant{Val: 262144})
	a.Label("reject")
	a.Emit(cbpf.RetConstant{Val: 0})

	prog, err := a.Assemble()
	if err != nil {
		fmt.Println(err)
		return
	}
	vm, err := cbpf.NewRaw(prog)
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, port := range []uint16{80, 443, 8080} {
		n, _ := vm.Run(tcpPacket(port))
		fmt.Printf("dst port %d: %d\n", port, n)
	}

	// A label that is never bound is an error that names it.
	var bad cbpf.Assembler
	bad.Jump("nowhere")
	bad.Emit(cbpf.RetConstant{})
	_, err = bad.Assemble()
	fmt.Println(errors.Is(err, cbpf.ErrUndefinedLabel), err)
	// Output:
	// dst port 80: 262144
	// dst port 443: 262144
	// dst port 8080: 0
	// true bpf: asm: instruction 0, label "nowhere": bpf: undefined label
}

// Ancillary loads such as the VLAN tag read per-packet Metadata, because on
// Linux the tag may live in the sk_buff and not in the packet bytes.
func ExampleVM_RunMeta() {
	vm, err := cbpf.New([]cbpf.Instruction{
		cbpf.LoadExtension{Num: cbpf.ExtVLANTag},
		cbpf.ALUOpConstant{Op: cbpf.ALUOpAnd, Val: 0x0fff}, // VLAN ID
		cbpf.JumpIf{Cond: cbpf.JumpEqual, Val: 100, SkipFalse: 1},
		cbpf.RetConstant{Val: 0xffff},
		cbpf.RetConstant{Val: 0},
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	pkt := make([]byte, 60)
	for _, vid := range []uint16{100, 200} {
		md := &cbpf.Metadata{VLANPresent: true, VLANTag: vid, VLANProto: 0x8100}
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

// WithContext runs a program over a fixed-size structure instead of a
// packet, the way the kernel runs seccomp filters. The structure here is
// little-endian: a 32-bit call number at offset 0 and a 16-bit port at
// offset 4. The program accepts call 41 on port 80.
func ExampleWithContext() {
	prog := []cbpf.Instruction{
		cbpf.LoadAbsolute{Off: 0, Size: 4},
		cbpf.JumpIf{Cond: cbpf.JumpEqual, Val: 41, SkipFalse: 3},
		cbpf.LoadAbsolute{Off: 4, Size: 2},
		cbpf.JumpIf{Cond: cbpf.JumpEqual, Val: 80, SkipFalse: 1},
		cbpf.RetConstant{Val: 1},
		cbpf.RetConstant{Val: 0},
	}
	vm, err := cbpf.New(prog, cbpf.WithContext(binary.LittleEndian, 8))
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, c := range []struct {
		nr   uint32
		port uint16
	}{{41, 80}, {41, 22}, {1, 80}} {
		var ctx [8]byte
		binary.LittleEndian.PutUint32(ctx[0:], c.nr)
		binary.LittleEndian.PutUint16(ctx[4:], c.port)
		verdict, _ := vm.Run(ctx[:])
		fmt.Printf("nr %d port %d: %d\n", c.nr, c.port, verdict)
	}

	// The context has a fixed size.
	_, err = vm.Run(make([]byte, 4))
	fmt.Println(errors.Is(err, bpf.ErrShortBuffer))
	// Output:
	// nr 41 port 80: 1
	// nr 41 port 22: 0
	// nr 1 port 80: 0
	// true
}

// Encode serialises sock_filter records and Decode reads them back. Decode
// does not validate; use [cbpf.Validate] or [cbpf.NewRaw] for that.
func ExampleDecode() {
	raw, _ := cbpf.Assemble([]cbpf.Instruction{
		cbpf.LoadAbsolute{Off: 12, Size: 2},
		cbpf.RetA{},
	})
	b := cbpf.Encode(raw, binary.BigEndian)
	fmt.Println(hex.EncodeToString(b))

	back, err := cbpf.Decode(b, binary.BigEndian)
	if err != nil {
		fmt.Println(err)
		return
	}
	insns, _ := cbpf.Disassemble(back)
	for _, ins := range insns {
		fmt.Println(ins)
	}

	_, err = cbpf.Decode(b[:5], binary.BigEndian)
	fmt.Println(errors.Is(err, bpf.ErrShortBuffer))
	// Output:
	// 002800000000000c0016000000000000
	// ldh [12]
	// ret a
	// true
}
