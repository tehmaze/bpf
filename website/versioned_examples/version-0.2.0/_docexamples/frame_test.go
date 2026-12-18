package docexamples_test

import "encoding/binary"

// frame builds an Ethernet, IPv4 and TCP frame to the given destination port.
// Only the fields the filters read are set.
func frame(dstPort uint16) []byte {
	pkt := make([]byte, 14+20+20)
	binary.BigEndian.PutUint16(pkt[12:], 0x0800) // EtherType: IPv4
	pkt[14] = 0x45                               // version 4, header 5 words
	pkt[23] = 6                                  // protocol: TCP
	binary.BigEndian.PutUint16(pkt[36:], dstPort)
	return pkt
}
