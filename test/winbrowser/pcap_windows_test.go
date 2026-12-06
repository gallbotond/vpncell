package winbrowser

import (
	"encoding/binary"
	"net"
)

// packet is what the tests need of a captured packet.
type packet struct {
	src, dst net.IP
	proto    byte // 6 = TCP
	dport    uint16
	syn      bool // SYN without ACK: a connection attempt
}

// packets decodes a pcapng file (pktmon etl2pcap writes Ethernet frames).
// Packets that are not IPv4 or IPv6 are skipped.
func packets(pcap []byte) []packet {
	var out []packet
	le := binary.LittleEndian
	for off := 0; off+12 <= len(pcap); {
		typ, n := le.Uint32(pcap[off:]), int(le.Uint32(pcap[off+4:]))
		if n < 12 || off+n > len(pcap) {
			break
		}
		if typ == 6 && n >= 32 { // enhanced packet block
			capLen := int(le.Uint32(pcap[off+20:]))
			if 28+capLen <= n {
				if p, ok := decode(pcap[off+28 : off+28+capLen]); ok {
					out = append(out, p)
				}
			}
		}
		off += (n + 3) &^ 3
	}
	return out
}

func decode(f []byte) (packet, bool) {
	var p packet
	if len(f) < 14 {
		return p, false
	}
	et, ip := binary.BigEndian.Uint16(f[12:]), f[14:]
	if et == 0x8100 && len(f) >= 18 { // VLAN
		et, ip = binary.BigEndian.Uint16(f[16:]), f[18:]
	}
	var l4 []byte
	switch et {
	case 0x0800:
		if len(ip) < 20 {
			return p, false
		}
		ihl := int(ip[0]&15) * 4
		if ihl < 20 || len(ip) < ihl {
			return p, false
		}
		p.proto, p.src, p.dst, l4 = ip[9], net.IP(ip[12:16]), net.IP(ip[16:20]), ip[ihl:]
	case 0x86dd:
		if len(ip) < 40 {
			return p, false
		}
		p.proto, p.src, p.dst, l4 = ip[6], net.IP(ip[8:24]), net.IP(ip[24:40]), ip[40:]
	default:
		return p, false
	}
	if p.proto == 6 && len(l4) >= 14 {
		p.dport = binary.BigEndian.Uint16(l4[2:])
		fl := l4[13]
		p.syn = fl&0x02 != 0 && fl&0x10 == 0
	}
	return p, true
}

// synTo counts connection attempts to dst (any port) in a capture.
func synTo(pcap []byte, dst net.IP) int {
	n := 0
	for _, p := range packets(pcap) {
		if p.syn && p.dst.Equal(dst) {
			n++
		}
	}
	return n
}
