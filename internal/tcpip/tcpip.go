// Package tcpip implements minimal IPv4/TCP packet parsing and a small
// userspace TCP stack.
//
// The stack terminates TCP connections that arrive on a TUN interface and
// relays the byte streams through a dial function (normally the SSH tunnel
// pool, i.e. SOCKS5 CONNECT to the destination). It is intentionally
// minimal: IPv4 only, no window scaling, no SACK, no timestamps, in-order
// delivery, simple retransmission. That is enough for a VPN client whose
// peer is the local kernel TCP stack, which is well-behaved and
// retransmits anything we drop.
package tcpip

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
)

// TCP flag bits.
const (
	FlagFIN = 0x01
	FlagSYN = 0x02
	FlagRST = 0x04
	FlagPSH = 0x08
	FlagACK = 0x10
)

// Checksum computes the internet checksum (RFC 1071) over data.
func Checksum(data []byte) uint16 {
	var sum uint32
	n := len(data)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if n%2 == 1 {
		sum += uint32(data[n-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(^sum)
}

// IPv4Header is a parsed IPv4 header.
type IPv4Header struct {
	Version  int
	IHL      int
	TOS      uint8
	TotalLen int
	ID       uint16
	Flags    uint8
	FragOff  uint16
	TTL      uint8
	Protocol uint8
	Src      net.IP
	Dst      net.IP
}

// ParseIPv4 validates an IPv4 packet and returns its header and payload.
// It does not verify the header checksum (callers may drop bad packets
// cheaply by checking the returned error only for structure).
func ParseIPv4(pkt []byte) (*IPv4Header, []byte, error) {
	if len(pkt) < 20 {
		return nil, nil, fmt.Errorf("short IPv4 packet (%d bytes)", len(pkt))
	}
	if pkt[0]>>4 != 4 {
		return nil, nil, fmt.Errorf("not IPv4 (version %d)", pkt[0]>>4)
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return nil, nil, fmt.Errorf("bad IPv4 IHL %d", ihl)
	}
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if total < ihl || total > len(pkt) {
		return nil, nil, fmt.Errorf("bad IPv4 total length %d", total)
	}
	h := &IPv4Header{
		Version:  4,
		IHL:      ihl,
		TOS:      pkt[1],
		TotalLen: total,
		ID:       binary.BigEndian.Uint16(pkt[4:6]),
		Flags:    pkt[6] >> 5,
		FragOff:  binary.BigEndian.Uint16(pkt[6:8]) & 0x1fff,
		TTL:      pkt[8],
		Protocol: pkt[9],
		Src:      net.IP(pkt[12:16]),
		Dst:      net.IP(pkt[16:20]),
	}
	if h.Flags&0x1 != 0 || h.FragOff != 0 {
		return nil, nil, fmt.Errorf("fragmented IPv4 packet (unsupported)")
	}
	return h, pkt[ihl:total], nil
}

// BuildIPv4 renders an IPv4 packet with the given payload. The caller
// supplies the IP ID; TTL is 64.
func BuildIPv4(src, dst net.IP, proto uint8, id uint16, payload []byte) []byte {
	pkt := make([]byte, 20+len(payload))
	pkt[0] = 0x45
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[2:4], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(pkt[4:6], id)
	pkt[6] = 0x40 // DF
	pkt[7] = 0
	pkt[8] = 64 // TTL
	pkt[9] = proto
	copy(pkt[12:16], src.To4())
	copy(pkt[16:20], dst.To4())
	binary.BigEndian.PutUint16(pkt[10:12], Checksum(pkt[:20]))
	copy(pkt[20:], payload)
	return pkt
}

// TCPHeader is a parsed TCP header.
type TCPHeader struct {
	SrcPort uint16
	DstPort uint16
	Seq     uint32
	Ack     uint32
	DataOff int
	Flags   uint8
	Window  uint16
}

// ParseTCP validates a TCP segment and returns its header and payload.
func ParseTCP(seg []byte) (*TCPHeader, []byte, error) {
	if len(seg) < 20 {
		return nil, nil, fmt.Errorf("short TCP segment (%d bytes)", len(seg))
	}
	doff := int(seg[12]>>4) * 4
	if doff < 20 || len(seg) < doff {
		return nil, nil, fmt.Errorf("bad TCP data offset %d", doff)
	}
	h := &TCPHeader{
		SrcPort: binary.BigEndian.Uint16(seg[0:2]),
		DstPort: binary.BigEndian.Uint16(seg[2:4]),
		Seq:     binary.BigEndian.Uint32(seg[4:8]),
		Ack:     binary.BigEndian.Uint32(seg[8:12]),
		DataOff: doff,
		Flags:   seg[13],
		Window:  binary.BigEndian.Uint16(seg[14:16]),
	}
	return h, seg[doff:], nil
}

// TCPOptions parses the MSS option (if present) from a TCP header.
func TCPOptions(seg []byte) (mss uint16) {
	mss, _, _ = TCPOptionsFull(seg)
	return mss
}

// TCPOptionsFull parses MSS and RFC 7323 Window Scale options from a TCP header.
func TCPOptionsFull(seg []byte) (mss uint16, wscale uint8, hasWScale bool) {
	if len(seg) < 20 {
		return 0, 0, false
	}
	doff := int(seg[12]>>4) * 4
	if doff <= 20 || len(seg) < doff {
		return 0, 0, false
	}
	opts := seg[20:doff]
	for i := 0; i < len(opts); {
		switch opts[i] {
		case 0: // EOL
			return mss, wscale, hasWScale
		case 1: // NOP
			i++
		case 2: // MSS
			if i+3 < len(opts) && opts[i+1] == 4 {
				mss = binary.BigEndian.Uint16(opts[i+2 : i+4])
			}
			i += 4
		case 3: // Window Scale (RFC 7323)
			if i+2 < len(opts) && opts[i+1] == 3 {
				wscale = opts[i+2]
				if wscale > 14 {
					wscale = 14
				}
				hasWScale = true
			}
			i += 3
		default:
			if i+1 >= len(opts) || opts[i+1] == 0 {
				return mss, wscale, hasWScale
			}
			i += int(opts[i+1])
		}
	}
	return mss, wscale, hasWScale
}

// BuildTCP renders a TCP segment (header + payload) with a correct
// checksum. options are raw TCP option bytes (e.g. MSS in a SYN-ACK).
func BuildTCP(src, dst net.IP, srcPort, dstPort uint16, seq, ack uint32, flags uint8, window uint16, options, payload []byte) []byte {
	hdrLen := 20 + len(options)
	seg := make([]byte, hdrLen+len(payload))
	binary.BigEndian.PutUint16(seg[0:2], srcPort)
	binary.BigEndian.PutUint16(seg[2:4], dstPort)
	binary.BigEndian.PutUint32(seg[4:8], seq)
	binary.BigEndian.PutUint32(seg[8:12], ack)
	seg[12] = byte(hdrLen/4) << 4
	seg[13] = flags
	binary.BigEndian.PutUint16(seg[14:16], window)
	copy(seg[20:20+len(options)], options)
	copy(seg[hdrLen:], payload)
	// TCP checksum over pseudo-header + segment.
	sum := tcpChecksum(src, dst, seg)
	binary.BigEndian.PutUint16(seg[16:18], sum)
	return seg
}

// MSSOption renders a 4-byte MSS TCP option.
func MSSOption(mss uint16) []byte {
	o := make([]byte, 4)
	o[0] = 2
	o[1] = 4
	binary.BigEndian.PutUint16(o[2:4], mss)
	return o
}

// SynAckOptions renders MSS plus an optional RFC 7323 Window Scale option
// padded to a 4-byte boundary.
func SynAckOptions(mss uint16, wscale uint8, includeWScale bool) []byte {
	if !includeWScale {
		return MSSOption(mss)
	}
	// 4 bytes MSS + 1 byte NOP + 3 bytes WScale = 8 bytes (aligned).
	o := make([]byte, 8)
	o[0] = 2
	o[1] = 4
	binary.BigEndian.PutUint16(o[2:4], mss)
	o[4] = 1 // NOP
	o[5] = 3 // Window Scale
	o[6] = 3 // length
	o[7] = wscale
	return o
}

// BuildIPv4TCP renders a complete IPv4+TCP packet in a single allocation,
// avoiding the separate BuildTCP + BuildIPv4 copies on the hot data path.
func BuildIPv4TCP(src, dst net.IP, id uint16, srcPort, dstPort uint16, seq, ack uint32, flags uint8, window uint16, options, payload []byte) []byte {
	tcpHdrLen := 20 + len(options)
	tcpLen := tcpHdrLen + len(payload)
	totalLen := 20 + tcpLen
	pkt := make([]byte, totalLen)

	src4 := src.To4()
	dst4 := dst.To4()

	// IPv4 header
	pkt[0] = 0x45
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], id)
	pkt[6] = 0x40 // DF
	pkt[7] = 0
	pkt[8] = 64 // TTL
	pkt[9] = 6  // TCP
	copy(pkt[12:16], src4)
	copy(pkt[16:20], dst4)
	binary.BigEndian.PutUint16(pkt[10:12], Checksum(pkt[:20]))

	// TCP header + payload
	seg := pkt[20:]
	binary.BigEndian.PutUint16(seg[0:2], srcPort)
	binary.BigEndian.PutUint16(seg[2:4], dstPort)
	binary.BigEndian.PutUint32(seg[4:8], seq)
	binary.BigEndian.PutUint32(seg[8:12], ack)
	seg[12] = byte(tcpHdrLen/4) << 4
	seg[13] = flags
	binary.BigEndian.PutUint16(seg[14:16], window)
	copy(seg[20:tcpHdrLen], options)
	copy(seg[tcpHdrLen:], payload)
	binary.BigEndian.PutUint16(seg[16:18], tcpChecksum(src4, dst4, seg))
	return pkt
}

func tcpChecksum(src, dst net.IP, seg []byte) uint16 {
	pseudo := getPseudoBuf(12 + len(seg))
	copy(pseudo[0:4], src.To4())
	copy(pseudo[4:8], dst.To4())
	pseudo[8] = 0
	pseudo[9] = 6 // TCP
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(seg)))
	copy(pseudo[12:], seg)
	sum := Checksum(pseudo)
	putPseudoBuf(pseudo)
	return sum
}

// UDPHeader is a parsed UDP header.
type UDPHeader struct {
	SrcPort uint16
	DstPort uint16
	Length  uint16
}

// ParseUDP validates a UDP datagram and returns its header and payload.
func ParseUDP(dgram []byte) (*UDPHeader, []byte, error) {
	if len(dgram) < 8 {
		return nil, nil, fmt.Errorf("short UDP datagram (%d bytes)", len(dgram))
	}
	h := &UDPHeader{
		SrcPort: binary.BigEndian.Uint16(dgram[0:2]),
		DstPort: binary.BigEndian.Uint16(dgram[2:4]),
		Length:  binary.BigEndian.Uint16(dgram[4:6]),
	}
	if int(h.Length) < 8 || int(h.Length) > len(dgram) {
		return nil, nil, fmt.Errorf("bad UDP length %d", h.Length)
	}
	return h, dgram[8:h.Length], nil
}

// BuildUDP renders a UDP datagram with a correct checksum. A zero UDP
// checksum is legal for IPv4, but we compute it anyway.
func BuildUDP(src, dst net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	dgram := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(dgram[0:2], srcPort)
	binary.BigEndian.PutUint16(dgram[2:4], dstPort)
	binary.BigEndian.PutUint16(dgram[4:6], uint16(8+len(payload)))
	copy(dgram[8:], payload)
	binary.BigEndian.PutUint16(dgram[6:8], udpChecksum(src, dst, dgram))
	return dgram
}

func udpChecksum(src, dst net.IP, dgram []byte) uint16 {
	pseudo := getPseudoBuf(12 + len(dgram))
	copy(pseudo[0:4], src.To4())
	copy(pseudo[4:8], dst.To4())
	pseudo[8] = 0
	pseudo[9] = 17 // UDP
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(dgram)))
	copy(pseudo[12:], dgram)
	sum := Checksum(pseudo)
	putPseudoBuf(pseudo)
	if sum == 0 {
		return 0xffff // transmitted zero means "no checksum"; avoid it
	}
	return sum
}

// pseudoBufPool recycles the scratch buffers used to build the
// pseudo-header + segment inputs to Checksum (tcpChecksum,
// udpChecksum). Those were a fresh allocation per segment — one per
// packet in both directions — so a busy tunnel allocated constantly.
// A pooled buffer is only ever used synchronously inside one
// checksum call: the result is a uint16, and neither the segment nor
// the datagram keeps a reference to the buffer, so returning it to
// the pool cannot alias live data.
//
// maxPooledPseudoBuf caps the retained size: a pseudo-header is 12
// bytes plus one segment, and a segment cannot exceed a full-size IP
// packet, so anything larger is a caller error in the making and is
// dropped instead of being parked in the pool.
const maxPooledPseudoBuf = 65535 + 12

var pseudoBufPool = sync.Pool{New: func() any { return make([]byte, 0, 1024) }}

// getPseudoBuf returns a scratch buffer of exactly n bytes, reused
// from the pool when one fits. A pooled buffer that is too small is
// discarded (not grown in place: growing would keep a too-small
// buffer out of the pool and allocate anyway).
func getPseudoBuf(n int) []byte {
	if b, ok := pseudoBufPool.Get().([]byte); ok && cap(b) >= n {
		return b[:n]
	}
	return make([]byte, n)
}

// putPseudoBuf returns a scratch buffer to the pool for reuse.
// Oversized buffers are dropped so one jumbo segment cannot pin a
// large allocation in the pool forever.
func putPseudoBuf(b []byte) {
	if cap(b) > maxPooledPseudoBuf {
		return
	}
	pseudoBufPool.Put(b[:0])
}
