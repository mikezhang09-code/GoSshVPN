package tcpip

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"sshvpn/internal/log"
)

// DialFunc dials an address through the tunnel pool (SOCKS5 CONNECT).
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

const (
	stateSynRcvd = iota
	stateEstablished
	stateFinWait1
	stateFinWait2
	stateCloseWait
	stateLastAck
)

const (
	mssOffer      = 1400
	advWindow     = 65535
	rtoBase       = time.Second
	rtoMax        = 5 * time.Second
	idleTimeout   = 5 * time.Minute
	maxSynRetrans = 5
	maxRetrans    = 10
	inBufCap      = 64 // queued kernel->upstream segments per connection
	// sendBufCap bounds the upstream->kernel send buffer per connection.
	// upstreamReader blocks (applies backpressure to the tunnel) instead
	// of growing memory without bound when the kernel receive window
	// stalls. 256 KiB is the low end of the 256–512 KiB range: with the
	// 64 KiB kernel window this is ~4 windows of buffering.
	sendBufCap = 256 * 1024
)

// flow identifies a TCP connection from the kernel side (source) to the
// internet side (destination).
type flow struct {
	srcIP   [4]byte
	srcPort uint16
	dstIP   [4]byte
	dstPort uint16
}

// Stack is a minimal userspace TCP stack. It terminates connections from
// the local kernel (arriving on a TUN interface) and relays them through
// Dial. Outbound IPv4 packets are delivered on Outbound().
type Stack struct {
	dial DialFunc
	log  *log.Logger
	out  chan []byte

	mu    sync.Mutex // guards conns
	conns map[flow]*tcpConn
	ids   uint32 // IP ID counter
	seq   uint32 // ISN counter
	stop  int32
}

// NewStack returns a Stack that is not yet running.
func NewStack(dial DialFunc, logger *log.Logger) *Stack {
	var seed [4]byte
	if _, err := rand.Read(seed[:]); err == nil {
		return &Stack{dial: dial, log: logger, out: make(chan []byte, 1024), conns: make(map[flow]*tcpConn), seq: binary.BigEndian.Uint32(seed[:])}
	}
	return &Stack{dial: dial, log: logger, out: make(chan []byte, 1024), conns: make(map[flow]*tcpConn), seq: uint32(time.Now().UnixNano())}
}

// Outbound returns the channel of IPv4 packets to write to the TUN device.
func (s *Stack) Outbound() <-chan []byte { return s.out }

// nextID allocates an IPv4 ID.
func (s *Stack) nextID() uint16 {
	return uint16(atomic.AddUint32(&s.ids, 1))
}

// nextISN allocates an initial sequence number.
func (s *Stack) nextISN() uint32 {
	return atomic.AddUint32(&s.seq, 0x1000)
}

// tcpConn is one userspace-terminated TCP connection.
type tcpConn struct {
	flow  flow
	state int
	mu    sync.Mutex // guards everything below

	closed       bool
	done         chan struct{}
	kISN         uint32
	kSeq         uint32 // next expected seq from kernel
	kWindow      uint16
	peerMSS      uint16
	oISN         uint32
	oUna         uint32 // oldest unacked seq
	sendBuf      []byte // upstream bytes not yet ACKed; sendBuf[0] is oUna
	// sendCond is signalled whenever sendBuf shrinks (ACK) or the
	// connection closes, so a blocked upstreamReader wakes up.
	// It uses c.mu; see upstreamReader.
	sendCond     *sync.Cond
	sent         int // bytes of sendBuf already transmitted
	lastSend     time.Time
	rto          time.Duration
	retransCount int
	finSent      bool
	finSeq       uint32
	finAcked     bool
	finPending   bool
	kernelDone   bool
	upstreamDone bool
	upstream     net.Conn
	inBuf        chan []byte // kernel payload -> upstream writer
	synAck       []byte      // stored SYN-ACK packet for retransmission
	synAckAt     time.Time
	synAckCount  int
	lastActivity time.Time
}

func seqAfter(a, b uint32) bool { return int32(a-b) > 0 }
func seqLE(a, b uint32) bool    { return int32(a-b) <= 0 }

// HandlePacket processes one IPv4 packet read from the TUN device.
func (s *Stack) HandlePacket(pkt []byte) {
	ip, payload, err := ParseIPv4(pkt)
	if err != nil {
		return
	}
	if ip.Protocol != 6 { // not TCP
		return
	}
	th, data, err := ParseTCP(payload)
	if err != nil {
		return
	}
	mss := TCPOptions(payload)
	f := flow{srcPort: th.SrcPort, dstPort: th.DstPort}
	copy(f.srcIP[:], ip.Src.To4())
	copy(f.dstIP[:], ip.Dst.To4())

	s.mu.Lock()
	c, ok := s.conns[f]
	if !ok {
		if th.Flags&FlagSYN == 0 {
			s.mu.Unlock()
			s.sendRST(ip, th, data)
			return
		}
		c = s.newConn(f, ip, th, mss)
		s.conns[f] = c
		s.mu.Unlock()
		s.startDial(c)
		// The SYN is fully processed by newConn (SYN-ACK already
		// sent). Do not run it through handlePacket as well: its
		// "retransmitted SYN" branch would send the SYN-ACK a
		// second time for the original SYN.
		return
	} else {
		s.mu.Unlock()
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	shouldClose := c.handlePacket(s, ip, th, data)
	c.mu.Unlock()
	if shouldClose {
		s.closeConn(f)
	}
}

// newConn creates a connection for an incoming SYN and returns the SYN-ACK
// packet to send. Caller must hold s.mu.
func (s *Stack) newConn(f flow, ip *IPv4Header, th *TCPHeader, mss uint16) *tcpConn {
	peerMSS := mss
	if peerMSS == 0 || peerMSS > 1460 {
		peerMSS = 1460
	}
	if peerMSS < 576 {
		peerMSS = 576
	}
	c := &tcpConn{
		flow:         f,
		state:        stateSynRcvd,
		done:         make(chan struct{}),
		kISN:         th.Seq,
		kSeq:         th.Seq + 1,
		kWindow:      th.Window,
		peerMSS:      peerMSS,
		oISN:         s.nextISN(),
		inBuf:        make(chan []byte, inBufCap),
		rto:          rtoBase,
		lastActivity: time.Now(),
	}
	c.oUna = c.oISN + 1
	c.sendCond = sync.NewCond(&c.mu)
	// SYN-ACK: seq=oISN, ack=kSeq, MSS option. Advertised window is the
	// full inbound capacity (inBuf is empty).
	seg := BuildTCP(ip.Dst, ip.Src, th.DstPort, th.SrcPort, c.oISN, c.kSeq, FlagSYN|FlagACK, c.advWindowLocked(), MSSOption(mssOffer), nil)
	c.synAck = BuildIPv4(ip.Dst, ip.Src, 6, s.nextID(), seg)
	c.synAckAt = time.Now()
	s.enqueue(c.synAck)
	return c
}

// startDial opens the upstream SOCKS5 connection for a new connection.
func (s *Stack) startDial(c *tcpConn) {
	go func() {
		dst := net.JoinHostPort(net.IP(c.flow.dstIP[:]).String(), fmt.Sprintf("%d", c.flow.dstPort))
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		up, err := s.dial(ctx, "tcp", dst)
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			if err == nil {
				up.Close()
			}
			return
		}
		if err != nil {
			c.mu.Unlock()
			s.log.Debug("TUN dial failed, RST", "dst", dst, "err", err)
			s.sendRSTFor(c)
			s.closeConn(c.flow)
			return
		}
		c.upstream = up
		c.mu.Unlock()
		go s.upstreamReader(c)
		go s.upstreamWriter(c)
	}()
}

// upstreamReader copies upstream bytes into the send buffer and flushes.
// sendBuf is bounded by sendBufCap: when it is full the reader blocks on
// sendCond (releasing c.mu while waiting) instead of growing memory, so
// the SSH tunnel's own flow control throttles the remote sender. The
// wait ends when the kernel ACKs buffered data (ackUpstream broadcasts)
// or when the connection closes (closeConn broadcasts), so a blocked
// reader can never deadlock stack shutdown or Close.
func (s *Stack) upstreamReader(c *tcpConn) {
	buf := make([]byte, 16384)
	for {
		n, err := c.upstream.Read(buf)
		if n > 0 {
			pending := buf[:n]
			c.mu.Lock()
			for len(pending) > 0 {
				if c.closed {
					c.mu.Unlock()
					return
				}
				room := sendBufCap - len(c.sendBuf)
				if room <= 0 {
					c.sendCond.Wait()
					continue
				}
				take := len(pending)
				if take > room {
					take = room
				}
				chunk := make([]byte, take)
				copy(chunk, pending[:take])
				c.sendBuf = append(c.sendBuf, chunk...)
				c.lastActivity = time.Now()
				c.flushLocked(s)
				pending = pending[take:]
			}
			c.mu.Unlock()
		}
		if err != nil {
			c.mu.Lock()
			if c.closed {
				c.mu.Unlock()
				return
			}
			c.upstreamDone = true
			c.lastActivity = time.Now()
			c.flushLocked(s) // may send FIN
			shouldClose := c.maybeCloseLocked()
			c.mu.Unlock()
			if shouldClose {
				s.closeConn(c.flow)
			}
			return
		}
	}
}

// upstreamWriter drains kernel payload to the upstream connection.
func (s *Stack) upstreamWriter(c *tcpConn) {
	for {
		select {
		case <-c.done:
			return
		case chunk, ok := <-c.inBuf:
			if !ok {
				// Kernel finished sending: half-close upstream.
				if c.upstream != nil {
					if cw, ok := c.upstream.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					} else {
						c.upstream.Close()
					}
				}
				return
			}
			if _, err := c.upstream.Write(chunk); err != nil {
				s.sendRSTFor(c)
				s.closeConn(c.flow)
				return
			}
		}
	}
}

// handlePacket processes one TCP segment for this connection. Caller holds
// c.mu. Returns true when the connection should be removed.
func (c *tcpConn) handlePacket(s *Stack, ip *IPv4Header, th *TCPHeader, data []byte) bool {
	c.lastActivity = time.Now()
	if th.Flags&FlagRST != 0 {
		return true
	}
	// A SYN for an existing connection (4-tuple reuse) resets it.
	if th.Flags&FlagSYN != 0 && c.state != stateSynRcvd {
		s.enqueue(c.rstPacket(ip, th, data))
		return true
	}
	if th.Flags&FlagSYN != 0 && c.state == stateSynRcvd {
		// Retransmitted SYN: resend SYN-ACK.
		s.enqueue(c.synAck)
		c.synAckAt = time.Now()
		c.synAckCount++
		return false
	}
	// Update the kernel receive window.
	if th.Flags&FlagACK != 0 {
		c.kWindow = th.Window
		c.ackUpstream(th.Ack)
		c.flushLocked(s)
	}
	switch c.state {
	case stateSynRcvd:
		if th.Flags&FlagACK != 0 && th.Ack == c.oUna {
			c.state = stateEstablished
			// Fall through to process any data/FIN in this segment.
			return c.handleData(s, ip, th, data)
		}
		// ACK for something else: ignore (kernel will retransmit).
		return false
	default:
		return c.handleData(s, ip, th, data)
	}
}

// handleData processes payload and FIN for an established (or later)
// connection. Caller holds c.mu.
func (c *tcpConn) handleData(s *Stack, ip *IPv4Header, th *TCPHeader, data []byte) bool {
	// Payload in sequence: buffer it for the upstream writer.
	if len(data) > 0 {
		if th.Seq == c.kSeq {
			select {
			case c.inBuf <- append([]byte(nil), data...):
				c.kSeq += uint32(len(data))
				c.sendAck(s)
			default:
				// Inbound queue full: do not ACK the data; the
				// kernel retransmits. The ACK advertises a zero
				// window (see advWindowLocked), so the kernel
				// zero-window-probes instead of flooding us.
				c.sendAck(s)
				return false
			}
		} else if seqLE(th.Seq+uint32(len(data)), c.kSeq) {
			// Retransmission of already-received data: re-ACK.
			c.sendAck(s)
		}
		// Out-of-order data: drop; the kernel retransmits.
	}
	if th.Flags&FlagFIN != 0 {
		if th.Seq+uint32(len(data)) == c.kSeq {
			c.kSeq++
			c.kernelDone = true
			c.sendAck(s)
			// No more kernel data: close the inbound queue.
			func() {
				defer func() { _ = recover() }()
				close(c.inBuf)
			}()
			switch c.state {
			case stateEstablished:
				c.state = stateCloseWait
			case stateFinWait1:
				// Simultaneous close: if our FIN is acked we are done.
				if c.finAcked {
					return true
				}
				c.state = stateFinWait2
			}
			return c.maybeCloseLocked()
		}
		// FIN with unexpected seq: re-ACK current state.
		c.sendAck(s)
	}
	c.flushLocked(s)
	return c.maybeCloseLocked()
}

// ackUpstream advances the send buffer for ACKed data.
func (c *tcpConn) ackUpstream(ack uint32) {
	if len(c.sendBuf) == 0 && !c.finSent {
		return
	}
	// Data ACK: ack in (oUna, oUna+len(sendBuf)]. The ACK may also cover
	// the FIN sequence number (ack == oUna+len(sendBuf)+1 when finSent):
	// clamp the trimmed length to the buffered data so the data is still
	// trimmed and oUna advances over the data only.
	if seqAfter(ack, c.oUna) {
		end := c.oUna + uint32(len(c.sendBuf))
		if c.finSent {
			end++ // FIN occupies one sequence number
		}
		if seqLE(ack, end) {
			n := int(ack - c.oUna)
			if n > len(c.sendBuf) {
				n = len(c.sendBuf)
			}
			c.sendBuf = append([]byte(nil), c.sendBuf[n:]...)
			c.sent -= n
			if c.sent < 0 {
				c.sent = 0
			}
			c.oUna += uint32(n)
			c.rto = rtoBase
			c.retransCount = 0
			// Buffer space freed: wake a blocked upstreamReader.
			c.sendCond.Broadcast()
		}
	}
	// FIN ACK.
	if c.finSent && !c.finAcked && seqAfter(ack, c.finSeq) {
		c.finAcked = true
		switch c.state {
		case stateFinWait1:
			c.state = stateFinWait2
		case stateLastAck:
			// Caller checks maybeClose.
		}
	}
}

// maybeCloseLocked reports whether the connection is fully done. Caller
// holds c.mu.
func (c *tcpConn) maybeCloseLocked() bool {
	if c.kernelDone && c.finAcked {
		return true
	}
	return false
}

// advWindowLocked returns the receive window to advertise: the remaining
// inbound queue capacity in bytes (one slot holds at most one MSS-sized
// segment from the kernel), capped at 65535. It is 0 when inBuf is full,
// so the kernel stops sending and zero-window-probes instead of having
// its segments dropped while we still advertise a large window. Caller
// holds c.mu.
func (c *tcpConn) advWindowLocked() uint16 {
	avail := (inBufCap - len(c.inBuf)) * mssOffer
	if avail <= 0 {
		return 0
	}
	if avail > advWindow {
		return advWindow
	}
	return uint16(avail)
}

// sendAck sends a bare ACK for the current receive state.
func (c *tcpConn) sendAck(s *Stack) {
	seg := BuildTCP(c.dstIP(), c.srcIP(), c.flow.dstPort, c.flow.srcPort, c.oNext(), c.kSeq, FlagACK, c.advWindowLocked(), nil, nil)
	s.enqueue(BuildIPv4(c.dstIP(), c.srcIP(), 6, s.nextID(), seg))
}

// flushLocked sends as much buffered upstream data as the kernel window
// allows, then sends a pending FIN. Caller holds c.mu.
func (c *tcpConn) flushLocked(s *Stack) {
	if c.state != stateEstablished && c.state != stateFinWait1 && c.state != stateCloseWait {
		return
	}
	for c.sent < len(c.sendBuf) {
		windowAvail := int(c.kWindow) - int(c.oNext()-c.oUna)
		if windowAvail <= 0 {
			return
		}
		chunk := c.sendBuf[c.sent:]
		if len(chunk) > int(c.peerMSS) {
			chunk = chunk[:c.peerMSS]
		}
		if len(chunk) > windowAvail {
			chunk = chunk[:windowAvail]
		}
		seg := BuildTCP(c.dstIP(), c.srcIP(), c.flow.dstPort, c.flow.srcPort, c.oNext(), c.kSeq, FlagACK|FlagPSH, c.advWindowLocked(), nil, chunk)
		s.enqueue(BuildIPv4(c.dstIP(), c.srcIP(), 6, s.nextID(), seg))
		c.sent += len(chunk)
		c.lastSend = time.Now()
	}
	if c.upstreamDone && !c.finSent && c.sent == len(c.sendBuf) {
		c.finSeq = c.oNext()
		seg := BuildTCP(c.dstIP(), c.srcIP(), c.flow.dstPort, c.flow.srcPort, c.finSeq, c.kSeq, FlagACK|FlagFIN, c.advWindowLocked(), nil, nil)
		s.enqueue(BuildIPv4(c.dstIP(), c.srcIP(), 6, s.nextID(), seg))
		c.finSent = true
		switch c.state {
		case stateEstablished:
			c.state = stateFinWait1
		case stateCloseWait:
			c.state = stateLastAck
		}
	}
}

// oNext is the next sequence number we will transmit.
func (c *tcpConn) oNext() uint32 {
	n := c.oUna + uint32(c.sent)
	if c.finSent {
		n++
	}
	return n
}

// srcIP/dstIP render the flow addresses from the kernel perspective:
// our replies come from the destination and go to the source.
func (c *tcpConn) srcIP() net.IP { return net.IP(c.flow.srcIP[:]) }
func (c *tcpConn) dstIP() net.IP { return net.IP(c.flow.dstIP[:]) }

// rstPacket builds a RST for a packet addressed to this connection.
func (c *tcpConn) rstPacket(ip *IPv4Header, th *TCPHeader, data []byte) []byte {
	seq := th.Ack
	if th.Flags&FlagACK == 0 {
		seq = 0
	}
	ack := th.Seq + uint32(len(data))
	if th.Flags&FlagSYN != 0 {
		ack++
	}
	if th.Flags&FlagFIN != 0 {
		ack++
	}
	seg := BuildTCP(ip.Dst, ip.Src, th.DstPort, th.SrcPort, seq, ack, FlagRST, 0, nil, nil)
	return BuildIPv4(ip.Dst, ip.Src, 6, 0, seg)
}

// sendRST sends a RST for a packet with no matching connection.
func (s *Stack) sendRST(ip *IPv4Header, th *TCPHeader, data []byte) {
	if th.Flags&FlagRST != 0 {
		return
	}
	seq := th.Ack
	if th.Flags&FlagACK == 0 {
		seq = 0
	}
	ack := th.Seq + uint32(len(data))
	if th.Flags&FlagSYN != 0 {
		ack++
	}
	if th.Flags&FlagFIN != 0 {
		ack++
	}
	seg := BuildTCP(ip.Dst, ip.Src, th.DstPort, th.SrcPort, seq, ack, FlagRST, 0, nil, nil)
	s.enqueue(BuildIPv4(ip.Dst, ip.Src, 6, s.nextID(), seg))
}

// sendRSTFor sends a RST for an existing connection (upstream failure).
func (s *Stack) sendRSTFor(c *tcpConn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	seg := BuildTCP(c.dstIP(), c.srcIP(), c.flow.dstPort, c.flow.srcPort, c.oNext(), c.kSeq, FlagRST, 0, nil, nil)
	s.enqueue(BuildIPv4(c.dstIP(), c.srcIP(), 6, s.nextID(), seg))
}

// enqueue sends a packet to the outbound channel without blocking.
func (s *Stack) enqueue(pkt []byte) {
	select {
	case s.out <- pkt:
	default:
		s.log.Debug("TUN outbound queue full, dropping packet")
	}
}

// Tick performs periodic maintenance: retransmissions and idle cleanup.
// Call it every ~200ms from the packet loop.
func (s *Stack) Tick() {
	now := time.Now()
	s.mu.Lock()
	flows := make([]flow, 0, len(s.conns))
	for f := range s.conns {
		flows = append(flows, f)
	}
	s.mu.Unlock()
	for _, f := range flows {
		s.mu.Lock()
		c, ok := s.conns[f]
		s.mu.Unlock()
		if !ok {
			continue
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			continue
		}
		shouldClose := false
		switch {
		case now.Sub(c.lastActivity) > idleTimeout:
			s.log.Debug("TUN connection idle timeout", "dst", net.IP(c.flow.dstIP[:]).String())
			shouldClose = true
		case c.state == stateSynRcvd:
			if now.Sub(c.synAckAt) > time.Second {
				if c.synAckCount >= maxSynRetrans {
					shouldClose = true
				} else {
					s.enqueue(c.synAck)
					c.synAckAt = now
					c.synAckCount++
				}
			}
		case (c.sent > 0 || (c.finSent && !c.finAcked)) && now.Sub(c.lastSend) > c.rto:
			if c.retransCount >= maxRetrans {
				shouldClose = true
			} else if c.sent > 0 {
				// Retransmit the oldest unacked segment.
				n := c.sent
				if n > int(c.peerMSS) {
					n = int(c.peerMSS)
				}
				seg := BuildTCP(c.dstIP(), c.srcIP(), c.flow.dstPort, c.flow.srcPort, c.oUna, c.kSeq, FlagACK|FlagPSH, c.advWindowLocked(), nil, c.sendBuf[:n])
				s.enqueue(BuildIPv4(c.dstIP(), c.srcIP(), 6, s.nextID(), seg))
				c.lastSend = now
				c.retransCount++
				if c.rto < rtoMax {
					c.rto *= 2
				}
			} else {
				// All data is ACKed but the FIN was lost: retransmit
				// the FIN alone. (Without this branch a lost FIN
				// with an empty sendBuf was never retransmitted,
				// because c.sent == 0.)
				seg := BuildTCP(c.dstIP(), c.srcIP(), c.flow.dstPort, c.flow.srcPort, c.finSeq, c.kSeq, FlagACK|FlagFIN, c.advWindowLocked(), nil, nil)
				s.enqueue(BuildIPv4(c.dstIP(), c.srcIP(), 6, s.nextID(), seg))
				c.lastSend = now
				c.retransCount++
				if c.rto < rtoMax {
					c.rto *= 2
				}
			}
		}
		c.mu.Unlock()
		if shouldClose {
			s.closeConn(f)
		}
	}
}

// closeConn removes a connection and tears down its upstream.
func (s *Stack) closeConn(f flow) {
	s.mu.Lock()
	c, ok := s.conns[f]
	if ok {
		delete(s.conns, f)
	}
	s.mu.Unlock()
	if !ok {
		return
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	close(c.done)
	// Wake an upstreamReader blocked in sendCond.Wait: it re-checks
	// c.closed and returns instead of waiting for buffer space forever.
	c.sendCond.Broadcast()
	up := c.upstream
	c.mu.Unlock()
	if up != nil {
		up.Close()
	}
}

// Close terminates every connection.
func (s *Stack) Close() {
	atomic.StoreInt32(&s.stop, 1)
	s.mu.Lock()
	flows := make([]flow, 0, len(s.conns))
	for f := range s.conns {
		flows = append(flows, f)
	}
	s.mu.Unlock()
	for _, f := range flows {
		s.closeConn(f)
	}
}

// discard satisfies the io import for future use.
var _ = io.Discard
