package tcpip

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sshvpn/internal/log"
)

// Tests for the userspace TCP stack (Item 5). These are white-box tests:
// they drive the stack with synthetic kernel packets and inspect the
// outbound packets and per-connection state directly. The upstream side
// of each connection is a net.Pipe, so no real network is involved.

var (
	testClientIP   = net.IPv4(10, 0, 0, 2)
	testServerIP   = net.IPv4(93, 184, 216, 34)
	testClientPort = uint16(12345)
	testServerPort = uint16(80)
	testFlow       = flow{
		srcIP:   [4]byte{10, 0, 0, 2},
		srcPort: testClientPort,
		dstIP:   [4]byte{93, 184, 216, 34},
		dstPort: testServerPort,
	}
)

// newTestStack returns a Stack whose dial function hands out one end of a
// net.Pipe; the test keeps the other end as the fake upstream server.
// The first dial returns the pre-created pipe (whose server end is
// returned here); each later dial gets a fresh pipe. Sharing one pipe
// across redials is invalid: closeConn closes the upstream, so a second
// connection dialling the same closed pipe would see an immediate
// upstream EOF and emit a spurious FIN. That used to be masked by
// timing (the SYN-ACK went out synchronously, before the dial goroutine
// started the reader); with the SYN-ACK hold the dial goroutine — and
// its reader — always run before the handshake completes, so the
// spurious FIN became deterministic.
func newTestStack(t *testing.T) (*Stack, net.Conn) {
	t.Helper()
	server, client := net.Pipe()
	var mu sync.Mutex
	var calls int
	var extra []net.Conn // ends of later pipes, closed on cleanup
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls == 1 {
			return client, nil
		}
		srv, cli := net.Pipe()
		extra = append(extra, srv, cli)
		return cli, nil
	}
	s := NewStack(dial, log.New(log.ErrorLevel))
	t.Cleanup(func() {
		s.Close()
		server.Close()
		client.Close()
		for _, c := range extra {
			c.Close()
		}
	})
	return s, server
}

// kernelPacket builds an IPv4/TCP packet as the local kernel would send
// it (client -> server).
func kernelPacket(seq, ack uint32, flags uint8, window uint16, payload, opts []byte) []byte {
	seg := BuildTCP(testClientIP, testServerIP, testClientPort, testServerPort, seq, ack, flags, window, opts, payload)
	return BuildIPv4(testClientIP, testServerIP, 6, 1, seg)
}

// recvSegment reads one outbound segment from the stack, failing the test
// on timeout or parse error.
func recvSegment(t *testing.T, s *Stack, timeout time.Duration) (*TCPHeader, []byte) {
	t.Helper()
	th, data, ok := tryRecvSegment(s, timeout)
	if !ok {
		t.Fatalf("timed out waiting for an outbound segment")
	}
	return th, data
}

// tryRecvSegment reads one outbound segment, reporting false on timeout.
func tryRecvSegment(s *Stack, timeout time.Duration) (*TCPHeader, []byte, bool) {
	select {
	case pkt := <-s.Outbound():
		_, payload, err := ParseIPv4(pkt)
		if err != nil {
			return nil, nil, false
		}
		th, data, err := ParseTCP(payload)
		if err != nil {
			return nil, nil, false
		}
		return th, data, true
	case <-time.After(timeout):
		return nil, nil, false
	}
}

// waitFor polls cond until it is true or the timeout expires.
func waitFor(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// getConn returns the test connection, failing the test if it is gone.
func getConn(t *testing.T, s *Stack) *tcpConn {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.conns[testFlow]
	if !ok {
		t.Fatal("connection not found in stack")
	}
	return c
}

// connGone reports whether the test connection has been removed.
func connGone(s *Stack) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.conns[testFlow]
	return !ok
}

// establish completes a handshake and returns the stack's ISN (oISN) and
// the kernel's ISN (kISN).
func establish(t *testing.T, s *Stack) (oISN, kISN uint32) {
	t.Helper()
	kISN = 1000
	s.HandlePacket(kernelPacket(kISN, 0, FlagSYN, 65535, nil, MSSOption(1460)))
	th, _ := recvSegment(t, s, 5*time.Second)
	if th.Flags&(FlagSYN|FlagACK) != FlagSYN|FlagACK {
		t.Fatalf("SYN-ACK flags = %#x, want SYN|ACK", th.Flags)
	}
	if th.Ack != kISN+1 {
		t.Fatalf("SYN-ACK ack = %d, want %d", th.Ack, kISN+1)
	}
	if th.Window != 65535 {
		t.Fatalf("SYN-ACK window = %d, want 65535 (empty inbound queue)", th.Window)
	}
	oISN = th.Seq
	s.HandlePacket(kernelPacket(kISN+1, oISN+1, FlagACK, 65535, nil, nil))
	waitFor(t, "ESTABLISHED state", 5*time.Second, func() bool {
		c := getConn(t, s)
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.state == stateEstablished
	})
	return oISN, kISN
}

func TestHandshakeAndRelay(t *testing.T) {
	s, server := newTestStack(t)
	oISN, kISN := establish(t, s)

	// Kernel -> upstream: send "hello", expect an ACK and delivery.
	s.HandlePacket(kernelPacket(kISN+1, oISN+1, FlagACK|FlagPSH, 65535, []byte("hello"), nil))
	th, _ := recvSegment(t, s, 5*time.Second)
	if th.Flags&FlagACK == 0 || th.Ack != kISN+6 {
		t.Fatalf("ACK after data: flags=%#x ack=%d, want ACK ack=%d", th.Flags, th.Ack, kISN+6)
	}
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	n, err := server.Read(buf)
	if err != nil {
		t.Fatalf("upstream read: %v", err)
	}
	if string(buf[:n]) != "hello" {
		t.Fatalf("upstream got %q, want %q", buf[:n], "hello")
	}

	// Upstream -> kernel: write "world", expect a data segment.
	go func() { _, _ = server.Write([]byte("world")) }()
	th, data := recvSegment(t, s, 5*time.Second)
	if string(data) != "world" {
		t.Fatalf("outbound payload = %q, want %q", data, "world")
	}
	if th.Seq != oISN+1 || th.Ack != kISN+6 {
		t.Fatalf("data segment seq=%d ack=%d, want seq=%d ack=%d", th.Seq, th.Ack, oISN+1, kISN+6)
	}

	// Upstream closes: expect a FIN, then a clean two-way close.
	server.Close()
	th, _ = recvSegment(t, s, 5*time.Second)
	if th.Flags&(FlagACK|FlagFIN) != FlagACK|FlagFIN {
		t.Fatalf("FIN segment flags = %#x, want ACK|FIN", th.Flags)
	}
	if th.Seq != oISN+6 {
		t.Fatalf("FIN seq = %d, want %d", th.Seq, oISN+6)
	}
	s.HandlePacket(kernelPacket(kISN+6, oISN+7, FlagACK, 65535, nil, nil))
	s.HandlePacket(kernelPacket(kISN+6, oISN+7, FlagACK|FlagFIN, 65535, nil, nil))
	th, _ = recvSegment(t, s, 5*time.Second)
	if th.Flags&FlagACK == 0 || th.Ack != kISN+7 {
		t.Fatalf("final ACK flags=%#x ack=%d, want ACK ack=%d", th.Flags, th.Ack, kISN+7)
	}
	waitFor(t, "connection removal after close", 5*time.Second, func() bool {
		return connGone(s)
	})
}

// TestSynAckGraceFastRefused checks the fast-failure case (a): when the
// upstream dial fails inside the grace, the client receives a RST and NO
// SYN-ACK was ever sent, so connect() fails cleanly with ECONNREFUSED
// instead of succeeding and failing later with ECONNRESET.
func TestSynAckGraceFastRefused(t *testing.T) {
	setShortGrace(t)
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}
	s := NewStack(dial, log.New(log.ErrorLevel))
	t.Cleanup(func() { s.Close() })

	s.HandlePacket(kernelPacket(1000, 0, FlagSYN, 65535, nil, MSSOption(1460)))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		th, _, ok := tryRecvSegment(s, 200*time.Millisecond)
		if !ok {
			continue
		}
		if th.Flags&(FlagSYN|FlagACK) == FlagSYN|FlagACK {
			t.Fatalf("SYN-ACK was sent before the RST for a fast-refused dial")
		}
		if th.Flags&FlagRST == 0 {
			t.Fatalf("unexpected outbound segment flags=%#x, want RST", th.Flags)
		}
		// The refusal RST must be the form a SYN-SENT peer accepts:
		// RST|ACK, seq=0, ack=SYN seq+1. The established-connection
		// form (seq=oNext(), RST only) is out of window before any
		// SYN-ACK went out — a real kernel ignores it and the
		// application times out instead of failing fast (verified
		// live on tokyo-dev: curl exit 28, kernel kept
		// retransmitting the SYN). Assert the wire form here, not
		// just the presence of a RST.
		if th.Flags&(FlagRST|FlagACK) != FlagRST|FlagACK {
			t.Fatalf("refusal RST flags = %#x, want RST|ACK (%#x)", th.Flags, FlagRST|FlagACK)
		}
		if th.Seq != 0 {
			t.Fatalf("refusal RST seq = %d, want 0", th.Seq)
		}
		if th.Ack != 1001 {
			t.Fatalf("refusal RST ack = %d, want 1001 (SYN seq + 1)", th.Ack)
		}
		waitFor(t, "connection removal after refused dial", 5*time.Second, func() bool {
			return connGone(s)
		})
		return
	}
	t.Fatalf("no RST received for a fast-refused dial")
}

// TestSynAckGraceFastSuccess checks the fast-success case (b): when the
// dial succeeds inside the grace, the SYN-ACK is sent and the handshake
// completes normally.
func TestSynAckGraceFastSuccess(t *testing.T) {
	setShortGrace(t)
	s, _ := newTestStack(t)
	establish(t, s)
}

// TestSynAckGraceSlowDial checks the slow-dial case (c): when the dial
// hangs past the grace, the SYN-ACK still goes out at ~grace, and the
// connection can then complete once the dial succeeds. Timing margins
// are deliberately generous (half the grace as the lower bound, 5 s as
// the upper bound) so the test holds on slow boxes: the timer cannot
// fire early, and only scheduling delay can push it late.
func TestSynAckGraceSlowDial(t *testing.T) {
	setShortGrace(t)
	server, client := net.Pipe()
	t.Cleanup(func() { server.Close(); client.Close() })
	release := make(chan struct{})
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		select {
		case <-release:
			return client, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	s := NewStack(dial, log.New(log.ErrorLevel))
	t.Cleanup(func() { s.Close() })

	start := time.Now()
	s.HandlePacket(kernelPacket(1000, 0, FlagSYN, 65535, nil, MSSOption(1460)))
	th, _ := recvSegment(t, s, 5*time.Second)
	if th.Flags&(FlagSYN|FlagACK) != FlagSYN|FlagACK {
		t.Fatalf("first segment flags = %#x, want SYN|ACK", th.Flags)
	}
	elapsed := time.Since(start)
	if elapsed < synAckGrace/2 {
		t.Fatalf("SYN-ACK arrived after %v, want at least ~grace/2 (%v): the hold did not apply", elapsed, synAckGrace/2)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("SYN-ACK arrived after %v, want well before the dial timeout", elapsed)
	}

	// The dial now succeeds and the handshake completes.
	close(release)
	oISN := th.Seq
	s.HandlePacket(kernelPacket(1001, oISN+1, FlagACK, 65535, nil, nil))
	waitFor(t, "ESTABLISHED state after slow dial", 5*time.Second, func() bool {
		c := getConn(t, s)
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.state == stateEstablished
	})
}

// TestSynAckGraceFailAfterGrace checks case (d): when the dial fails
// after the grace has expired, the client has already seen the SYN-ACK
// and the failure RSTs the connection (previous behaviour preserved).
func TestSynAckGraceFailAfterGrace(t *testing.T) {
	setShortGrace(t)
	release := make(chan struct{})
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		select {
		case <-release:
			return nil, errors.New("connection refused")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	s := NewStack(dial, log.New(log.ErrorLevel))
	t.Cleanup(func() { s.Close() })

	s.HandlePacket(kernelPacket(1000, 0, FlagSYN, 65535, nil, MSSOption(1460)))
	th, _ := recvSegment(t, s, 5*time.Second)
	if th.Flags&(FlagSYN|FlagACK) != FlagSYN|FlagACK {
		t.Fatalf("first segment flags = %#x, want SYN|ACK", th.Flags)
	}
	// Fail the dial now that the SYN-ACK is out.
	close(release)
	th, _ = recvSegment(t, s, 5*time.Second)
	if th.Flags&FlagRST == 0 {
		t.Fatalf("segment after late dial failure flags = %#x, want RST", th.Flags)
	}
	waitFor(t, "connection removal after late dial failure", 5*time.Second, func() bool {
		return connGone(s)
	})
}

// TestSynAckGraceRetransmittedSynIgnored checks that a SYN retransmitted
// while the dial is still inside the grace does NOT trigger a premature
// SYN-ACK: nothing goes out until the grace timer fires.
func TestSynAckGraceRetransmittedSynIgnored(t *testing.T) {
	setShortGrace(t)
	server, client := net.Pipe()
	t.Cleanup(func() { server.Close(); client.Close() })
	release := make(chan struct{})
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		select {
		case <-release:
			return client, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	s := NewStack(dial, log.New(log.ErrorLevel))
	t.Cleanup(func() { s.Close() })

	s.HandlePacket(kernelPacket(1000, 0, FlagSYN, 65535, nil, MSSOption(1460)))
	// Retransmitted SYN well inside the grace.
	s.HandlePacket(kernelPacket(1000, 0, FlagSYN, 65535, nil, MSSOption(1460)))
	// Nothing may go out before the grace expires. The probe window
	// (40 ms) is well under the 100 ms test grace, so a premature
	// SYN-ACK would be caught; the timer cannot fire early.
	if _, _, ok := tryRecvSegment(s, 40*time.Millisecond); ok {
		t.Fatalf("a segment was sent in response to a retransmitted SYN inside the grace")
	}
	// The grace timer still sends the SYN-ACK on schedule.
	th, _ := recvSegment(t, s, 5*time.Second)
	if th.Flags&(FlagSYN|FlagACK) != FlagSYN|FlagACK {
		t.Fatalf("segment after grace flags = %#x, want SYN|ACK", th.Flags)
	}
	close(release)
	oISN := th.Seq
	s.HandlePacket(kernelPacket(1001, oISN+1, FlagACK, 65535, nil, nil))
	waitFor(t, "ESTABLISHED state", 5*time.Second, func() bool {
		c := getConn(t, s)
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.state == stateEstablished
	})
}

// TestSynAckGracePendingReaped checks the no-leak case: a connection
// whose dial never completes and whose client goes away is reaped by
// Tick once the SYN-ACK retransmit budget is exhausted, even though no
// further packets arrive.
func TestSynAckGracePendingReaped(t *testing.T) {
	setShortGrace(t)
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		// Hang until the dial context expires (20 s); the test never
		// waits that long.
		<-ctx.Done()
		return nil, ctx.Err()
	}
	s := NewStack(dial, log.New(log.ErrorLevel))
	t.Cleanup(func() { s.Close() })

	s.HandlePacket(kernelPacket(1000, 0, FlagSYN, 65535, nil, MSSOption(1460)))
	th, _ := recvSegment(t, s, 5*time.Second)
	if th.Flags&(FlagSYN|FlagACK) != FlagSYN|FlagACK {
		t.Fatalf("first segment flags = %#x, want SYN|ACK", th.Flags)
	}
	// Drive the retransmit budget to exhaustion as Tick would over
	// ~6 s of silence, then one Tick must reap the connection.
	c := getConn(t, s)
	c.mu.Lock()
	c.synAckCount = maxSynRetrans
	c.synAckAt = time.Now().Add(-2 * time.Second)
	c.mu.Unlock()
	s.Tick()
	waitFor(t, "reaping of pending SYN after retransmit budget", 5*time.Second, func() bool {
		return connGone(s)
	})
}

// setShortGrace shortens the SYN-ACK hold for a test (production grace
// is 500 ms) and restores it afterwards, so grace tests run in ~100 ms
// instead of ~500 ms per case.
func setShortGrace(t *testing.T) {
	t.Helper()
	old := synAckGrace
	synAckGrace = 100 * time.Millisecond
	t.Cleanup(func() { synAckGrace = old })
}

// the kernel receive window stalls, and that upstreamReader blocks
// instead of growing memory.
func TestBackpressure(t *testing.T) {
	s, server := newTestStack(t)
	oISN, kISN := establish(t, s)

	// Stall the kernel receive window: the stack may not send anything.
	s.HandlePacket(kernelPacket(kISN+1, oISN+1, FlagACK, 0, nil, nil))

	// Upstream tries to push 512 KiB (2x the cap) in 16 KiB writes.
	const total = 512 * 1024
	const chunk = 16 * 1024
	var written atomic.Int64
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		payload := make([]byte, chunk)
		for i := range payload {
			payload[i] = 'x'
		}
		for written.Load() < total {
			n, err := server.Write(payload)
			written.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()

	// The send buffer must fill to the cap and never exceed it.
	c := getConn(t, s)
	maxSeen := 0
	waitFor(t, "sendBuf to reach its cap", 10*time.Second, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		if len(c.sendBuf) > maxSeen {
			maxSeen = len(c.sendBuf)
		}
		if len(c.sendBuf) > sendBufCap {
			t.Errorf("sendBuf grew to %d, over cap %d", len(c.sendBuf), sendBufCap)
		}
		return len(c.sendBuf) == sendBufCap
	})
	if maxSeen != sendBufCap {
		t.Fatalf("sendBuf max = %d, want exactly the cap %d", maxSeen, sendBufCap)
	}

	// While the buffer is full the writer must be stalled, not growing
	// memory: after 300 ms it is still blocked part-way.
	time.Sleep(300 * time.Millisecond)
	select {
	case <-writeDone:
		t.Fatalf("upstream writer finished %d bytes while the kernel window was stalled; backpressure did not block it", written.Load())
	default:
	}
	if written.Load() >= total {
		t.Fatalf("upstream wrote all %d bytes with a stalled window", total)
	}

	// Open the window and ACK every data segment until all 512 KiB has
	// been delivered to the kernel.
	delivered := make(chan int, 1)
	go func() {
		n := 0
		for n < total {
			th, data, ok := tryRecvSegment(s, 10*time.Second)
			if !ok {
				t.Errorf("timed out draining outbound data at %d/%d bytes", n, total)
				delivered <- n
				return
			}
			if len(data) == 0 {
				continue
			}
			n += len(data)
			s.HandlePacket(kernelPacket(kISN+1, th.Seq+uint32(len(data)), FlagACK, 65535, nil, nil))
		}
		delivered <- n
	}()
	// The first ACK above opens the window (it is sent by the drain
	// loop's first iteration only after a segment arrives, so open the
	// window up front too).
	s.HandlePacket(kernelPacket(kISN+1, oISN+1, FlagACK, 65535, nil, nil))

	select {
	case n := <-delivered:
		if n != total {
			t.Fatalf("delivered %d bytes, want %d", n, total)
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("timed out waiting for %d bytes to drain", total)
	}
	select {
	case <-writeDone:
	case <-time.After(10 * time.Second):
		t.Fatalf("upstream writer did not finish after the window opened")
	}
	c.mu.Lock()
	if len(c.sendBuf) != 0 {
		t.Errorf("sendBuf = %d bytes after full drain, want 0", len(c.sendBuf))
	}
	c.mu.Unlock()
}

// TestZeroWindow checks that the advertised window drops to 0 when inBuf
// is full, that segments are then dropped (not ACKed), and that the
// window recovers once the queue drains.
func TestZeroWindow(t *testing.T) {
	s, server := newTestStack(t)
	oISN, kISN := establish(t, s)

	// Do not read from the server end: upstreamWriter blocks on its
	// first write, so inBuf fills up as the kernel sends.
	seq := kISN + 1
	payload := make([]byte, 100)
	for i := range payload {
		payload[i] = 'y'
	}
	var lastWindow uint16
	// Send segments until an ACK advertises a zero window.
	for i := 0; i < 70; i++ {
		s.HandlePacket(kernelPacket(seq, oISN+1, FlagACK|FlagPSH, 65535, payload, nil))
		th, _ := recvSegment(t, s, 5*time.Second)
		lastWindow = th.Window
		if th.Ack != seq+uint32(len(payload)) {
			t.Fatalf("segment %d: ACK ack=%d, want %d", i, th.Ack, seq+uint32(len(payload)))
		}
		seq += uint32(len(payload))
		if lastWindow == 0 {
			break
		}
	}
	if lastWindow != 0 {
		t.Fatalf("advertised window never reached 0 after 70 segments (last %d)", lastWindow)
	}
	accepted := seq - (kISN + 1)

	// One more segment while the queue is full: it must be dropped — the
	// ACK does not advance past the accepted data — and still advertises
	// a zero window.
	s.HandlePacket(kernelPacket(seq, oISN+1, FlagACK|FlagPSH, 65535, payload, nil))
	th, _ := recvSegment(t, s, 5*time.Second)
	if th.Window != 0 {
		t.Fatalf("ACK while full advertises window %d, want 0", th.Window)
	}
	if th.Ack != seq {
		t.Fatalf("ACK while full ack=%d, want %d (dropped segment not ACKed)", th.Ack, seq)
	}

	// Drain the queue by reading everything accepted so far.
	server.SetReadDeadline(time.Now().Add(10 * time.Second))
	got := 0
	buf := make([]byte, 4096)
	for got < int(accepted) {
		n, err := server.Read(buf)
		if err != nil {
			t.Fatalf("upstream read during drain: %v", err)
		}
		got += n
	}
	if got != int(accepted) {
		t.Fatalf("drained %d bytes, want %d", got, accepted)
	}

	// Retransmit the dropped segment: it is accepted now, and the ACK
	// advertises a non-zero window again.
	s.HandlePacket(kernelPacket(seq, oISN+1, FlagACK|FlagPSH, 65535, payload, nil))
	th, _ = recvSegment(t, s, 5*time.Second)
	if th.Ack != seq+uint32(len(payload)) {
		t.Fatalf("retransmitted segment ACK ack=%d, want %d", th.Ack, seq+uint32(len(payload)))
	}
	if th.Window == 0 {
		t.Fatalf("window still 0 after the queue drained")
	}
	// The retransmitted bytes arrive upstream.
	n, err := server.Read(buf)
	if err != nil {
		t.Fatalf("upstream read of retransmitted segment: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("retransmitted read = %d bytes, want %d", n, len(payload))
	}
}

// TestFINRetransmission checks that a FIN lost with an empty sendBuf is
// retransmitted by Tick, and that the connection is closed after
// maxRetrans unanswered retransmissions.
func TestFINRetransmission(t *testing.T) {
	s, server := newTestStack(t)
	oISN, kISN := establish(t, s)

	go func() {
		_, _ = server.Write([]byte("hi"))
		server.Close()
	}()
	th, data := recvSegment(t, s, 5*time.Second)
	if string(data) != "hi" {
		t.Fatalf("outbound payload = %q, want %q", data, "hi")
	}
	th, _ = recvSegment(t, s, 5*time.Second)
	if th.Flags&(FlagACK|FlagFIN) != FlagACK|FlagFIN {
		t.Fatalf("FIN segment flags = %#x, want ACK|FIN", th.Flags)
	}
	finSeq := th.Seq

	// ACK the data only: the FIN is (pretend-)lost, sendBuf is empty.
	s.HandlePacket(kernelPacket(kISN+1, oISN+3, FlagACK, 65535, nil, nil))
	c := getConn(t, s)
	c.mu.Lock()
	if len(c.sendBuf) != 0 || c.sent != 0 || !c.finSent || c.finAcked {
		c.mu.Unlock()
		t.Fatalf("unexpected state after data-only ACK: sendBuf=%d sent=%d finSent=%v finAcked=%v",
			len(c.sendBuf), c.sent, c.finSent, c.finAcked)
	}
	c.lastSend = time.Now().Add(-2 * time.Second)
	c.mu.Unlock()

	s.Tick()
	th, _ = recvSegment(t, s, 5*time.Second)
	if th.Flags&(FlagACK|FlagFIN) != FlagACK|FlagFIN || th.Seq != finSeq {
		t.Fatalf("retransmitted segment flags=%#x seq=%d, want ACK|FIN seq=%d", th.Flags, th.Seq, finSeq)
	}

	// After maxRetrans unanswered retransmissions the connection closes.
	c.mu.Lock()
	c.retransCount = maxRetrans
	c.lastSend = time.Now().Add(-3 * time.Second)
	c.mu.Unlock()
	s.Tick()
	waitFor(t, "connection removal after max FIN retransmissions", 5*time.Second, func() bool {
		return connGone(s)
	})
}

// TestCumulativeFINACK checks that one ACK covering both data and the FIN
// trims sendBuf and marks the FIN ACKed (the pre-fix code skipped the
// trim entirely and later retransmitted already-ACKed data).
func TestCumulativeFINACK(t *testing.T) {
	s, server := newTestStack(t)
	_, kISN := establish(t, s)

	go func() {
		_, _ = server.Write([]byte("hello"))
		server.Close()
	}()
	th, data := recvSegment(t, s, 5*time.Second)
	if string(data) != "hello" {
		t.Fatalf("outbound payload = %q, want %q", data, "hello")
	}
	th, _ = recvSegment(t, s, 5*time.Second)
	if th.Flags&(FlagACK|FlagFIN) != FlagACK|FlagFIN {
		t.Fatalf("FIN segment flags = %#x, want ACK|FIN", th.Flags)
	}
	finSeq := th.Seq

	// One cumulative ACK for data + FIN.
	s.HandlePacket(kernelPacket(kISN+1, finSeq+1, FlagACK, 65535, nil, nil))
	c := getConn(t, s)
	c.mu.Lock()
	sendBufLen, oUna, sent, finAcked, next := len(c.sendBuf), c.oUna, c.sent, c.finAcked, c.oNext()
	c.mu.Unlock()
	if sendBufLen != 0 {
		t.Errorf("sendBuf = %d bytes after cumulative data+FIN ACK, want 0", sendBufLen)
	}
	if oUna != finSeq {
		t.Errorf("oUna = %d, want finSeq %d", oUna, finSeq)
	}
	if sent != 0 {
		t.Errorf("sent = %d, want 0", sent)
	}
	if !finAcked {
		t.Errorf("finAcked = false, want true")
	}
	if next != finSeq+1 {
		t.Errorf("oNext() = %d, want %d", next, finSeq+1)
	}

	// No stale retransmission may follow: Tick must emit nothing.
	c.mu.Lock()
	c.lastSend = time.Now().Add(-3 * time.Second)
	c.mu.Unlock()
	s.Tick()
	if _, _, ok := tryRecvSegment(s, 300*time.Millisecond); ok {
		t.Errorf("Tick retransmitted after a cumulative data+FIN ACK")
	}
}

// TestRSTHandling checks RSTs in both directions: a kernel RST removes
// the connection, a packet for an unknown flow gets a RST, and a SYN for
// an existing connection resets it.
func TestRSTHandling(t *testing.T) {
	s, _ := newTestStack(t)
	oISN, kISN := establish(t, s)

	// Kernel RST removes the connection.
	s.HandlePacket(kernelPacket(kISN+1, oISN+1, FlagRST, 0, nil, nil))
	waitFor(t, "connection removal after RST", 5*time.Second, func() bool {
		return connGone(s)
	})

	// A non-SYN packet for an unknown flow gets a RST.
	s.HandlePacket(kernelPacket(kISN+1, oISN+1, FlagACK, 65535, []byte("x"), nil))
	th, _ := recvSegment(t, s, 5*time.Second)
	if th.Flags&FlagRST == 0 {
		t.Fatalf("response to unknown-flow packet flags = %#x, want RST", th.Flags)
	}

	// Re-establish, then a duplicate SYN for the live connection resets it.
	_, kISN = establish(t, s)
	s.HandlePacket(kernelPacket(kISN, 0, FlagSYN, 65535, nil, MSSOption(1460)))
	th, _ = recvSegment(t, s, 5*time.Second)
	if th.Flags&FlagRST == 0 {
		t.Fatalf("response to duplicate SYN flags = %#x, want RST", th.Flags)
	}
	waitFor(t, "connection removal after duplicate SYN", 5*time.Second, func() bool {
		return connGone(s)
	})
}
