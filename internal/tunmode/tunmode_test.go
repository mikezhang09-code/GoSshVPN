// Tests for the async TUN dispatch (Gemini plan Item 1): a stalled DNS
// upstream must not stall TCP packet dispatch, and the async DNS pool
// must stay bounded. The DNS upstream is a fake in-process server over
// net.Pipe with a controllable delay; nothing here touches the live
// network or a real TUN device (Mode.writeFn captures TUN writes).
package tunmode

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"sshvpn/internal/dns"
	"sshvpn/internal/log"
	"sshvpn/internal/tcpip"
)

func testLogger() *log.Logger { return log.New(log.ParseLevel("error")) }

// stubUpstream is a DNS-over-TCP server over net.Pipe. It answers every
// query after delay with a minimal A answer.
type stubUpstream struct {
	delay   time.Duration
	queries atomic.Int32
}

func (s *stubUpstream) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	client, server := net.Pipe()
	go s.serve(server)
	return client, nil
}

func (s *stubUpstream) serve(c net.Conn) {
	defer c.Close()
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n <= 0 || n > 65535 {
			return
		}
		q := make([]byte, n)
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		s.queries.Add(1)
		time.Sleep(s.delay)
		resp := buildResponse(q)
		binary.BigEndian.PutUint16(hdr[:], uint16(len(resp)))
		if _, err := c.Write(hdr[:]); err != nil {
			return
		}
		if _, err := c.Write(resp); err != nil {
			return
		}
	}
}

// buildQuery builds a minimal DNS query for <name> A with the given ID.
func buildQuery(id uint16, name string) []byte {
	var pkt []byte
	pkt = append(pkt, byte(id>>8), byte(id))
	pkt = append(pkt, 0x01, 0x00) // RD
	pkt = append(pkt, 0x00, 0x01) // QDCOUNT=1
	pkt = append(pkt, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range splitLabels(name) {
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0x00)
	pkt = append(pkt, 0x00, 0x01, 0x00, 0x01) // A IN
	return pkt
}

func splitLabels(name string) []string {
	var out []string
	start := 0
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			out = append(out, name[start:i])
			start = i + 1
		}
	}
	return append(out, name[start:])
}

// buildResponse builds a minimal A answer (93.184.216.34, TTL 60) for q.
func buildResponse(q []byte) []byte {
	resp := make([]byte, len(q))
	copy(resp, q)
	resp[2] = 0x81
	resp[3] = 0x80
	resp[6], resp[7] = 0x00, 0x01               // ANCOUNT=1
	resp = append(resp, 0xc0, 0x0c)             // pointer to QNAME
	resp = append(resp, 0x00, 0x01)             // A
	resp = append(resp, 0x00, 0x01)             // IN
	resp = append(resp, 0x00, 0x00, 0x00, 0x3c) // TTL 60
	resp = append(resp, 0x00, 0x04)             // RDLEN 4
	resp = append(resp, 93, 184, 216, 34)
	return resp
}

// failDial is the TCP stack dial function for tests: no upstream exists,
// so every dial fails at once. Since the SYN-ACK hold (D4-2), the stack
// answers such a SYN with a RST and no SYN-ACK — the fast-refuse case —
// which is what the test observes.
func failDial(ctx context.Context, network, address string) (net.Conn, error) {
	return nil, errors.New("no upstream in test")
}

// newTestMode builds a Mode with a stub DNS server and a capturing TUN
// writer. It never touches a real TUN device or the kill switch.
func newTestMode(t *testing.T, stub *stubUpstream) (*Mode, *dns.Server, chan []byte) {
	t.Helper()
	logger := testLogger()
	srv := &dns.Server{
		Addr:      "127.0.0.1:0",
		Upstreams: []string{"127.0.0.1:53"},
		Dial:      stub.Dial,
		CacheSize: 100,
		Log:       logger,
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("dns.Start: %v", err)
	}
	writes := make(chan []byte, 1024)
	stack := tcpip.NewStack(failDial, logger)
	m := &Mode{
		dns:    srv,
		stack:  stack,
		log:    logger,
		stopCh: make(chan struct{}),
		dnsSem: make(chan struct{}, dns.MaxOutstanding),
	}
	m.writeFn = func(pkt []byte) { writes <- pkt }
	return m, srv, writes
}

func dnsPacket(srcPort uint16, id uint16, name string) []byte {
	src := net.ParseIP("10.0.0.2")
	dst := net.ParseIP("8.8.8.8")
	dgram := tcpip.BuildUDP(src, dst, srcPort, 53, buildQuery(id, name))
	return tcpip.BuildIPv4(src, dst, 17, 1, dgram)
}

func tcpSYNPacket(srcPort, dstPort uint16) []byte {
	src := net.ParseIP("10.0.0.2")
	dst := net.ParseIP("93.184.216.34")
	seg := tcpip.BuildTCP(src, dst, srcPort, dstPort, 1000, 0, tcpip.FlagSYN, 65535, nil, nil)
	return tcpip.BuildIPv4(src, dst, 6, 2, seg)
}

func TestStalledDNSDoesNotStallTCP(t *testing.T) {
	// Upstream takes 2s per query; the DNS query timeout is 5s, so a
	// synchronous ResolvePacket on the read loop would freeze TCP
	// dispatch for the full 2s.
	stub := &stubUpstream{delay: 2 * time.Second}
	m, srv, writes := newTestMode(t, stub)
	defer srv.Stop()
	defer m.stack.Close()

	dnsPkt := dnsPacket(12345, 0x1234, "slow.example")
	tcpPkt := tcpSYNPacket(40000, 80)

	// Dispatching the stalled DNS query must return at once.
	start := time.Now()
	m.handle(dnsPkt)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("handle(DNS) blocked %v on a stalled upstream, want it to return at once", elapsed)
	}

	// A TCP SYN dispatched right after it must be processed promptly
	// — the stack's answer must arrive well before the DNS reply
	// (which takes the full 2s upstream delay). The stack dial fails
	// at once (failDial), so since the SYN-ACK hold the prompt answer
	// is a RST with no SYN-ACK; the timing below is what proves TCP
	// dispatch was not stalled behind the DNS query.
	start = time.Now()
	m.handle(tcpPkt)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("handle(TCP SYN) blocked %v behind the stalled DNS query", elapsed)
	}
	select {
	case pkt := <-m.stack.Outbound():
		elapsed := time.Since(start)
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("RST took %v, want it before the 2s DNS reply", elapsed)
		}
		ip, payload, err := tcpip.ParseIPv4(pkt)
		if err != nil {
			t.Fatalf("RST parse: %v", err)
		}
		if ip.Protocol != 6 {
			t.Fatalf("outbound packet proto = %d, want TCP", ip.Protocol)
		}
		th, _, err := tcpip.ParseTCP(payload)
		if err != nil {
			t.Fatalf("RST TCP parse: %v", err)
		}
		if th.Flags&tcpip.FlagRST == 0 {
			t.Fatalf("outbound TCP flags = 0x%02x, want RST (fast-refused dial)", th.Flags)
		}
		if th.SrcPort != 80 || th.DstPort != 40000 {
			t.Fatalf("RST ports = %d->%d, want 80->40000", th.SrcPort, th.DstPort)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("no RST from the stack within 1.5s (DNS stall froze TCP dispatch?)")
	}

	// The DNS reply must still arrive, with the querier's TXID.
	select {
	case pkt := <-writes:
		ip, dgram, err := tcpip.ParseIPv4(pkt)
		if err != nil {
			t.Fatalf("DNS reply IPv4 parse: %v", err)
		}
		if ip.Protocol != 17 || !ip.Src.Equal(net.ParseIP("8.8.8.8")) {
			t.Fatalf("DNS reply src = %v proto %d, want 8.8.8.8/UDP", ip.Src, ip.Protocol)
		}
		uh, payload, err := tcpip.ParseUDP(dgram)
		if err != nil {
			t.Fatalf("DNS reply UDP parse: %v", err)
		}
		if uh.SrcPort != 53 || uh.DstPort != 12345 {
			t.Fatalf("DNS reply ports = %d->%d, want 53->12345", uh.SrcPort, uh.DstPort)
		}
		if len(payload) < 4 || binary.BigEndian.Uint16(payload[0:2]) != 0x1234 {
			t.Fatalf("DNS reply TXID wrong: %v", payload)
		}
		if payload[3]&0x0f != 0 {
			t.Fatalf("DNS reply RCODE = %d, want 0", payload[3]&0x0f)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("no DNS reply written back to the TUN device")
	}
}

func TestAsyncDNSPoolBounded(t *testing.T) {
	// The upstream never answers within the test (30s delay vs the 5s
	// query timeout). Dispatching more queries than the pool holds
	// must still return promptly: the first 256 spawn a worker each
	// and the rest are dropped, never queueing unboundedly.
	stub := &stubUpstream{delay: 30 * time.Second}
	m, srv, writes := newTestMode(t, stub)
	defer srv.Stop()
	defer m.stack.Close()

	// Count replies in the writer itself: no drain goroutine needed
	// (the buffered channel holds all 256 replies).
	var replyCount atomic.Int32
	m.writeFn = func(pkt []byte) {
		replyCount.Add(1)
		writes <- pkt
	}

	const n = 300 // > dns.MaxOutstanding (256)
	start := time.Now()
	for i := 0; i < n; i++ {
		// Distinct names so nothing coalesces onto one question.
		m.handle(dnsPacket(uint16(20000+i), uint16(i+1), "q"+strconv.Itoa(i)+".example"))
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("dispatching %d stalled DNS queries took %v, want it to return at once", n, elapsed)
	}
	if got := stub.queries.Load(); got > dns.MaxOutstanding {
		t.Fatalf("upstream saw %d queries, want at most the %d pooled workers", got, dns.MaxOutstanding)
	}

	// Every pooled worker answers (SERVFAIL after the 5s deadline, or
	// a pool-exhaustion SERVFAIL at once) and writes exactly one
	// reply back; wait until the server is idle, then count replies.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if srv.Stats().Outstanding == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if srv.Stats().Outstanding != 0 {
		t.Fatalf("DNS server still has %d outstanding questions", srv.Stats().Outstanding)
	}
	// Replies lag the Stats() snapshot slightly (the worker writes
	// after forward() returns), so allow a grace window.
	grace := time.Now().Add(2 * time.Second)
	for time.Now().Before(grace) {
		if replyCount.Load() >= dns.MaxOutstanding {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if count := replyCount.Load(); count < 250 {
		t.Fatalf("got %d DNS replies back, want ~%d (one per pooled worker)", count, dns.MaxOutstanding)
	}
}
